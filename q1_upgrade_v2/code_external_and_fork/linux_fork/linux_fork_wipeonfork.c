#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#ifndef MADV_WIPEONFORK
#define MADV_WIPEONFORK 18
#endif

#define NUM_PAIRS_PER_COND 16
#define DRBG_MAGIC 0x5051435354415445ULL /* "PQCSTATE" */
#define PAGE_BYTES 4096

#define MLKEM768_PK_LEN 1184
#define MLKEM768_CT_LEN 1088
#define MLKEM768_SS_LEN 32
#define X25519_LEN 32
#define HYBRID_CT_LEN (MLKEM768_CT_LEN + X25519_LEN)
#define HYBRID_SS_LEN (MLKEM768_SS_LEN + X25519_LEN)
#define HKDF_OUT_LEN 32

#define DIE(msg) do { \
    fprintf(stderr, "FATAL [pid=%d %s:%d]: %s (errno=%d: %s)\n", \
            (int)getpid(), __FILE__, __LINE__, (msg), errno, strerror(errno)); \
    ERR_print_errors_fp(stderr); \
    _exit(2); \
} while (0)

typedef struct {
    uint64_t magic;
    uint8_t  key[32];
    uint8_t  nonce[16];
    uint64_t counter;
    uint64_t reseed_count;
} DrbgPage;

typedef struct {
    pid_t    pid;
    int      origin_magic_intact;
    int      peer_magic_intact;
    int      origin_page_all_zero;
    int      peer_page_all_zero;
    int      origin_reseeded;
    int      peer_reseeded;
    double   latency_us;
    uint8_t  ct_origin[MLKEM768_CT_LEN];
    uint8_t  ct_peer[X25519_LEN];
    uint8_t  hkdf_secret[HKDF_OUT_LEN];
} ChildPayload;

static void fill_getrandom(void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < len) {
        ssize_t r = getrandom(p + got, len - got, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            DIE("getrandom(2) failed");
        }
        if (r == 0) DIE("getrandom(2) returned 0 bytes");
        got += (size_t)r;
    }
}

static int page_is_all_zero(const void *page) {
    const uint8_t *p = (const uint8_t *)page;
    for (size_t i = 0; i < PAGE_BYTES; i++) {
        if (p[i] != 0) return 0;
    }
    return 1;
}

static void write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t w = write(fd, p + sent, len - sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            DIE("pipe write failed");
        }
        sent += (size_t)w;
    }
}

static void read_all(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < len) {
        ssize_t r = read(fd, p + got, len - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            DIE("pipe read failed");
        }
        if (r == 0) DIE("unexpected EOF on child pipe");
        got += (size_t)r;
    }
}

static void sha256_hex(const uint8_t *data, size_t len, char out_hex[65]) {
    uint8_t digest[SHA256_DIGEST_LENGTH];
    if (!EVP_Digest(data, len, digest, NULL, EVP_sha256(), NULL)) {
        DIE("EVP_Digest SHA-256 failed");
    }
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        out_hex[i * 2]     = hex[(digest[i] >> 4) & 0x0f];
        out_hex[i * 2 + 1] = hex[digest[i] & 0x0f];
    }
    out_hex[64] = '\0';
}

static void expand_page_to_seed(const DrbgPage *pg, const char *role,
                                uint8_t ent48[48], uint8_t nonce16[16]) {
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    if (!mctx || EVP_DigestInit_ex(mctx, EVP_sha512(), NULL) != 1) DIE("SHA-512 init failed");
    if (EVP_DigestUpdate(mctx, role, strlen(role)) != 1
        || EVP_DigestUpdate(mctx, pg->key, sizeof(pg->key)) != 1
        || EVP_DigestUpdate(mctx, pg->nonce, sizeof(pg->nonce)) != 1
        || EVP_DigestUpdate(mctx, &pg->counter, sizeof(pg->counter)) != 1) {
        DIE("SHA-512 update failed");
    }
    uint8_t hash[64];
    unsigned int hlen = 0;
    if (EVP_DigestFinal_ex(mctx, hash, &hlen) != 1 || hlen != 64) DIE("SHA-512 final failed");
    EVP_MD_CTX_free(mctx);
    memcpy(ent48, hash, 48);
    memcpy(nonce16, hash + 48, 16);
}

typedef struct {
    OSSL_LIB_CTX  *libctx;
    OSSL_PROVIDER *defprov;
    EVP_RAND_CTX  *seed_ctx;
} DetCtx;

static DetCtx det_ctx_new(const uint8_t ent48[48], const uint8_t nonce16[16]) {
    DetCtx s;
    memset(&s, 0, sizeof(s));
    s.libctx = OSSL_LIB_CTX_new();
    if (!s.libctx) DIE("OSSL_LIB_CTX_new failed");
    s.defprov = OSSL_PROVIDER_load(s.libctx, "default");
    if (!s.defprov) DIE("OSSL_PROVIDER_load default failed");

    EVP_RAND *test_rand = EVP_RAND_fetch(s.libctx, "TEST-RAND", NULL);
    if (!test_rand) DIE("EVP_RAND_fetch TEST-RAND failed");
    s.seed_ctx = EVP_RAND_CTX_new(test_rand, NULL);
    EVP_RAND_free(test_rand);
    if (!s.seed_ctx) DIE("EVP_RAND_CTX_new TEST-RAND failed");

    unsigned int strength = 256;
    OSSL_PARAM sp[] = {
        OSSL_PARAM_construct_uint(OSSL_RAND_PARAM_STRENGTH, &strength),
        OSSL_PARAM_construct_octet_string(OSSL_RAND_PARAM_TEST_ENTROPY, (void *)ent48, 48),
        OSSL_PARAM_construct_octet_string(OSSL_RAND_PARAM_TEST_NONCE, (void *)nonce16, 16),
        OSSL_PARAM_construct_end()
    };
    if (!EVP_RAND_instantiate(s.seed_ctx, 256, 0, NULL, 0, sp)) DIE("TEST-RAND instantiate failed");

    EVP_RAND *ctr_rand = EVP_RAND_fetch(s.libctx, "CTR-DRBG", NULL);
    if (!ctr_rand) DIE("EVP_RAND_fetch CTR-DRBG failed");

    unsigned int reseed_reqs = 0;
    time_t reseed_time = 0;
    int use_df = 1;
    OSSL_PARAM dp[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_DRBG_PARAM_CIPHER, (char *)"AES-256-CTR", 0),
        OSSL_PARAM_construct_int(OSSL_DRBG_PARAM_USE_DF, &use_df),
        OSSL_PARAM_construct_uint(OSSL_DRBG_PARAM_RESEED_REQUESTS, &reseed_reqs),
        OSSL_PARAM_construct_time_t(OSSL_DRBG_PARAM_RESEED_TIME_INTERVAL, &reseed_time),
        OSSL_PARAM_construct_end()
    };

    EVP_RAND_CTX *priv_drbg = EVP_RAND_CTX_new(ctr_rand, s.seed_ctx);
    EVP_RAND_CTX *pub_drbg  = EVP_RAND_CTX_new(ctr_rand, s.seed_ctx);
    EVP_RAND_free(ctr_rand);
    if (!priv_drbg || !pub_drbg) DIE("CTR-DRBG new failed");

    static const unsigned char pp[] = "pqc24-fork-priv";
    static const unsigned char pb[] = "pqc24-fork-pub";
    if (!EVP_RAND_instantiate(priv_drbg, 256, 0, pp, sizeof(pp) - 1, dp)) DIE("priv DRBG init failed");
    if (!EVP_RAND_instantiate(pub_drbg,  256, 0, pb, sizeof(pb) - 1, dp)) DIE("pub DRBG init failed");
    if (!RAND_set0_private(s.libctx, priv_drbg)) DIE("RAND_set0_private failed");
    if (!RAND_set0_public(s.libctx, pub_drbg))   DIE("RAND_set0_public failed");
    return s;
}

static void det_ctx_free(DetCtx *s) {
    if (!s || !s->libctx) return;
    RAND_set0_private(s->libctx, NULL);
    RAND_set0_public(s->libctx, NULL);
    EVP_RAND_CTX_free(s->seed_ctx);
    OSSL_PROVIDER_unload(s->defprov);
    OSSL_LIB_CTX_free(s->libctx);
    memset(s, 0, sizeof(*s));
}

static void derive_hkdf_sha256(
    OSSL_LIB_CTX *libctx,
    const uint8_t *ikm, size_t ikm_len,
    int cond_idx, int pair_idx,
    uint8_t out_key[HKDF_OUT_LEN]
) {
    EVP_KDF *kdf = EVP_KDF_fetch(libctx, "HKDF", NULL);
    if (!kdf) DIE("EVP_KDF_fetch HKDF failed");
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!kctx) DIE("EVP_KDF_CTX_new HKDF failed");

    static const uint8_t salt[] = "pqc24-tifs-linuxfork-salt-v1";
    char info[64];
    int n = snprintf(info, sizeof(info), "pqc24-fork-c%d-p%d", cond_idx, pair_idx);
    if (n <= 0 || (size_t)n >= sizeof(info)) DIE("info overflow");

    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)"SHA256", 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)ikm, ikm_len),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, sizeof(salt) - 1),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info, (size_t)n),
        OSSL_PARAM_construct_end()
    };
    if (EVP_KDF_derive(kctx, out_key, HKDF_OUT_LEN, params) != 1) DIE("HKDF derive failed");
    EVP_KDF_CTX_free(kctx);
}

static void run_child_handshake(
    DrbgPage *origin_page,
    DrbgPage *peer_page,
    const uint8_t rec_mlkem_pk[MLKEM768_PK_LEN],
    const uint8_t rec_x25519_pk[X25519_LEN],
    int cond_idx,
    int pair_idx,
    int write_fd
) {
    struct timespec t0, t1;
    if (clock_gettime(CLOCK_MONOTONIC, &t0) != 0) DIE("clock_gettime t0 failed");

    ChildPayload pl;
    memset(&pl, 0, sizeof(pl));
    pl.pid = getpid();

    /* 1. Inspect kernel MADV_WIPEONFORK zeroization and reseed via getrandom(2) if wiped */
    pl.origin_magic_intact  = (origin_page->magic == DRBG_MAGIC) ? 1 : 0;
    pl.origin_page_all_zero = page_is_all_zero(origin_page);
    if (!pl.origin_magic_intact) {
        if (!pl.origin_page_all_zero) DIE("origin_page magic lost without full kernel zeroing");
        fill_getrandom(origin_page->key, sizeof(origin_page->key));
        fill_getrandom(origin_page->nonce, sizeof(origin_page->nonce));
        origin_page->counter = 1;
        origin_page->reseed_count = 1;
        origin_page->magic = DRBG_MAGIC;
        pl.origin_reseeded = 1;
    }

    pl.peer_magic_intact  = (peer_page->magic == DRBG_MAGIC) ? 1 : 0;
    pl.peer_page_all_zero = page_is_all_zero(peer_page);
    if (!pl.peer_magic_intact) {
        if (!pl.peer_page_all_zero) DIE("peer_page magic lost without full kernel zeroing");
        fill_getrandom(peer_page->key, sizeof(peer_page->key));
        fill_getrandom(peer_page->nonce, sizeof(peer_page->nonce));
        peer_page->counter = 1;
        peer_page->reseed_count = 1;
        peer_page->magic = DRBG_MAGIC;
        pl.peer_reseeded = 1;
    }

    /* 2. Instantiate isolated per-role OpenSSL 3.5 OSSL_LIB_CTX from each DRBG page */
    uint8_t ent_o[48], nonce_o[16], ent_p[48], nonce_p[16];
    expand_page_to_seed(origin_page, "origin-mlkem768", ent_o, nonce_o);
    expand_page_to_seed(peer_page,   "peer-x25519",     ent_p, nonce_p);

    DetCtx ctx_o = det_ctx_new(ent_o, nonce_o);
    DetCtx ctx_p = det_ctx_new(ent_p, nonce_p);

    uint8_t ss_combined[HYBRID_SS_LEN];

    /* 3. Origin: ML-KEM-768 encapsulation */
    EVP_PKEY_CTX *fctx = EVP_PKEY_CTX_new_from_name(ctx_o.libctx, "ML-KEM-768", NULL);
    if (!fctx || EVP_PKEY_fromdata_init(fctx) <= 0) DIE("child ML-KEM fromdata_init failed");
    OSSL_PARAM pub_params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
            (void *)rec_mlkem_pk, MLKEM768_PK_LEN),
        OSSL_PARAM_construct_end()
    };
    EVP_PKEY *mpub = NULL;
    if (EVP_PKEY_fromdata(fctx, &mpub, EVP_PKEY_PUBLIC_KEY, pub_params) <= 0 || !mpub) {
        DIE("child ML-KEM fromdata failed");
    }
    EVP_PKEY_CTX_free(fctx);

    EVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new_from_pkey(ctx_o.libctx, mpub, NULL);
    size_t clen = MLKEM768_CT_LEN, slen = MLKEM768_SS_LEN;
    if (!ectx || EVP_PKEY_encapsulate_init(ectx, NULL) <= 0
        || EVP_PKEY_encapsulate(ectx, pl.ct_origin, &clen, ss_combined, &slen) <= 0
        || clen != MLKEM768_CT_LEN || slen != MLKEM768_SS_LEN) {
        DIE("child ML-KEM encapsulate failed");
    }
    EVP_PKEY_CTX_free(ectx);
    EVP_PKEY_free(mpub);

    /* 4. Peer: X25519 ephemeral keygen + ECDH derive */
    EVP_PKEY_CTX *xctx = EVP_PKEY_CTX_new_from_name(ctx_p.libctx, "X25519", NULL);
    EVP_PKEY *eph_x = NULL;
    if (!xctx || EVP_PKEY_keygen_init(xctx) <= 0 || EVP_PKEY_keygen(xctx, &eph_x) <= 0 || !eph_x) {
        DIE("child X25519 keygen failed");
    }
    EVP_PKEY_CTX_free(xctx);

    size_t xpklen = X25519_LEN;
    if (!EVP_PKEY_get_raw_public_key(eph_x, pl.ct_peer, &xpklen) || xpklen != X25519_LEN) {
        DIE("child X25519 pubkey export failed");
    }

    EVP_PKEY *rec_x = EVP_PKEY_new_raw_public_key_ex(ctx_p.libctx, "X25519", NULL,
                                                     rec_x25519_pk, X25519_LEN);
    if (!rec_x) DIE("child load recipient X25519 pubkey failed");
    EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new_from_pkey(ctx_p.libctx, eph_x, NULL);
    size_t xsslen = X25519_LEN;
    if (!dctx || EVP_PKEY_derive_init(dctx) <= 0
        || EVP_PKEY_derive_set_peer(dctx, rec_x) <= 0
        || EVP_PKEY_derive(dctx, ss_combined + MLKEM768_SS_LEN, &xsslen) <= 0
        || xsslen != X25519_LEN) {
        DIE("child X25519 derive failed");
    }
    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_free(rec_x);
    EVP_PKEY_free(eph_x);

    /* 5. Hybrid combiner: HKDF-SHA256 */
    derive_hkdf_sha256(ctx_o.libctx, ss_combined, HYBRID_SS_LEN, cond_idx, pair_idx, pl.hkdf_secret);

    if (clock_gettime(CLOCK_MONOTONIC, &t1) != 0) DIE("clock_gettime t1 failed");
    pl.latency_us = ((double)(t1.tv_sec - t0.tv_sec) * 1e6) + ((double)(t1.tv_nsec - t0.tv_nsec) / 1e3);

    det_ctx_free(&ctx_p);
    det_ctx_free(&ctx_o);

    write_all(write_fd, &pl, sizeof(pl));
    close(write_fd);
    _exit(0);
}

static int verify_server_decaps(
    OSSL_LIB_CTX *srv_ctx,
    EVP_PKEY *mlkem_sk,
    EVP_PKEY *x25519_sk,
    const ChildPayload *pl,
    int cond_idx,
    int pair_idx
) {
    uint8_t dec_ss[HYBRID_SS_LEN];
    uint8_t dec_hkdf[HKDF_OUT_LEN];

    EVP_PKEY_CTX *mdec = EVP_PKEY_CTX_new_from_pkey(srv_ctx, mlkem_sk, NULL);
    size_t mslen = MLKEM768_SS_LEN;
    if (!mdec || EVP_PKEY_decapsulate_init(mdec, NULL) <= 0
        || EVP_PKEY_decapsulate(mdec, dec_ss, &mslen, pl->ct_origin, MLKEM768_CT_LEN) <= 0
        || mslen != MLKEM768_SS_LEN) {
        DIE("server ML-KEM decapsulate failed");
    }
    EVP_PKEY_CTX_free(mdec);

    EVP_PKEY *sender_x = EVP_PKEY_new_raw_public_key_ex(srv_ctx, "X25519", NULL,
                                                        pl->ct_peer, X25519_LEN);
    if (!sender_x) DIE("server load sender X25519 pubkey failed");
    EVP_PKEY_CTX *xdec = EVP_PKEY_CTX_new_from_pkey(srv_ctx, x25519_sk, NULL);
    size_t xslen = X25519_LEN;
    if (!xdec || EVP_PKEY_derive_init(xdec) <= 0
        || EVP_PKEY_derive_set_peer(xdec, sender_x) <= 0
        || EVP_PKEY_derive(xdec, dec_ss + MLKEM768_SS_LEN, &xslen) <= 0
        || xslen != X25519_LEN) {
        DIE("server X25519 derive failed");
    }
    EVP_PKEY_CTX_free(xdec);
    EVP_PKEY_free(sender_x);

    derive_hkdf_sha256(srv_ctx, dec_ss, HYBRID_SS_LEN, cond_idx, pair_idx, dec_hkdf);
    return (memcmp(dec_hkdf, pl->hkdf_secret, HKDF_OUT_LEN) == 0) ? 1 : 0;
}

typedef struct {
    const char *id;
    int wipe_origin;
    int wipe_peer;
} ForkCondition;

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <output_dir>\n", argv[0]);
        return 1;
    }
    const char *out_dir = argv[1];

    struct utsname uts;
    if (uname(&uts) != 0) DIE("uname(2) failed");
    char kernel_str[256];
    snprintf(kernel_str, sizeof(kernel_str), "%s %s %s", uts.sysname, uts.release, uts.machine);
    const char *ossl_ver = OpenSSL_version(OPENSSL_VERSION);

    char trials_path[512], summary_path[512];
    snprintf(trials_path, sizeof(trials_path), "%s/linux_fork_wipeonfork_trials.csv", out_dir);
    snprintf(summary_path, sizeof(summary_path), "%s/linux_fork_summary.csv", out_dir);

    FILE *ft = fopen(trials_path, "w");
    FILE *fs = fopen(summary_path, "w");
    if (!ft || !fs) DIE("failed to open output CSV files");

    fprintf(ft, "condition,pair_idx,kernel_version,openssl_version,"
                "parent_pid,child_a_pid,child_b_pid,"
                "origin_madvise_applied,peer_madvise_applied,origin_madvise_rc,peer_madvise_rc,"
                "origin_magic_intact_a,origin_magic_intact_b,peer_magic_intact_a,peer_magic_intact_b,"
                "origin_reseeded_a,origin_reseeded_b,peer_reseeded_a,peer_reseeded_b,"
                "origin_fresh,peer_fresh,wire_fresh,secret_fresh,"
                "decaps_ok_a,decaps_ok_b,latency_us_a,latency_us_b,"
                "sha256_origin_a,sha256_origin_b,sha256_peer_a,sha256_peer_b,"
                "sha256_wire_a,sha256_wire_b,sha256_secret_a,sha256_secret_b\n");

    fprintf(fs, "condition,kernel_version,openssl_version,n_fork_pairs,n_child_processes,"
                "origin_madvise_applied,peer_madvise_applied,"
                "origin_magic_intact_children,peer_magic_intact_children,"
                "origin_reseeded_children,peer_reseeded_children,"
                "origin_fresh_n,peer_fresh_n,wire_fresh_n,secret_fresh_n,"
                "decaps_ok_n,decaps_total_n,mean_child_latency_us,min_child_latency_us,max_child_latency_us\n");

    OSSL_LIB_CTX *srv_ctx = OSSL_LIB_CTX_new();
    if (!srv_ctx) DIE("server OSSL_LIB_CTX_new failed");
    OSSL_PROVIDER *srv_prov = OSSL_PROVIDER_load(srv_ctx, "default");
    if (!srv_prov) DIE("server OSSL_PROVIDER_load default failed");

    const ForkCondition conds[3] = {
        {"S1_Both_Unprotected_Clone",  0, 0},
        {"S2_Peer_WipeOnFork_Protected", 0, 1},
        {"S3_Both_WipeOnFork_Protected", 1, 1}
    };

    for (int c = 0; c < 3; c++) {
        int sum_of = 0, sum_pf = 0, sum_wf = 0, sum_sf = 0;
        int sum_omi = 0, sum_pmi = 0, sum_or = 0, sum_pr = 0, sum_dec = 0;
        double sum_lat = 0.0, min_lat = 1e18, max_lat = 0.0;

        for (int p = 1; p <= NUM_PAIRS_PER_COND; p++) {
            /* Generate fresh server keys per pair using real OS randomness in srv_ctx */
            EVP_PKEY *mlkem_sk = NULL, *x25519_sk = NULL;
            EVP_PKEY_CTX *k1 = EVP_PKEY_CTX_new_from_name(srv_ctx, "ML-KEM-768", NULL);
            if (!k1 || EVP_PKEY_keygen_init(k1) <= 0 || EVP_PKEY_keygen(k1, &mlkem_sk) <= 0) {
                DIE("server ML-KEM-768 keygen failed");
            }
            EVP_PKEY_CTX_free(k1);
            uint8_t mlkem_pk_raw[MLKEM768_PK_LEN];
            size_t mpklen = MLKEM768_PK_LEN;
            if (!EVP_PKEY_get_octet_string_param(mlkem_sk, OSSL_PKEY_PARAM_PUB_KEY,
                                                 mlkem_pk_raw, mpklen, &mpklen)
                || mpklen != MLKEM768_PK_LEN) {
                DIE("server ML-KEM pubkey export failed");
            }

            EVP_PKEY_CTX *k2 = EVP_PKEY_CTX_new_from_name(srv_ctx, "X25519", NULL);
            if (!k2 || EVP_PKEY_keygen_init(k2) <= 0 || EVP_PKEY_keygen(k2, &x25519_sk) <= 0) {
                DIE("server X25519 keygen failed");
            }
            EVP_PKEY_CTX_free(k2);
            uint8_t x25519_pk_raw[X25519_LEN];
            size_t xpklen = X25519_LEN;
            if (!EVP_PKEY_get_raw_public_key(x25519_sk, x25519_pk_raw, &xpklen)
                || xpklen != X25519_LEN) {
                DIE("server X25519 pubkey export failed");
            }

            /* Allocate two independent 4096B anonymous private pages for Origin and Peer DRBG states */
            DrbgPage *origin_page = mmap(NULL, PAGE_BYTES, PROT_READ | PROT_WRITE,
                                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            DrbgPage *peer_page   = mmap(NULL, PAGE_BYTES, PROT_READ | PROT_WRITE,
                                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (origin_page == MAP_FAILED || peer_page == MAP_FAILED) {
                DIE("mmap(2) 4096B DRBG page failed");
            }

            /* Seed both pages in the parent using genuine Linux getrandom(2) */
            memset(origin_page, 0, PAGE_BYTES);
            memset(peer_page, 0, PAGE_BYTES);
            fill_getrandom(origin_page->key, sizeof(origin_page->key));
            fill_getrandom(origin_page->nonce, sizeof(origin_page->nonce));
            origin_page->counter = 1;
            origin_page->reseed_count = 0;
            origin_page->magic = DRBG_MAGIC;

            fill_getrandom(peer_page->key, sizeof(peer_page->key));
            fill_getrandom(peer_page->nonce, sizeof(peer_page->nonce));
            peer_page->counter = 1;
            peer_page->reseed_count = 0;
            peer_page->magic = DRBG_MAGIC;

            int o_rc = -99, p_rc = -99;
            if (conds[c].wipe_origin) {
                o_rc = madvise(origin_page, PAGE_BYTES, MADV_WIPEONFORK);
                if (o_rc != 0) DIE("madvise(origin_page, MADV_WIPEONFORK) failed");
            }
            if (conds[c].wipe_peer) {
                p_rc = madvise(peer_page, PAGE_BYTES, MADV_WIPEONFORK);
                if (p_rc != 0) DIE("madvise(peer_page, MADV_WIPEONFORK) failed");
            }

            /* Flush all stdio before fork(2) */
            fflush(stdout);
            fflush(stderr);
            fflush(ft);
            fflush(fs);

            int pipe_a[2], pipe_b[2];
            if (pipe(pipe_a) != 0 || pipe(pipe_b) != 0) DIE("pipe(2) failed");

            /* Spawn Twin Child A and Twin Child B from the EXACT same parent memory snapshot */
            pid_t pid_a = fork();
            if (pid_a < 0) DIE("fork(2) child A failed");
            if (pid_a == 0) {
                close(pipe_a[0]);
                close(pipe_b[0]);
                close(pipe_b[1]);
                run_child_handshake(origin_page, peer_page, mlkem_pk_raw, x25519_pk_raw, c, p, pipe_a[1]);
            }

            pid_t pid_b = fork();
            if (pid_b < 0) DIE("fork(2) child B failed");
            if (pid_b == 0) {
                close(pipe_b[0]);
                close(pipe_a[0]);
                close(pipe_a[1]);
                run_child_handshake(origin_page, peer_page, mlkem_pk_raw, x25519_pk_raw, c, p, pipe_b[1]);
            }

            close(pipe_a[1]);
            close(pipe_b[1]);

            ChildPayload pl_a, pl_b;
            read_all(pipe_a[0], &pl_a, sizeof(pl_a));
            read_all(pipe_b[0], &pl_b, sizeof(pl_b));
            close(pipe_a[0]);
            close(pipe_b[0]);

            int st_a = 0, st_b = 0;
            if (waitpid(pid_a, &st_a, 0) != pid_a || !WIFEXITED(st_a) || WEXITSTATUS(st_a) != 0) {
                DIE("child A did not exit cleanly");
            }
            if (waitpid(pid_b, &st_b, 0) != pid_b || !WIFEXITED(st_b) || WEXITSTATUS(st_b) != 0) {
                DIE("child B did not exit cleanly");
            }

            /* Verify parent's own DRBG pages remained completely intact (MADV_WIPEONFORK affects children only) */
            if (origin_page->magic != DRBG_MAGIC || peer_page->magic != DRBG_MAGIC) {
                DIE("parent DRBG page corrupted after fork");
            }

            /* Server-side honest decapsulation verification for BOTH twin children */
            int dec_a = verify_server_decaps(srv_ctx, mlkem_sk, x25519_sk, &pl_a, c, p);
            int dec_b = verify_server_decaps(srv_ctx, mlkem_sk, x25519_sk, &pl_b, c, p);
            if (!dec_a || !dec_b) DIE("server decapsulation mismatch for forked twin child");

            uint8_t wire_a[HYBRID_CT_LEN], wire_b[HYBRID_CT_LEN];
            memcpy(wire_a, pl_a.ct_origin, MLKEM768_CT_LEN);
            memcpy(wire_a + MLKEM768_CT_LEN, pl_a.ct_peer, X25519_LEN);
            memcpy(wire_b, pl_b.ct_origin, MLKEM768_CT_LEN);
            memcpy(wire_b + MLKEM768_CT_LEN, pl_b.ct_peer, X25519_LEN);

            char sha_oa[65], sha_ob[65], sha_pa[65], sha_pb[65];
            char sha_wa[65], sha_wb[65], sha_sa[65], sha_sb[65];
            sha256_hex(pl_a.ct_origin, MLKEM768_CT_LEN, sha_oa);
            sha256_hex(pl_b.ct_origin, MLKEM768_CT_LEN, sha_ob);
            sha256_hex(pl_a.ct_peer,   X25519_LEN,      sha_pa);
            sha256_hex(pl_b.ct_peer,   X25519_LEN,      sha_pb);
            sha256_hex(wire_a,         HYBRID_CT_LEN,   sha_wa);
            sha256_hex(wire_b,         HYBRID_CT_LEN,   sha_wb);
            sha256_hex(pl_a.hkdf_secret, HKDF_OUT_LEN,  sha_sa);
            sha256_hex(pl_b.hkdf_secret, HKDF_OUT_LEN,  sha_sb);

            int of = (strcmp(sha_oa, sha_ob) != 0) ? 1 : 0;
            int pf = (strcmp(sha_pa, sha_pb) != 0) ? 1 : 0;
            int wf = (strcmp(sha_wa, sha_wb) != 0) ? 1 : 0;
            int sf = (strcmp(sha_sa, sha_sb) != 0) ? 1 : 0;

            sum_of += of; sum_pf += pf; sum_wf += wf; sum_sf += sf;
            sum_omi += pl_a.origin_magic_intact + pl_b.origin_magic_intact;
            sum_pmi += pl_a.peer_magic_intact + pl_b.peer_magic_intact;
            sum_or  += pl_a.origin_reseeded + pl_b.origin_reseeded;
            sum_pr  += pl_a.peer_reseeded + pl_b.peer_reseeded;
            sum_dec += dec_a + dec_b;

            sum_lat += pl_a.latency_us + pl_b.latency_us;
            if (pl_a.latency_us < min_lat) min_lat = pl_a.latency_us;
            if (pl_b.latency_us < min_lat) min_lat = pl_b.latency_us;
            if (pl_a.latency_us > max_lat) max_lat = pl_a.latency_us;
            if (pl_b.latency_us > max_lat) max_lat = pl_b.latency_us;

            char orc_s[16], prc_s[16];
            if (conds[c].wipe_origin) snprintf(orc_s, sizeof(orc_s), "%d", o_rc); else strcpy(orc_s, "NA");
            if (conds[c].wipe_peer)   snprintf(prc_s, sizeof(prc_s), "%d", p_rc); else strcpy(prc_s, "NA");

            fprintf(ft, "%s,%d,\"%s\",\"%s\",%d,%d,%d,%d,%d,%s,%s,"
                        "%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%.2f,%.2f,"
                        "%s,%s,%s,%s,%s,%s,%s,%s\n",
                    conds[c].id, p, kernel_str, ossl_ver,
                    (int)getpid(), (int)pl_a.pid, (int)pl_b.pid,
                    conds[c].wipe_origin, conds[c].wipe_peer, orc_s, prc_s,
                    pl_a.origin_magic_intact, pl_b.origin_magic_intact,
                    pl_a.peer_magic_intact, pl_b.peer_magic_intact,
                    pl_a.origin_reseeded, pl_b.origin_reseeded,
                    pl_a.peer_reseeded, pl_b.peer_reseeded,
                    of, pf, wf, sf, dec_a, dec_b, pl_a.latency_us, pl_b.latency_us,
                    sha_oa, sha_ob, sha_pa, sha_pb, sha_wa, sha_wb, sha_sa, sha_sb);

            munmap(origin_page, PAGE_BYTES);
            munmap(peer_page, PAGE_BYTES);
            EVP_PKEY_free(mlkem_sk);
            EVP_PKEY_free(x25519_sk);
        }

        double mean_lat = sum_lat / (double)(NUM_PAIRS_PER_COND * 2);
        fprintf(fs, "%s,\"%s\",\"%s\",%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%.2f,%.2f,%.2f\n",
                conds[c].id, kernel_str, ossl_ver,
                NUM_PAIRS_PER_COND, NUM_PAIRS_PER_COND * 2,
                conds[c].wipe_origin, conds[c].wipe_peer,
                sum_omi, sum_pmi, sum_or, sum_pr,
                sum_of, sum_pf, sum_wf, sum_sf,
                sum_dec, NUM_PAIRS_PER_COND * 2,
                mean_lat, min_lat, max_lat);
    }

    OSSL_PROVIDER_unload(srv_prov);
    OSSL_LIB_CTX_free(srv_ctx);
    fclose(ft);
    fclose(fs);

    printf("Linux fork(2) + MADV_WIPEONFORK + getrandom(2) completed: 48 fork pairs (96 children) on %s\n", kernel_str);
    return 0;
}
