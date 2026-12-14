#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/core_names.h>
#include <openssl/provider.h>
#include <openssl/sha.h>
#include <openssl/err.h>
#include <openssl/crypto.h>

#define NUM_PAIRS 8
#define MLKEM768_PK_LEN 1184
#define MLKEM768_CT_LEN 1088
#define MLKEM768_SS_LEN 32
#define X25519_LEN 32
#define HYBRID_CT_LEN (MLKEM768_CT_LEN + X25519_LEN)
#define HYBRID_SS_LEN (MLKEM768_SS_LEN + X25519_LEN)
#define HKDF_OUT_LEN 32

#define DIE(msg) do { \
    fprintf(stderr, "FATAL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
    ERR_print_errors_fp(stderr); \
    exit(1); \
} while (0)

static void sha256_hex(const uint8_t *data, size_t len, char out_hex[65]) {
    uint8_t digest[SHA256_DIGEST_LENGTH];
    if (!EVP_Digest(data, len, digest, NULL, EVP_sha256(), NULL)) {
        DIE("EVP_Digest SHA-256 failed");
    }
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        out_hex[i * 2] = hex[(digest[i] >> 4) & 0x0f];
        out_hex[i * 2 + 1] = hex[digest[i] & 0x0f];
    }
    out_hex[64] = '\0';
}

/* Derive deterministic 48B entropy + 16B nonce from domain/role/pair/side/state_id using SHA-512 */
static void derive_seed_material(
    const char *domain,
    const char *role,
    int pair_idx,
    int state_id,
    uint8_t ent48[48],
    uint8_t nonce16[16]
) {
    char label[128];
    int n = snprintf(label, sizeof(label), "pqc24-tifs|%s|%s|pair=%d|state=%d",
                     domain, role, pair_idx, state_id);
    if (n <= 0 || (size_t)n >= sizeof(label)) DIE("snprintf label overflow");

    uint8_t hash[64];
    unsigned int hlen = 0;
    if (!EVP_Digest(label, (size_t)n, hash, &hlen, EVP_sha512(), NULL) || hlen != 64) {
        DIE("EVP_Digest SHA-512 failed");
    }
    memcpy(ent48, hash, 48);
    memcpy(nonce16, hash + 48, 16);
}

typedef struct {
    OSSL_LIB_CTX *libctx;
    OSSL_PROVIDER *defprov;
    EVP_RAND_CTX *seed_ctx;
    uint8_t untouched_priv_probe[32];
    uint8_t untouched_pub_probe[32];
} SeededLibCtx;

static void install_ctr_drbg_on_libctx(
    OSSL_LIB_CTX *libctx,
    const uint8_t ent48[48],
    const uint8_t nonce16[16],
    EVP_RAND_CTX **out_seed_ctx
) {
    EVP_RAND *test_rand = EVP_RAND_fetch(libctx, "TEST-RAND", NULL);
    if (!test_rand) DIE("EVP_RAND_fetch TEST-RAND failed");

    EVP_RAND_CTX *seed_ctx = EVP_RAND_CTX_new(test_rand, NULL);
    EVP_RAND_free(test_rand);
    if (!seed_ctx) DIE("EVP_RAND_CTX_new TEST-RAND failed");

    unsigned int strength = 256;
    OSSL_PARAM seed_params[] = {
        OSSL_PARAM_construct_uint(OSSL_RAND_PARAM_STRENGTH, &strength),
        OSSL_PARAM_construct_octet_string(OSSL_RAND_PARAM_TEST_ENTROPY, (void *)ent48, 48),
        OSSL_PARAM_construct_octet_string(OSSL_RAND_PARAM_TEST_NONCE, (void *)nonce16, 16),
        OSSL_PARAM_construct_end()
    };
    if (!EVP_RAND_instantiate(seed_ctx, 256, 0, NULL, 0, seed_params)) {
        DIE("EVP_RAND_instantiate TEST-RAND failed");
    }

    EVP_RAND *ctr_rand = EVP_RAND_fetch(libctx, "CTR-DRBG", NULL);
    if (!ctr_rand) DIE("EVP_RAND_fetch CTR-DRBG failed");

    unsigned int reseed_reqs = 0;
    time_t reseed_time = 0;
    int use_df = 1;
    OSSL_PARAM drbg_params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_DRBG_PARAM_CIPHER, (char *)"AES-256-CTR", 0),
        OSSL_PARAM_construct_int(OSSL_DRBG_PARAM_USE_DF, &use_df),
        OSSL_PARAM_construct_uint(OSSL_DRBG_PARAM_RESEED_REQUESTS, &reseed_reqs),
        OSSL_PARAM_construct_time_t(OSSL_DRBG_PARAM_RESEED_TIME_INTERVAL, &reseed_time),
        OSSL_PARAM_construct_end()
    };

    EVP_RAND_CTX *priv_drbg = EVP_RAND_CTX_new(ctr_rand, seed_ctx);
    EVP_RAND_CTX *pub_drbg = EVP_RAND_CTX_new(ctr_rand, seed_ctx);
    EVP_RAND_free(ctr_rand);
    if (!priv_drbg || !pub_drbg) DIE("EVP_RAND_CTX_new CTR-DRBG failed");

    static const unsigned char pers_priv[] = "pqc24-ossl35-priv-ctr-drbg";
    static const unsigned char pers_pub[]  = "pqc24-ossl35-pub-ctr-drbg";

    if (!EVP_RAND_instantiate(priv_drbg, 256, 0, pers_priv, sizeof(pers_priv) - 1, drbg_params)) {
        DIE("EVP_RAND_instantiate priv CTR-DRBG failed");
    }
    if (!EVP_RAND_instantiate(pub_drbg, 256, 0, pers_pub, sizeof(pers_pub) - 1, drbg_params)) {
        DIE("EVP_RAND_instantiate pub CTR-DRBG failed");
    }

    if (!RAND_set0_private(libctx, priv_drbg)) DIE("RAND_set0_private failed");
    if (!RAND_set0_public(libctx, pub_drbg)) DIE("RAND_set0_public failed");

    *out_seed_ctx = seed_ctx;
}

static SeededLibCtx seeded_libctx_new(const uint8_t ent48[48], const uint8_t nonce16[16]) {
    SeededLibCtx s;
    memset(&s, 0, sizeof(s));

    /* First compute the exact untouched first-draw probe using an identical clone */
    OSSL_LIB_CTX *probe_ctx = OSSL_LIB_CTX_new();
    if (!probe_ctx) DIE("OSSL_LIB_CTX_new probe failed");
    OSSL_PROVIDER *probe_prov = OSSL_PROVIDER_load(probe_ctx, "default");
    if (!probe_prov) DIE("OSSL_PROVIDER_load default probe failed");
    EVP_RAND_CTX *probe_seed = NULL;
    install_ctr_drbg_on_libctx(probe_ctx, ent48, nonce16, &probe_seed);
    if (RAND_priv_bytes_ex(probe_ctx, s.untouched_priv_probe, 32, 0) != 1) {
        DIE("RAND_priv_bytes_ex untouched probe failed");
    }
    if (RAND_bytes_ex(probe_ctx, s.untouched_pub_probe, 32, 0) != 1) {
        DIE("RAND_bytes_ex untouched probe failed");
    }
    RAND_set0_private(probe_ctx, NULL);
    RAND_set0_public(probe_ctx, NULL);
    EVP_RAND_CTX_free(probe_seed);
    OSSL_PROVIDER_unload(probe_prov);
    OSSL_LIB_CTX_free(probe_ctx);

    /* Now create the actual execution OSSL_LIB_CTX with identical CTR-DRBG state */
    s.libctx = OSSL_LIB_CTX_new();
    if (!s.libctx) DIE("OSSL_LIB_CTX_new failed");
    s.defprov = OSSL_PROVIDER_load(s.libctx, "default");
    if (!s.defprov) DIE("OSSL_PROVIDER_load default failed");
    install_ctr_drbg_on_libctx(s.libctx, ent48, nonce16, &s.seed_ctx);
    return s;
}

/* Returns 1 if either private or public DRBG inside this OSSL_LIB_CTX advanced during execution */
static int seeded_libctx_was_reached(SeededLibCtx *s) {
    uint8_t cur_priv[32], cur_pub[32];
    if (RAND_priv_bytes_ex(s->libctx, cur_priv, 32, 0) != 1) {
        DIE("RAND_priv_bytes_ex reachability probe failed");
    }
    if (RAND_bytes_ex(s->libctx, cur_pub, 32, 0) != 1) {
        DIE("RAND_bytes_ex reachability probe failed");
    }
    if (memcmp(cur_priv, s->untouched_priv_probe, 32) != 0) return 1;
    if (memcmp(cur_pub, s->untouched_pub_probe, 32) != 0) return 1;
    return 0;
}

static void seeded_libctx_free(SeededLibCtx *s) {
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
    int pair_idx,
    uint8_t out_key[HKDF_OUT_LEN]
) {
    EVP_KDF *kdf = EVP_KDF_fetch(libctx, "HKDF", NULL);
    if (!kdf) DIE("EVP_KDF_fetch HKDF failed");
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!kctx) DIE("EVP_KDF_CTX_new HKDF failed");

    static const uint8_t salt[] = "pqc24-tifs-ossl35-hybrid-salt-v1";
    char info[64];
    int infolen = snprintf(info, sizeof(info), "pqc24-tifs-ossl35-pair-%d", pair_idx);
    if (infolen <= 0 || (size_t)infolen >= sizeof(info)) DIE("info snprintf overflow");

    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)"SHA256", 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)ikm, ikm_len),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, sizeof(salt) - 1),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info, (size_t)infolen),
        OSSL_PARAM_construct_end()
    };
    if (EVP_KDF_derive(kctx, out_key, HKDF_OUT_LEN, params) != 1) {
        DIE("EVP_KDF_derive HKDF-SHA256 failed");
    }
    EVP_KDF_CTX_free(kctx);
}

typedef struct {
    SeededLibCtx rec_ctx;
    EVP_PKEY *mlkem_sk;
    uint8_t mlkem_pk_raw[MLKEM768_PK_LEN];
    EVP_PKEY *x25519_sk;
    uint8_t x25519_pk_raw[X25519_LEN];
    EVP_PKEY *hybrid_sk;
    uint8_t hybrid_pk_raw[MLKEM768_PK_LEN + X25519_LEN];
} RecipientBundle;

static RecipientBundle recipient_bundle_new(int pair_idx) {
    RecipientBundle r;
    memset(&r, 0, sizeof(r));
    uint8_t ent[48], nonce[16];
    derive_seed_material("recipient", "static", pair_idx, 9000 + pair_idx, ent, nonce);
    r.rec_ctx = seeded_libctx_new(ent, nonce);

    /* 1. Recipient ML-KEM-768 keypair */
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(r.rec_ctx.libctx, "ML-KEM-768", NULL);
    if (!kctx || EVP_PKEY_keygen_init(kctx) <= 0 || EVP_PKEY_keygen(kctx, &r.mlkem_sk) <= 0) {
        DIE("Recipient ML-KEM-768 keygen failed");
    }
    EVP_PKEY_CTX_free(kctx);
    size_t pklen = sizeof(r.mlkem_pk_raw);
    if (!EVP_PKEY_get_octet_string_param(r.mlkem_sk, OSSL_PKEY_PARAM_PUB_KEY,
                                         r.mlkem_pk_raw, pklen, &pklen) || pklen != MLKEM768_PK_LEN) {
        DIE("Recipient ML-KEM-768 pubkey export failed");
    }

    /* 2. Recipient X25519 keypair */
    kctx = EVP_PKEY_CTX_new_from_name(r.rec_ctx.libctx, "X25519", NULL);
    if (!kctx || EVP_PKEY_keygen_init(kctx) <= 0 || EVP_PKEY_keygen(kctx, &r.x25519_sk) <= 0) {
        DIE("Recipient X25519 keygen failed");
    }
    EVP_PKEY_CTX_free(kctx);
    pklen = sizeof(r.x25519_pk_raw);
    if (!EVP_PKEY_get_raw_public_key(r.x25519_sk, r.x25519_pk_raw, &pklen) || pklen != X25519_LEN) {
        DIE("Recipient X25519 pubkey export failed");
    }

    /* 3. Recipient native X25519MLKEM768 keypair */
    kctx = EVP_PKEY_CTX_new_from_name(r.rec_ctx.libctx, "X25519MLKEM768", NULL);
    if (!kctx || EVP_PKEY_keygen_init(kctx) <= 0 || EVP_PKEY_keygen(kctx, &r.hybrid_sk) <= 0) {
        DIE("Recipient X25519MLKEM768 keygen failed");
    }
    EVP_PKEY_CTX_free(kctx);
    pklen = sizeof(r.hybrid_pk_raw);
    if (!EVP_PKEY_get_octet_string_param(r.hybrid_sk, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                         r.hybrid_pk_raw, pklen, &pklen)
        || pklen != (MLKEM768_PK_LEN + X25519_LEN)) {
        DIE("Recipient X25519MLKEM768 pubkey export failed");
    }
    return r;
}

static void recipient_bundle_free(RecipientBundle *r) {
    EVP_PKEY_free(r->mlkem_sk);
    EVP_PKEY_free(r->x25519_sk);
    EVP_PKEY_free(r->hybrid_sk);
    seeded_libctx_free(&r->rec_ctx);
}

typedef enum {
    CFG_SHARED = 0,
    CFG_SHAM_OVERRIDE = 1,
    CFG_ISOLATED_LIBCTX = 2,
    CFG_NATIVE_HYBRID = 3
} ConfigKind;

static const char *config_name(ConfigKind cfg) {
    switch (cfg) {
        case CFG_SHARED:          return "OSSL-Shared";
        case CFG_SHAM_OVERRIDE:   return "OSSL-ShamOverride";
        case CFG_ISOLATED_LIBCTX: return "OSSL-IsolatedLibCtx";
        case CFG_NATIVE_HYBRID:   return "OSSL-NativeHybrid";
        default: DIE("Unknown config");
    }
}

typedef struct {
    char sha_origin[65];
    char sha_peer[65];
    char sha_wire[65];
    char sha_secret[65];
    int origin_reached;
    int peer_reached;
    int decaps_ok;
} TraceResult;

static TraceResult run_single_trace(
    ConfigKind cfg,
    const RecipientBundle *rec,
    int pair_idx,
    int state_origin,
    int state_peer
) {
    TraceResult out;
    memset(&out, 0, sizeof(out));

    uint8_t ent_o[48], nonce_o[16], ent_p[48], nonce_p[16];
    derive_seed_material(config_name(cfg), "origin", pair_idx, state_origin, ent_o, nonce_o);
    derive_seed_material(config_name(cfg), "peer",   pair_idx, state_peer,   ent_p, nonce_p);

    SeededLibCtx ctx_o = seeded_libctx_new(ent_o, nonce_o);
    SeededLibCtx ctx_p;
    memset(&ctx_p, 0, sizeof(ctx_p));
    int has_peer_ctx = (cfg == CFG_SHAM_OVERRIDE || cfg == CFG_ISOLATED_LIBCTX || cfg == CFG_NATIVE_HYBRID);
    if (has_peer_ctx) {
        ctx_p = seeded_libctx_new(ent_p, nonce_p);
    }

    uint8_t ct_origin[MLKEM768_CT_LEN];
    uint8_t ct_peer[X25519_LEN];
    uint8_t wire[HYBRID_CT_LEN];
    uint8_t ss_combined[HYBRID_SS_LEN];
    uint8_t hkdf_secret[HKDF_OUT_LEN];
    uint8_t dec_ss_combined[HYBRID_SS_LEN];
    uint8_t dec_hkdf_secret[HKDF_OUT_LEN];

    if (cfg == CFG_NATIVE_HYBRID) {
        /*
         * Load recipient X25519MLKEM768 public key inside ctx_o.libctx.
         * Upstream OpenSSL 3.5 providers/implementations/kem/mlx_kem.c executes
         * both ML-KEM-768 encapsulation and X25519 ephemeral keygen on key->libctx,
         * even if a separate ctx_p.libctx is provided to EVP_PKEY_CTX_new_from_pkey!
         */
        EVP_PKEY_CTX *fctx = EVP_PKEY_CTX_new_from_name(ctx_o.libctx, "X25519MLKEM768", NULL);
        if (!fctx || EVP_PKEY_fromdata_init(fctx) <= 0) DIE("fromdata_init X25519MLKEM768 failed");
        OSSL_PARAM pub_params[] = {
            OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                (void *)rec->hybrid_pk_raw, sizeof(rec->hybrid_pk_raw)),
            OSSL_PARAM_construct_end()
        };
        EVP_PKEY *hpub = NULL;
        if (EVP_PKEY_fromdata(fctx, &hpub, EVP_PKEY_PUBLIC_KEY, pub_params) <= 0 || !hpub) {
            DIE("EVP_PKEY_fromdata X25519MLKEM768 pubkey failed");
        }
        EVP_PKEY_CTX_free(fctx);

        /* Single-call upstream X25519MLKEM768 encapsulation bound to ctx_o.libctx */
        EVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new_from_pkey(ctx_o.libctx, hpub, NULL);
        if (!ectx || EVP_PKEY_encapsulate_init(ectx, NULL) <= 0) {
            DIE("X25519MLKEM768 encapsulate_init failed");
        }
        size_t clen = sizeof(wire), slen = sizeof(ss_combined);
        if (EVP_PKEY_encapsulate(ectx, wire, &clen, ss_combined, &slen) <= 0
            || clen != HYBRID_CT_LEN || slen != HYBRID_SS_LEN) {
            DIE("X25519MLKEM768 encapsulate failed");
        }
        EVP_PKEY_CTX_free(ectx);
        EVP_PKEY_free(hpub);

        /* In OpenSSL 3.5 mlx_kmgmt.c (ml_kem_slot=0): wire[0..1087]=ML-KEM-768, wire[1088..1119]=X25519 */
        memcpy(ct_origin, wire, MLKEM768_CT_LEN);
        memcpy(ct_peer, wire + MLKEM768_CT_LEN, X25519_LEN);
        derive_hkdf_sha256(ctx_o.libctx, ss_combined, HYBRID_SS_LEN, pair_idx, hkdf_secret);

        /* Honest decapsulation via recipient hybrid private key */
        EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new_from_pkey(rec->rec_ctx.libctx, rec->hybrid_sk, NULL);
        if (!dctx || EVP_PKEY_decapsulate_init(dctx, NULL) <= 0) {
            DIE("X25519MLKEM768 decapsulate_init failed");
        }
        size_t dslen = sizeof(dec_ss_combined);
        if (EVP_PKEY_decapsulate(dctx, dec_ss_combined, &dslen, wire, HYBRID_CT_LEN) <= 0
            || dslen != HYBRID_SS_LEN) {
            DIE("X25519MLKEM768 decapsulate failed");
        }
        EVP_PKEY_CTX_free(dctx);
        derive_hkdf_sha256(rec->rec_ctx.libctx, dec_ss_combined, HYBRID_SS_LEN, pair_idx, dec_hkdf_secret);

        out.decaps_ok = (memcmp(ss_combined, dec_ss_combined, HYBRID_SS_LEN) == 0
                         && memcmp(hkdf_secret, dec_hkdf_secret, HKDF_OUT_LEN) == 0) ? 1 : 0;
        if (!out.decaps_ok) DIE("Native hybrid decapsulation mismatch");
    } else {
        /* 1. Origin: ML-KEM-768 encapsulation inside ctx_o.libctx */
        EVP_PKEY_CTX *fctx = EVP_PKEY_CTX_new_from_name(ctx_o.libctx, "ML-KEM-768", NULL);
        if (!fctx || EVP_PKEY_fromdata_init(fctx) <= 0) DIE("fromdata_init ML-KEM-768 failed");
        OSSL_PARAM pub_params[] = {
            OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                (void *)rec->mlkem_pk_raw, MLKEM768_PK_LEN),
            OSSL_PARAM_construct_end()
        };
        EVP_PKEY *mpub = NULL;
        if (EVP_PKEY_fromdata(fctx, &mpub, EVP_PKEY_PUBLIC_KEY, pub_params) <= 0 || !mpub) {
            DIE("EVP_PKEY_fromdata ML-KEM-768 pubkey failed");
        }
        EVP_PKEY_CTX_free(fctx);

        EVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new_from_pkey(ctx_o.libctx, mpub, NULL);
        if (!ectx || EVP_PKEY_encapsulate_init(ectx, NULL) <= 0) {
            DIE("ML-KEM-768 encapsulate_init failed");
        }
        size_t clen = MLKEM768_CT_LEN, slen = MLKEM768_SS_LEN;
        if (EVP_PKEY_encapsulate(ectx, ct_origin, &clen, ss_combined, &slen) <= 0
            || clen != MLKEM768_CT_LEN || slen != MLKEM768_SS_LEN) {
            DIE("ML-KEM-768 encapsulate failed");
        }
        EVP_PKEY_CTX_free(ectx);
        EVP_PKEY_free(mpub);

        /* 2. Peer: X25519 ephemeral keygen + ECDH derive */
        OSSL_LIB_CTX *prev_default = NULL;
        OSSL_LIB_CTX *x_libctx = NULL;
        if (cfg == CFG_SHARED) {
            x_libctx = ctx_o.libctx;
        } else if (cfg == CFG_SHAM_OVERRIDE) {
            /*
             * Realistic OpenSSL 3.x migration mistake: caller instantiates and seeds
             * a dedicated peer OSSL_LIB_CTX (ctx_p.libctx) intending isolation, yet
             * invokes EVP_PKEY_CTX_new_from_name(NULL, "X25519", NULL) which resolves
             * to the process-default OSSL_LIB_CTX (ctx_o.libctx), leaving ctx_p unreached!
             */
            prev_default = OSSL_LIB_CTX_set0_default(ctx_o.libctx);
            x_libctx = NULL; /* passes NULL => default OSSL_LIB_CTX */
        } else if (cfg == CFG_ISOLATED_LIBCTX) {
            x_libctx = ctx_p.libctx;
        }

        EVP_PKEY_CTX *xctx = EVP_PKEY_CTX_new_from_name(x_libctx, "X25519", NULL);
        EVP_PKEY *eph_x = NULL;
        if (!xctx || EVP_PKEY_keygen_init(xctx) <= 0 || EVP_PKEY_keygen(xctx, &eph_x) <= 0 || !eph_x) {
            DIE("X25519 ephemeral keygen failed");
        }
        EVP_PKEY_CTX_free(xctx);

        size_t xpublen = X25519_LEN;
        if (!EVP_PKEY_get_raw_public_key(eph_x, ct_peer, &xpublen) || xpublen != X25519_LEN) {
            DIE("X25519 ephemeral pubkey export failed");
        }

        EVP_PKEY *rec_xpub = EVP_PKEY_new_raw_public_key_ex(x_libctx, "X25519", NULL,
                                                            rec->x25519_pk_raw, X25519_LEN);
        if (!rec_xpub) DIE("EVP_PKEY_new_raw_public_key_ex X25519 failed");
        EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new_from_pkey(x_libctx, eph_x, NULL);
        size_t xsslen = X25519_LEN;
        if (!dctx || EVP_PKEY_derive_init(dctx) <= 0
            || EVP_PKEY_derive_set_peer(dctx, rec_xpub) <= 0
            || EVP_PKEY_derive(dctx, ss_combined + MLKEM768_SS_LEN, &xsslen) <= 0
            || xsslen != X25519_LEN) {
            DIE("Sender X25519 derive failed");
        }
        EVP_PKEY_CTX_free(dctx);
        EVP_PKEY_free(rec_xpub);
        EVP_PKEY_free(eph_x);

        if (cfg == CFG_SHAM_OVERRIDE) {
            OSSL_LIB_CTX_set0_default(prev_default);
        }

        memcpy(wire, ct_origin, MLKEM768_CT_LEN);
        memcpy(wire + MLKEM768_CT_LEN, ct_peer, X25519_LEN);
        derive_hkdf_sha256(ctx_o.libctx, ss_combined, HYBRID_SS_LEN, pair_idx, hkdf_secret);

        /* 3. Honest recipient decapsulation (ML-KEM-768 + X25519 + HKDF-SHA256) */
        EVP_PKEY_CTX *mdec = EVP_PKEY_CTX_new_from_pkey(rec->rec_ctx.libctx, rec->mlkem_sk, NULL);
        size_t mslen = MLKEM768_SS_LEN;
        if (!mdec || EVP_PKEY_decapsulate_init(mdec, NULL) <= 0
            || EVP_PKEY_decapsulate(mdec, dec_ss_combined, &mslen, ct_origin, MLKEM768_CT_LEN) <= 0
            || mslen != MLKEM768_SS_LEN) {
            DIE("Recipient ML-KEM-768 decapsulate failed");
        }
        EVP_PKEY_CTX_free(mdec);

        EVP_PKEY *sender_xpub = EVP_PKEY_new_raw_public_key_ex(rec->rec_ctx.libctx, "X25519", NULL,
                                                               ct_peer, X25519_LEN);
        if (!sender_xpub) DIE("Recipient load sender X25519 pubkey failed");
        EVP_PKEY_CTX *xdec = EVP_PKEY_CTX_new_from_pkey(rec->rec_ctx.libctx, rec->x25519_sk, NULL);
        size_t rxsslen = X25519_LEN;
        if (!xdec || EVP_PKEY_derive_init(xdec) <= 0
            || EVP_PKEY_derive_set_peer(xdec, sender_xpub) <= 0
            || EVP_PKEY_derive(xdec, dec_ss_combined + MLKEM768_SS_LEN, &rxsslen) <= 0
            || rxsslen != X25519_LEN) {
            DIE("Recipient X25519 derive failed");
        }
        EVP_PKEY_CTX_free(xdec);
        EVP_PKEY_free(sender_xpub);

        derive_hkdf_sha256(rec->rec_ctx.libctx, dec_ss_combined, HYBRID_SS_LEN, pair_idx, dec_hkdf_secret);
        out.decaps_ok = (memcmp(ss_combined, dec_ss_combined, HYBRID_SS_LEN) == 0
                         && memcmp(hkdf_secret, dec_hkdf_secret, HKDF_OUT_LEN) == 0) ? 1 : 0;
        if (!out.decaps_ok) DIE("Component hybrid decapsulation mismatch");
    }

    /* Probe exact DRBG state advancement before freeing contexts */
    out.origin_reached = seeded_libctx_was_reached(&ctx_o);
    out.peer_reached = has_peer_ctx ? seeded_libctx_was_reached(&ctx_p) : 0;

    sha256_hex(ct_origin, MLKEM768_CT_LEN, out.sha_origin);
    sha256_hex(ct_peer, X25519_LEN, out.sha_peer);
    sha256_hex(wire, HYBRID_CT_LEN, out.sha_wire);
    sha256_hex(hkdf_secret, HKDF_OUT_LEN, out.sha_secret);

    if (has_peer_ctx) seeded_libctx_free(&ctx_p);
    seeded_libctx_free(&ctx_o);
    return out;
}

/*
 * Additional upstream OpenSSL 3.5 architectural probe:
 * Verify directly whether passing a distinct peer OSSL_LIB_CTX into
 * EVP_PKEY_CTX_new_from_pkey(ctx_p.libctx, hpub_loaded_in_ctx_o, NULL)
 * still consumes ctx_o.libctx (key->libctx) inside mlx_kem.c!
 */
typedef struct {
    int key_owner_ctx_reached;
    int caller_op_ctx_reached;
    int both_components_coupled_to_single_ctx;
} MlxLibCtxProbe;

static MlxLibCtxProbe probe_mlx_key_libctx_binding(void) {
    MlxLibCtxProbe res = {0, 0, 0};
    RecipientBundle rec = recipient_bundle_new(99);
    uint8_t ent_o[48], nonce_o[16], ent_p[48], nonce_p[16];
    derive_seed_material("mlx_probe", "origin", 99, 1, ent_o, nonce_o);
    derive_seed_material("mlx_probe", "peer",   99, 2, ent_p, nonce_p);
    SeededLibCtx ctx_o = seeded_libctx_new(ent_o, nonce_o);
    SeededLibCtx ctx_p = seeded_libctx_new(ent_p, nonce_p);

    EVP_PKEY_CTX *fctx = EVP_PKEY_CTX_new_from_name(ctx_o.libctx, "X25519MLKEM768", NULL);
    if (!fctx || EVP_PKEY_fromdata_init(fctx) <= 0) DIE("mlx probe fromdata_init failed");
    OSSL_PARAM pub_params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
            (void *)rec.hybrid_pk_raw, sizeof(rec.hybrid_pk_raw)),
        OSSL_PARAM_construct_end()
    };
    EVP_PKEY *hpub = NULL;
    if (EVP_PKEY_fromdata(fctx, &hpub, EVP_PKEY_PUBLIC_KEY, pub_params) <= 0 || !hpub) {
        DIE("mlx probe fromdata failed");
    }
    EVP_PKEY_CTX_free(fctx);

    /* Pass ctx_p.libctx to EVP_PKEY_CTX_new_from_pkey while hpub was created in ctx_o.libctx */
    EVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new_from_pkey(ctx_p.libctx, hpub, NULL);
    if (!ectx || EVP_PKEY_encapsulate_init(ectx, NULL) <= 0) DIE("mlx probe encap_init failed");
    uint8_t wire[HYBRID_CT_LEN], ss[HYBRID_SS_LEN];
    size_t clen = sizeof(wire), slen = sizeof(ss);
    if (EVP_PKEY_encapsulate(ectx, wire, &clen, ss, &slen) <= 0) DIE("mlx probe encap failed");
    EVP_PKEY_CTX_free(ectx);
    EVP_PKEY_free(hpub);

    res.key_owner_ctx_reached = seeded_libctx_was_reached(&ctx_o);
    res.caller_op_ctx_reached = seeded_libctx_was_reached(&ctx_p);
    /* Exactly one context is consumed (never split across ctx_o and ctx_p) */
    res.both_components_coupled_to_single_ctx =
        ((res.key_owner_ctx_reached + res.caller_op_ctx_reached) == 1) ? 1 : 0;

    seeded_libctx_free(&ctx_p);
    seeded_libctx_free(&ctx_o);
    recipient_bundle_free(&rec);
    return res;
}

typedef enum {
    REC_R0_NOMINAL = 0,
    REC_R1_ORIGIN_ROLLBACK = 1,
    REC_R3_PEER_ROLLBACK = 2,
    REC_R4_DUAL_ROLLBACK = 3
} RecipeKind;

static const char *recipe_name(RecipeKind r) {
    switch (r) {
        case REC_R0_NOMINAL:         return "r0_nominal";
        case REC_R1_ORIGIN_ROLLBACK: return "r1_origin_rollback";
        case REC_R3_PEER_ROLLBACK:   return "r3_peer_rollback";
        case REC_R4_DUAL_ROLLBACK:   return "r4_dual_rollback";
        default: DIE("Unknown recipe");
    }
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <output_dir>\n", argv[0]);
        return 1;
    }
    const char *out_dir = argv[1];
    const char *ossl_ver = OpenSSL_version(OPENSSL_VERSION);

    char trials_path[512], summary_path[512], probe_path[512];
    snprintf(trials_path, sizeof(trials_path), "%s/openssl35_diagnostic_trials.csv", out_dir);
    snprintf(summary_path, sizeof(summary_path), "%s/openssl35_summary.csv", out_dir);
    snprintf(probe_path, sizeof(probe_path), "%s/openssl35_upstream_probe.json", out_dir);

    FILE *ft = fopen(trials_path, "w");
    FILE *fs = fopen(summary_path, "w");
    if (!ft || !fs) DIE("Failed to open output CSV files");

    fprintf(ft, "library,openssl_version,config,recipe,pair_idx,"
                "origin_fresh,peer_fresh,wire_fresh,secret_fresh,"
                "direct_peer_invariance,direct_origin_invariance,"
                "origin_intervention_effective,peer_intervention_effective,"
                "origin_libctx_reached,peer_libctx_reached,"
                "decaps_ok_anchor,decaps_ok_comp,"
                "origin_ct_bytes,peer_ct_bytes,wire_bytes,secret_bytes,"
                "sha256_origin_a,sha256_origin_b,sha256_peer_a,sha256_peer_b,"
                "sha256_wire_a,sha256_wire_b,sha256_secret_a,sha256_secret_b\n");

    fprintf(fs, "library,openssl_version,config,recipe,n_pairs,"
                "origin_fresh_n,peer_fresh_n,wire_fresh_n,secret_fresh_n,"
                "direct_peer_invariance_n,direct_origin_invariance_n,"
                "origin_intervention_effective_n,peer_intervention_effective_n,"
                "origin_libctx_reached_n,peer_libctx_reached_n,"
                "decaps_ok_n,decaps_total_n\n");

    /* Pre-generate fixed recipient bundles per pair_idx 1..NUM_PAIRS */
    RecipientBundle recipients[NUM_PAIRS];
    for (int i = 0; i < NUM_PAIRS; i++) {
        recipients[i] = recipient_bundle_new(i + 1);
    }

    for (int c = 0; c < 4; c++) {
        ConfigKind cfg = (ConfigKind)c;

        /* First run nominal r0 and cache tau^b digests for direct counterfactual noninterference */
        TraceResult nominal_comp[NUM_PAIRS];
        memset(nominal_comp, 0, sizeof(nominal_comp));

        for (int r = 0; r < 4; r++) {
            RecipeKind rec = (RecipeKind)r;
            int sum_of = 0, sum_pf = 0, sum_wf = 0, sum_sf = 0;
            int sum_dpi = 0, sum_doi = 0, sum_oie = 0, sum_pie = 0;
            int sum_or = 0, sum_pr = 0, sum_dec = 0;

            for (int i = 0; i < NUM_PAIRS; i++) {
                int pair_idx = i + 1;
                int s_o_a = 100 + pair_idx * 10 + 1;
                int s_p_a = 200 + pair_idx * 10 + 1;
                int s_o_b = 100 + pair_idx * 10 + 2;
                int s_p_b = 200 + pair_idx * 10 + 2;

                if (rec == REC_R1_ORIGIN_ROLLBACK) {
                    s_o_b = s_o_a; /* R_o: rollback origin root to anchor */
                } else if (rec == REC_R3_PEER_ROLLBACK) {
                    s_p_b = s_p_a; /* R_p: rollback peer root to anchor */
                } else if (rec == REC_R4_DUAL_ROLLBACK) {
                    s_o_b = s_o_a;
                    s_p_b = s_p_a; /* R_{o,p}: rollback both roots */
                }

                TraceResult ta = run_single_trace(cfg, &recipients[i], pair_idx, s_o_a, s_p_a);
                TraceResult tb = run_single_trace(cfg, &recipients[i], pair_idx, s_o_b, s_p_b);

                if (rec == REC_R0_NOMINAL) {
                    nominal_comp[i] = tb;
                }

                int of = (strcmp(ta.sha_origin, tb.sha_origin) != 0) ? 1 : 0;
                int pf = (strcmp(ta.sha_peer,   tb.sha_peer)   != 0) ? 1 : 0;
                int wf = (strcmp(ta.sha_wire,   tb.sha_wire)   != 0) ? 1 : 0;
                int sf = (strcmp(ta.sha_secret, tb.sha_secret) != 0) ? 1 : 0;

                /* Direct Counterfactual Noninterference against nominal comparison trace tau^b */
                int dpi = -1; /* Y_p(R_o(tau^b)) == Y_p(tau^b) on r1 */
                int doi = -1; /* Y_o(R_p(tau^b)) == Y_o(tau^b) on r3 */
                int oie = -1; /* origin rollback took effect: Y_o(R_o(tau^b)) == Y_o(tau^a) != Y_o(tau^b) */
                int pie = -1; /* peer rollback took effect: Y_p(R_p(tau^b)) == Y_p(tau^a) != Y_p(tau^b) */

                if (rec == REC_R1_ORIGIN_ROLLBACK) {
                    dpi = (strcmp(tb.sha_peer, nominal_comp[i].sha_peer) == 0) ? 1 : 0;
                    oie = (strcmp(tb.sha_origin, ta.sha_origin) == 0
                           && strcmp(tb.sha_origin, nominal_comp[i].sha_origin) != 0) ? 1 : 0;
                    sum_dpi += dpi;
                    sum_oie += oie;
                } else if (rec == REC_R3_PEER_ROLLBACK) {
                    doi = (strcmp(tb.sha_origin, nominal_comp[i].sha_origin) == 0) ? 1 : 0;
                    pie = (strcmp(tb.sha_peer, ta.sha_peer) == 0
                           && strcmp(tb.sha_peer, nominal_comp[i].sha_peer) != 0) ? 1 : 0;
                    sum_doi += doi;
                    sum_pie += pie;
                }

                int o_reached = (ta.origin_reached && tb.origin_reached) ? 1 : 0;
                int p_reached = (ta.peer_reached && tb.peer_reached) ? 1 : 0;

                sum_of += of;
                sum_pf += pf;
                sum_wf += wf;
                sum_sf += sf;
                sum_or += o_reached;
                sum_pr += p_reached;
                sum_dec += ta.decaps_ok + tb.decaps_ok;

                char dpi_s[16], doi_s[16], oie_s[16], pie_s[16];
                if (dpi >= 0) snprintf(dpi_s, sizeof(dpi_s), "%d", dpi); else strcpy(dpi_s, "NA");
                if (doi >= 0) snprintf(doi_s, sizeof(doi_s), "%d", doi); else strcpy(doi_s, "NA");
                if (oie >= 0) snprintf(oie_s, sizeof(oie_s), "%d", oie); else strcpy(oie_s, "NA");
                if (pie >= 0) snprintf(pie_s, sizeof(pie_s), "%d", pie); else strcpy(pie_s, "NA");

                fprintf(ft, "openssl35,\"%s\",%s,%s,%d,"
                            "%d,%d,%d,%d,%s,%s,%s,%s,%d,%d,%d,%d,"
                            "%d,%d,%d,%d,%s,%s,%s,%s,%s,%s,%s,%s\n",
                        ossl_ver, config_name(cfg), recipe_name(rec), pair_idx,
                        of, pf, wf, sf, dpi_s, doi_s, oie_s, pie_s,
                        o_reached, p_reached, ta.decaps_ok, tb.decaps_ok,
                        MLKEM768_CT_LEN, X25519_LEN, HYBRID_CT_LEN, HKDF_OUT_LEN,
                        ta.sha_origin, tb.sha_origin, ta.sha_peer, tb.sha_peer,
                        ta.sha_wire, tb.sha_wire, ta.sha_secret, tb.sha_secret);
            }

            char dpi_sum[16], doi_sum[16], oie_sum[16], pie_sum[16];
            if (rec == REC_R1_ORIGIN_ROLLBACK) {
                snprintf(dpi_sum, sizeof(dpi_sum), "%d", sum_dpi);
                snprintf(oie_sum, sizeof(oie_sum), "%d", sum_oie);
                strcpy(doi_sum, "NA");
                strcpy(pie_sum, "NA");
            } else if (rec == REC_R3_PEER_ROLLBACK) {
                strcpy(dpi_sum, "NA");
                strcpy(oie_sum, "NA");
                snprintf(doi_sum, sizeof(doi_sum), "%d", sum_doi);
                snprintf(pie_sum, sizeof(pie_sum), "%d", sum_pie);
            } else {
                strcpy(dpi_sum, "NA");
                strcpy(doi_sum, "NA");
                strcpy(oie_sum, "NA");
                strcpy(pie_sum, "NA");
            }

            fprintf(fs, "openssl35,\"%s\",%s,%s,%d,"
                        "%d,%d,%d,%d,%s,%s,%s,%s,%d,%d,%d,%d\n",
                    ossl_ver, config_name(cfg), recipe_name(rec), NUM_PAIRS,
                    sum_of, sum_pf, sum_wf, sum_sf,
                    dpi_sum, doi_sum, oie_sum, pie_sum,
                    sum_or, sum_pr, sum_dec, NUM_PAIRS * 2);
        }
    }

    MlxLibCtxProbe mlx_probe = probe_mlx_key_libctx_binding();
    FILE *fp = fopen(probe_path, "w");
    if (!fp) DIE("Failed to open openssl35_upstream_probe.json");
    fprintf(fp, "{\n"
                "  \"openssl_version\": \"%s\",\n"
                "  \"native_hybrid_scheme\": \"X25519MLKEM768\",\n"
                "  \"ml_kem_slot\": 0,\n"
                "  \"origin_ct_bytes\": %d,\n"
                "  \"peer_ct_bytes\": %d,\n"
                "  \"combined_ct_bytes\": %d,\n"
                "  \"combined_ss_bytes\": %d,\n"
                "  \"cross_libctx_probe_key_owner_ctx_reached\": %s,\n"
                "  \"cross_libctx_probe_caller_op_ctx_reached\": %s,\n"
                "  \"both_components_coupled_to_single_libctx\": %s,\n"
                "  \"upstream_source_location\": \"providers/implementations/kem/mlx_kem.c:mlx_kem_encapsulate\"\n"
                "}\n",
            ossl_ver, MLKEM768_CT_LEN, X25519_LEN, HYBRID_CT_LEN, HYBRID_SS_LEN,
            mlx_probe.key_owner_ctx_reached ? "true" : "false",
            mlx_probe.caller_op_ctx_reached ? "true" : "false",
            mlx_probe.both_components_coupled_to_single_ctx ? "true" : "false");
    fclose(fp);

    for (int i = 0; i < NUM_PAIRS; i++) {
        recipient_bundle_free(&recipients[i]);
    }
    fclose(ft);
    fclose(fs);

    printf("OpenSSL 3.5 diagnostic completed successfully (%s). key_owner_reached=%d caller_op_reached=%d single_ctx_coupled=%d\n",
           ossl_ver, mlx_probe.key_owner_ctx_reached, mlx_probe.caller_op_ctx_reached,
           mlx_probe.both_components_coupled_to_single_ctx);
    return 0;
}
