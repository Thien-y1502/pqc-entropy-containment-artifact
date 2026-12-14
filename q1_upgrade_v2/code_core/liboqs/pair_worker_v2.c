// SPDX-License-Identifier: MIT
// PQC24 TIFS v2 liboqs dual-PQC worker (ML-KEM-768 + HQC-3, liboqs 0.16.0).
// Controlled software entropy containment & direct counterfactual noninterference
// oracle with real RFC 5869 HKDF-SHA256 combined shared secret derivation and
// FIPS 180-4 SHA-256 artifact/input digests.

#include <oqs/oqs.h>
#include "sha2.h"
#include "sha3.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_RNG_CAPTURE 4096

static uint8_t rng_seed[32];
static uint64_t rng_call = 0;
static bool rng_flip_active = false;
static size_t rng_flip_offset = 0;
static uint8_t rng_capture_buf[MAX_RNG_CAPTURE];
static size_t rng_capture_len = 0;

static void u64le(uint8_t out[8], uint64_t value) {
    for (size_t i = 0; i < 8; i++) {
        out[i] = (uint8_t) (value >> (8 * i));
    }
}

static void sha256_bytes(const uint8_t *in, size_t in_len, uint8_t out[32]) {
    OQS_SHA2_sha256(out, in, in_len);
}

static void sha256_hex(const uint8_t *in, size_t in_len, char out[65]) {
    uint8_t digest[32];
    static const char hex[] = "0123456789abcdef";
    sha256_bytes(in, in_len, digest);
    for (size_t i = 0; i < 32; i++) {
        out[i * 2] = hex[digest[i] >> 4];
        out[i * 2 + 1] = hex[digest[i] & 0x0f];
    }
    out[64] = '\0';
    OQS_MEM_cleanse(digest, sizeof(digest));
}

// RFC 2104 HMAC-SHA256 using liboqs OQS_SHA2_sha256.
static void hmac_sha256(const uint8_t *key, size_t key_len,
                        const uint8_t *msg, size_t msg_len,
                        uint8_t out[32]) {
    uint8_t k_block[64];
    memset(k_block, 0, sizeof(k_block));
    if (key_len > 64) {
        sha256_bytes(key, key_len, k_block);
    } else if (key_len > 0) {
        memcpy(k_block, key, key_len);
    }

    uint8_t ipad[64], opad[64];
    for (size_t i = 0; i < 64; i++) {
        ipad[i] = k_block[i] ^ 0x36;
        opad[i] = k_block[i] ^ 0x5c;
    }

    uint8_t *inner_buf = OQS_MEM_malloc(64 + msg_len);
    if (inner_buf == NULL) {
        fprintf(stderr, "hmac inner_buf allocation failed\n");
        exit(EXIT_FAILURE);
    }
    memcpy(inner_buf, ipad, 64);
    if (msg_len > 0) {
        memcpy(inner_buf + 64, msg, msg_len);
    }
    uint8_t inner_hash[32];
    sha256_bytes(inner_buf, 64 + msg_len, inner_hash);
    OQS_MEM_secure_free(inner_buf, 64 + msg_len);

    uint8_t outer_buf[96];
    memcpy(outer_buf, opad, 64);
    memcpy(outer_buf + 64, inner_hash, 32);
    sha256_bytes(outer_buf, sizeof(outer_buf), out);

    OQS_MEM_cleanse(k_block, sizeof(k_block));
    OQS_MEM_cleanse(ipad, sizeof(ipad));
    OQS_MEM_cleanse(opad, sizeof(opad));
    OQS_MEM_cleanse(inner_hash, sizeof(inner_hash));
    OQS_MEM_cleanse(outer_buf, sizeof(outer_buf));
}

// RFC 5869 HKDF-SHA256 (Extract + Expand).
static void hkdf_sha256(const uint8_t *salt, size_t salt_len,
                        const uint8_t *ikm, size_t ikm_len,
                        const uint8_t *info, size_t info_len,
                        uint8_t *okm, size_t okm_len) {
    uint8_t zero_salt[32];
    memset(zero_salt, 0, sizeof(zero_salt));
    const uint8_t *eff_salt = (salt != NULL && salt_len > 0) ? salt : zero_salt;
    size_t eff_salt_len = (salt != NULL && salt_len > 0) ? salt_len : sizeof(zero_salt);

    uint8_t prk[32];
    hmac_sha256(eff_salt, eff_salt_len, ikm, ikm_len, prk);

    uint8_t t[32];
    size_t t_len = 0;
    size_t produced = 0;
    uint8_t counter = 1;

    uint8_t *expand_in = OQS_MEM_malloc(32 + info_len + 1);
    if (expand_in == NULL) {
        fprintf(stderr, "hkdf expand_in allocation failed\n");
        exit(EXIT_FAILURE);
    }

    while (produced < okm_len) {
        if (counter == 0) {
            fprintf(stderr, "hkdf counter overflow\n");
            exit(EXIT_FAILURE);
        }
        size_t pos = 0;
        if (t_len > 0) {
            memcpy(expand_in + pos, t, t_len);
            pos += t_len;
        }
        if (info_len > 0) {
            memcpy(expand_in + pos, info, info_len);
            pos += info_len;
        }
        expand_in[pos++] = counter++;
        hmac_sha256(prk, sizeof(prk), expand_in, pos, t);
        t_len = 32;
        size_t take = okm_len - produced;
        if (take > 32) {
            take = 32;
        }
        memcpy(okm + produced, t, take);
        produced += take;
    }

    OQS_MEM_secure_free(expand_in, 32 + info_len + 1);
    OQS_MEM_cleanse(prk, sizeof(prk));
    OQS_MEM_cleanse(t, sizeof(t));
}

// Verify RFC 5869 Appendix A.1 Test Case 1 (fail-closed self-test).
static bool verify_rfc5869_test_case_1(void) {
    uint8_t ikm[22];
    memset(ikm, 0x0b, sizeof(ikm));
    const uint8_t salt[13] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
        0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c
    };
    const uint8_t info[10] = {
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9
    };
    const uint8_t expected[42] = {
        0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a,
        0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f, 0x2a,
        0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c,
        0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4, 0xc5, 0xbf,
        0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18,
        0x58, 0x65
    };
    uint8_t actual[42];
    hkdf_sha256(salt, sizeof(salt), ikm, sizeof(ikm), info, sizeof(info), actual, sizeof(actual));
    return memcmp(actual, expected, sizeof(expected)) == 0;
}

static void controlled_randombytes(uint8_t *out, size_t outlen) {
    uint8_t input[48];
    uint8_t call_bytes[8];
    uint8_t len_bytes[8];
    memcpy(input, rng_seed, 32);
    u64le(call_bytes, rng_call++);
    u64le(len_bytes, (uint64_t) outlen);
    memcpy(input + 32, call_bytes, 8);
    memcpy(input + 40, len_bytes, 8);
    OQS_SHA3_shake256(out, outlen, input, sizeof(input));
    OQS_MEM_cleanse(input, sizeof(input));

    if (rng_flip_active && outlen > 2) {
        out[1 + (rng_flip_offset % (outlen - 2))] ^= 0xFF;
        rng_flip_active = false;
    } else if (rng_flip_active && outlen > 0) {
        out[rng_flip_offset % outlen] ^= 0xFF;
        rng_flip_active = false;
    }

    if (rng_capture_len + outlen > MAX_RNG_CAPTURE) {
        fprintf(stderr, "rng capture buffer overflow (%zu + %zu > %d)\n",
                rng_capture_len, outlen, MAX_RNG_CAPTURE);
        exit(EXIT_FAILURE);
    }
    memcpy(rng_capture_buf + rng_capture_len, out, outlen);
    rng_capture_len += outlen;
}

static void set_rng(const uint8_t seed[32], bool flip, size_t flip_offset) {
    memcpy(rng_seed, seed, 32);
    rng_call = 0;
    rng_flip_active = flip;
    rng_flip_offset = flip_offset;
    rng_capture_len = 0;
}

struct recipient {
    OQS_KEM *kem;
    uint8_t *public_key;
    uint8_t *secret_key;
};

static bool recipient_init(struct recipient *r, const char *alg) {
    memset(r, 0, sizeof(*r));
    r->kem = OQS_KEM_new(alg);
    if (r->kem == NULL) {
        return false;
    }
    r->public_key = OQS_MEM_malloc(r->kem->length_public_key);
    r->secret_key = OQS_MEM_malloc(r->kem->length_secret_key);
    if (r->public_key == NULL || r->secret_key == NULL) {
        return false;
    }
    uint8_t seed[32];
    char label[128];
    int n = snprintf(label, sizeof(label), "PQC24-LIBOQS-RECIPIENT-V2|%s", alg);
    if (n < 0 || (size_t) n >= sizeof(label)) {
        return false;
    }
    sha256_bytes((const uint8_t *) label, (size_t) n, seed);
    set_rng(seed, false, 0);
    OQS_MEM_cleanse(seed, sizeof(seed));
    return OQS_KEM_keypair(r->kem, r->public_key, r->secret_key) == OQS_SUCCESS;
}

static void recipient_free(struct recipient *r) {
    if (r->kem != NULL) {
        OQS_MEM_insecure_free(r->public_key);
        OQS_MEM_secure_free(r->secret_key, r->kem->length_secret_key);
        OQS_KEM_free(r->kem);
    }
    memset(r, 0, sizeof(*r));
}

static bool known(const char *val, const char *const *list, size_t count) {
    for (size_t i = 0; i < count; i++) {
        if (strcmp(val, list[i]) == 0) {
            return true;
        }
    }
    return false;
}

static void derive_seed(const char *architecture, const char *recipe,
                        const char *component, uint64_t trial_idx,
                        uint64_t anchor_idx, bool is_anchor,
                        uint8_t out[32]) {
    bool any_state_rb = !is_anchor && strcmp(recipe, "r0_nominal") != 0;
    bool origin_rb = !is_anchor && (
        strcmp(recipe, "r1_origin_rollback") == 0 ||
        strcmp(recipe, "r2_origin_and_context_rollback") == 0 ||
        strcmp(recipe, "r4_dual_state_rollback") == 0
    );
    bool peer_rb = !is_anchor && (
        strcmp(recipe, "r3_peer_only_rollback") == 0 ||
        strcmp(recipe, "r4_dual_state_rollback") == 0
    );
    bool ctx_rb = !is_anchor && strcmp(recipe, "r2_origin_and_context_rollback") == 0;

    uint64_t shared_idx = any_state_rb ? anchor_idx : trial_idx;
    uint64_t origin_idx = origin_rb ? anchor_idx : trial_idx;
    uint64_t peer_idx = peer_rb ? anchor_idx : trial_idx;
    uint64_t ctx_idx = ctx_rb ? anchor_idx : trial_idx;

    bool is_origin = strcmp(component, "ML-KEM-768") == 0;

    if (strcmp(architecture, "A4_HEDGED") == 0) {
        char key_label[128];
        int kn = snprintf(key_label, sizeof(key_label), "A4-protected-secret:%s", component);
        uint8_t prot_key[32];
        sha256_bytes((const uint8_t *) key_label, (size_t) kn, prot_key);

        char msg[256];
        int mn = snprintf(msg, sizeof(msg),
                          "PQC24-LIBOQS-HEDGE-V2|%s|raw=%llu|ctx=%llu",
                          component,
                          (unsigned long long) shared_idx,
                          (unsigned long long) ctx_idx);
        if (mn < 0 || (size_t) mn >= sizeof(msg)) {
            fprintf(stderr, "hedge buffer overflow\n");
            exit(EXIT_FAILURE);
        }
        hmac_sha256(prot_key, sizeof(prot_key), (const uint8_t *) msg, (size_t) mn, out);
        OQS_MEM_cleanse(prot_key, sizeof(prot_key));
        OQS_MEM_cleanse(msg, sizeof(msg));
        return;
    }

    uint64_t eff_idx = shared_idx;
    const char *domain = "shared";
    if (strcmp(architecture, "A0_SHARED") == 0) {
        domain = is_origin ? "A0-direct-mlkem" : "A0-direct-hqc3";
        eff_idx = shared_idx;
    } else if (strcmp(architecture, "A1_LABEL_ONLY") == 0) {
        domain = is_origin ? "A1-label:ML-KEM-768" : "A1-label:HQC-3";
        eff_idx = shared_idx;
    } else if (strcmp(architecture, "A2_GLOBAL_SPLIT_SHAM") == 0) {
        domain = is_origin ? "A2-sham-mlkem" : "A2-sham-hqc3";
        eff_idx = shared_idx;
    } else if (strcmp(architecture, "A3_ROLE_ROUTED") == 0) {
        domain = is_origin ? "A3-origin-mlkem-root" : "A3-peer-hqc3-root";
        eff_idx = is_origin ? origin_idx : peer_idx;
    } else {
        fprintf(stderr, "unknown architecture: %s\n", architecture);
        exit(EXIT_FAILURE);
    }

    char material[256];
    int len = snprintf(material, sizeof(material),
                       "PQC24-LIBOQS-SEED-V2|%s|%s|idx=%llu",
                       architecture, domain, (unsigned long long) eff_idx);
    if (len < 0 || (size_t) len >= sizeof(material)) {
        fprintf(stderr, "seed material overflow\n");
        exit(EXIT_FAILURE);
    }
    sha256_bytes((const uint8_t *) material, (size_t) len, out);
    OQS_MEM_cleanse(material, sizeof(material));
}

struct exec_record {
    uint64_t trial_index;
    const char *effective_recipe;
    char origin_input_sha256[65];
    char peer_input_sha256[65];
    size_t origin_input_bytes;
    size_t peer_input_bytes;
    char origin_output_sha256[65];
    char peer_output_sha256[65];
    char wire_output_sha256[65];
    char secret_output_sha256[65];
    char secret_shake256_sha256[65];
    bool agreement_ok;
};

static bool run_execution(const struct recipient *mlkem, const struct recipient *hqc,
                          const char *architecture, const char *recipe,
                          uint64_t trial_idx, uint64_t anchor_idx, bool is_anchor,
                          bool flip_origin, bool flip_peer, size_t flip_offset,
                          struct exec_record *rec) {
    memset(rec, 0, sizeof(*rec));
    rec->trial_index = trial_idx;
    rec->effective_recipe = is_anchor ? "r0_nominal" : recipe;

    uint8_t mlkem_seed[32], hqc_seed[32];
    derive_seed(architecture, recipe, "ML-KEM-768", trial_idx, anchor_idx, is_anchor, mlkem_seed);
    derive_seed(architecture, recipe, "HQC-3", trial_idx, anchor_idx, is_anchor, hqc_seed);

    size_t m_ct_len = mlkem->kem->length_ciphertext;
    size_t m_ss_len = mlkem->kem->length_shared_secret;
    size_t h_ct_len = hqc->kem->length_ciphertext;
    size_t h_ss_len = hqc->kem->length_shared_secret;

    uint8_t *m_ct = OQS_MEM_malloc(m_ct_len);
    uint8_t *m_ss = OQS_MEM_malloc(m_ss_len);
    uint8_t *m_dec = OQS_MEM_malloc(m_ss_len);
    uint8_t *h_ct = OQS_MEM_malloc(h_ct_len);
    uint8_t *h_ss = OQS_MEM_malloc(h_ss_len);
    uint8_t *h_dec = OQS_MEM_malloc(h_ss_len);
    if (!m_ct || !m_ss || !m_dec || !h_ct || !h_ss || !h_dec) {
        return false;
    }

    // 1. ML-KEM-768 encapsulation + decapsulation
    set_rng(mlkem_seed, flip_origin, flip_offset);
    OQS_STATUS m_enc_st = OQS_KEM_encaps(mlkem->kem, m_ct, m_ss, mlkem->public_key);
    rec->origin_input_bytes = rng_capture_len;
    sha256_hex(rng_capture_buf, rng_capture_len, rec->origin_input_sha256);
    OQS_STATUS m_dec_st = OQS_KEM_decaps(mlkem->kem, m_dec, m_ct, mlkem->secret_key);
    bool m_ok = (m_enc_st == OQS_SUCCESS) && (m_dec_st == OQS_SUCCESS) &&
                (memcmp(m_ss, m_dec, m_ss_len) == 0);

    // 2. HQC-3 encapsulation + decapsulation
    set_rng(hqc_seed, flip_peer, flip_offset);
    OQS_STATUS h_enc_st = OQS_KEM_encaps(hqc->kem, h_ct, h_ss, hqc->public_key);
    rec->peer_input_bytes = rng_capture_len;
    sha256_hex(rng_capture_buf, rng_capture_len, rec->peer_input_sha256);
    OQS_STATUS h_dec_st = OQS_KEM_decaps(hqc->kem, h_dec, h_ct, hqc->secret_key);
    bool h_ok = (h_enc_st == OQS_SUCCESS) && (h_dec_st == OQS_SUCCESS) &&
                (memcmp(h_ss, h_dec, h_ss_len) == 0);

    OQS_MEM_cleanse(mlkem_seed, sizeof(mlkem_seed));
    OQS_MEM_cleanse(hqc_seed, sizeof(hqc_seed));

    // 3. Component & wire ciphertext SHA-256 digests
    sha256_hex(m_ct, m_ct_len, rec->origin_output_sha256);
    sha256_hex(h_ct, h_ct_len, rec->peer_output_sha256);

    uint8_t *wire_ct = OQS_MEM_malloc(m_ct_len + h_ct_len);
    memcpy(wire_ct, m_ct, m_ct_len);
    memcpy(wire_ct + m_ct_len, h_ct, h_ct_len);
    sha256_hex(wire_ct, m_ct_len + h_ct_len, rec->wire_output_sha256);

    // 4. Combined shared secret K_est via RFC 5869 HKDF-SHA256(K_MLKEM || K_HQC)
    //    computed independently on encapsulator and decapsulator sides.
    size_t ikm_len = m_ss_len + h_ss_len;
    uint8_t *ikm_enc = OQS_MEM_malloc(ikm_len);
    uint8_t *ikm_dec = OQS_MEM_malloc(ikm_len);
    memcpy(ikm_enc, m_ss, m_ss_len);
    memcpy(ikm_enc + m_ss_len, h_ss, h_ss_len);
    memcpy(ikm_dec, m_dec, m_ss_len);
    memcpy(ikm_dec + m_ss_len, h_dec, h_ss_len);

    static const uint8_t hkdf_salt[] = "PQC24-TIFS-DUAL-PQC-SALT-V2";
    static const uint8_t hkdf_info[] = "ML-KEM-768||HQC-3||HKDF-SHA256";
    uint8_t k_est_enc[32], k_est_dec[32];
    hkdf_sha256(hkdf_salt, sizeof(hkdf_salt) - 1, ikm_enc, ikm_len,
                hkdf_info, sizeof(hkdf_info) - 1, k_est_enc, sizeof(k_est_enc));
    hkdf_sha256(hkdf_salt, sizeof(hkdf_salt) - 1, ikm_dec, ikm_len,
                hkdf_info, sizeof(hkdf_info) - 1, k_est_dec, sizeof(k_est_dec));

    // Also compute SHAKE256-32 combiner output for cross-check transparency.
    uint8_t k_shake_enc[32], k_shake_dec[32];
    OQS_SHA3_shake256(k_shake_enc, sizeof(k_shake_enc), ikm_enc, ikm_len);
    OQS_SHA3_shake256(k_shake_dec, sizeof(k_shake_dec), ikm_dec, ikm_len);

    bool combined_ok = (memcmp(k_est_enc, k_est_dec, sizeof(k_est_enc)) == 0) &&
                       (memcmp(k_shake_enc, k_shake_dec, sizeof(k_shake_enc)) == 0);
    rec->agreement_ok = m_ok && h_ok && combined_ok;
    sha256_hex(k_est_enc, sizeof(k_est_enc), rec->secret_output_sha256);
    sha256_hex(k_shake_enc, sizeof(k_shake_enc), rec->secret_shake256_sha256);

    OQS_MEM_insecure_free(m_ct);
    OQS_MEM_insecure_free(h_ct);
    OQS_MEM_insecure_free(wire_ct);
    OQS_MEM_secure_free(m_ss, m_ss_len);
    OQS_MEM_secure_free(m_dec, m_ss_len);
    OQS_MEM_secure_free(h_ss, h_ss_len);
    OQS_MEM_secure_free(h_dec, h_ss_len);
    OQS_MEM_secure_free(ikm_enc, ikm_len);
    OQS_MEM_secure_free(ikm_dec, ikm_len);
    OQS_MEM_cleanse(k_est_enc, sizeof(k_est_enc));
    OQS_MEM_cleanse(k_est_dec, sizeof(k_est_dec));
    OQS_MEM_cleanse(k_shake_enc, sizeof(k_shake_enc));
    OQS_MEM_cleanse(k_shake_dec, sizeof(k_shake_dec));

    return rec->agreement_ok;
}

static void print_exec_record(const struct exec_record *r) {
    printf("{\"trial_index\":%llu,", (unsigned long long) r->trial_index);
    printf("\"effective_recipe\":\"%s\",", r->effective_recipe);
    printf("\"origin_input_sha256\":\"%s\",", r->origin_input_sha256);
    printf("\"peer_input_sha256\":\"%s\",", r->peer_input_sha256);
    printf("\"origin_input_bytes\":%zu,", r->origin_input_bytes);
    printf("\"peer_input_bytes\":%zu,", r->peer_input_bytes);
    printf("\"origin_output_sha256\":\"%s\",", r->origin_output_sha256);
    printf("\"peer_output_sha256\":\"%s\",", r->peer_output_sha256);
    printf("\"wire_output_sha256\":\"%s\",", r->wire_output_sha256);
    printf("\"secret_output_sha256\":\"%s\",", r->secret_output_sha256);
    printf("\"secret_shake256_sha256\":\"%s\",", r->secret_shake256_sha256);
    printf("\"agreement_ok\":%s}", r->agreement_ok ? "true" : "false");
}

static int run_verify_roles(const struct recipient *mlkem, const struct recipient *hqc) {
    int trials = 8;
    int o_chg = 0, o_p_same = 0, p_chg = 0, p_o_same = 0, agree = 0;
    size_t o_bytes = 0, p_bytes = 0;
    for (int t = 0; t < trials; t++) {
        uint64_t idx = (uint64_t) (5000 + t);
        struct exec_record base, fo, fp;
        if (!run_execution(mlkem, hqc, "A3_ROLE_ROUTED", "r0_nominal", idx, idx, true, false, false, 0, &base) ||
            !run_execution(mlkem, hqc, "A3_ROLE_ROUTED", "r0_nominal", idx, idx, true, true, false, (size_t) t, &fo) ||
            !run_execution(mlkem, hqc, "A3_ROLE_ROUTED", "r0_nominal", idx, idx, true, false, true, (size_t) t, &fp)) {
            fprintf(stderr, "verify-roles execution failed\n");
            return EXIT_FAILURE;
        }
        o_bytes = base.origin_input_bytes;
        p_bytes = base.peer_input_bytes;
        if (strcmp(fo.origin_output_sha256, base.origin_output_sha256) != 0) o_chg++;
        if (strcmp(fo.peer_output_sha256, base.peer_output_sha256) == 0) o_p_same++;
        if (strcmp(fp.peer_output_sha256, base.peer_output_sha256) != 0) p_chg++;
        if (strcmp(fp.origin_output_sha256, base.origin_output_sha256) == 0) p_o_same++;
        if (base.agreement_ok && fo.agreement_ok && fp.agreement_ok) agree++;
    }
    bool pass = (o_chg == trials && o_p_same == trials && p_chg == trials && p_o_same == trials && agree == trials);
    printf("{\"implementation\":\"liboqs-mlkem768-hqc3\",\"liboqs_version\":\"%s\",", OQS_VERSION_TEXT);
    printf("\"hkdf_rfc5869_kat_ok\":%s,\"trials\":%d,", verify_rfc5869_test_case_1() ? "true" : "false", trials);
    printf("\"origin_input_bytes\":%zu,\"peer_input_bytes\":%zu,", o_bytes, p_bytes);
    printf("\"origin_flip_origin_changed\":%d,\"origin_flip_peer_identical\":%d,", o_chg, o_p_same);
    printf("\"peer_flip_peer_changed\":%d,\"peer_flip_origin_identical\":%d,", p_chg, p_o_same);
    printf("\"agreement_all_ok\":%d,\"status\":\"%s\"}\n", agree, pass ? "PASS" : "FAIL");
    return pass ? EXIT_SUCCESS : EXIT_FAILURE;
}

int main(int argc, char **argv) {
    const char *architecture = NULL;
    const char *recipe = NULL;
    const char *suite = "suite_a";
    uint64_t anchor_trial = 0, comparison_trial = 0;
    bool has_anchor = false, has_trial = false;
    bool do_verify_roles = false, do_self_test = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--unit-architecture") == 0 && i + 1 < argc) {
            architecture = argv[++i];
        } else if (strcmp(argv[i], "--unit-recipe") == 0 && i + 1 < argc) {
            recipe = argv[++i];
        } else if (strcmp(argv[i], "--unit-anchor") == 0 && i + 1 < argc) {
            anchor_trial = strtoull(argv[++i], NULL, 10);
            has_anchor = true;
        } else if (strcmp(argv[i], "--unit-trial") == 0 && i + 1 < argc) {
            comparison_trial = strtoull(argv[++i], NULL, 10);
            has_trial = true;
        } else if (strcmp(argv[i], "--suite") == 0 && i + 1 < argc) {
            suite = argv[++i];
        } else if (strcmp(argv[i], "--verify-roles") == 0) {
            do_verify_roles = true;
        } else if (strcmp(argv[i], "--self-test") == 0) {
            do_self_test = true;
        } else {
            fprintf(stderr, "invalid argument: %s\n", argv[i]);
            return EXIT_FAILURE;
        }
    }

    OQS_init();
    OQS_randombytes_custom_algorithm(controlled_randombytes);

    if (!verify_rfc5869_test_case_1()) {
        fprintf(stderr, "RFC 5869 HKDF-SHA256 Test Case 1 FAILED\n");
        OQS_destroy();
        return EXIT_FAILURE;
    }

    struct recipient mlkem, hqc;
    if (!recipient_init(&mlkem, OQS_KEM_alg_ml_kem_768) ||
        !recipient_init(&hqc, OQS_KEM_alg_hqc_3)) {
        fprintf(stderr, "recipient initialization failed\n");
        recipient_free(&mlkem);
        recipient_free(&hqc);
        OQS_destroy();
        return EXIT_FAILURE;
    }

    if (do_verify_roles || do_self_test) {
        int rc = run_verify_roles(&mlkem, &hqc);
        recipient_free(&mlkem);
        recipient_free(&hqc);
        OQS_destroy();
        return rc;
    }

    const char *const architectures[] = {
        "A0_SHARED", "A1_LABEL_ONLY", "A2_GLOBAL_SPLIT_SHAM",
        "A3_ROLE_ROUTED", "A4_HEDGED"
    };
    const char *const recipes[] = {
        "r0_nominal", "r1_origin_rollback", "r2_origin_and_context_rollback",
        "r3_peer_only_rollback", "r4_dual_state_rollback"
    };

    if (architecture == NULL || !known(architecture, architectures, 5) ||
        !has_anchor || !has_trial || comparison_trial <= anchor_trial) {
        fprintf(stderr, "invalid architecture/anchor/trial arguments\n");
        recipient_free(&mlkem);
        recipient_free(&hqc);
        OQS_destroy();
        return EXIT_FAILURE;
    }

    if (strcmp(suite, "suite_a") == 0) {
        if (recipe == NULL || !known(recipe, recipes, 5)) {
            fprintf(stderr, "invalid recipe for suite_a\n");
            recipient_free(&mlkem);
            recipient_free(&hqc);
            OQS_destroy();
            return EXIT_FAILURE;
        }
        struct exec_record anchor, comp;
        if (!run_execution(&mlkem, &hqc, architecture, recipe, anchor_trial, anchor_trial, true, false, false, 0, &anchor) ||
            !run_execution(&mlkem, &hqc, architecture, recipe, comparison_trial, anchor_trial, false, false, false, 0, &comp)) {
            fprintf(stderr, "suite_a execution failed\n");
            recipient_free(&mlkem);
            recipient_free(&hqc);
            OQS_destroy();
            return EXIT_FAILURE;
        }
        bool o_f = strcmp(anchor.origin_output_sha256, comp.origin_output_sha256) != 0;
        bool p_f = strcmp(anchor.peer_output_sha256, comp.peer_output_sha256) != 0;
        bool w_f = strcmp(anchor.wire_output_sha256, comp.wire_output_sha256) != 0;
        bool s_f = strcmp(anchor.secret_output_sha256, comp.secret_output_sha256) != 0;
        printf("{\"schema_version\":\"2.0\",\"suite\":\"suite_a\",\"implementation\":\"liboqs-mlkem768-hqc3\",");
        printf("\"liboqs_version\":\"%s\",\"combiner\":\"HKDF-SHA256\",", OQS_VERSION_TEXT);
        printf("\"architecture\":\"%s\",\"recipe\":\"%s\",", architecture, recipe);
        printf("\"anchor_trial\":%llu,\"comparison_trial\":%llu,",
               (unsigned long long) anchor_trial, (unsigned long long) comparison_trial);
        printf("\"anchor\":"); print_exec_record(&anchor);
        printf(",\"comparison\":"); print_exec_record(&comp);
        printf(",\"origin_fresh\":%s,\"peer_fresh\":%s,\"wire_fresh\":%s,\"secret_fresh\":%s,\"agreement_ok\":%s}\n",
               o_f ? "true" : "false", p_f ? "true" : "false",
               w_f ? "true" : "false", s_f ? "true" : "false",
               (anchor.agreement_ok && comp.agreement_ok) ? "true" : "false");
    } else if (strcmp(suite, "suite_b_origin") == 0) {
        struct exec_record base, cf;
        if (!run_execution(&mlkem, &hqc, architecture, "r0_nominal", comparison_trial, anchor_trial, false, false, false, 0, &base) ||
            !run_execution(&mlkem, &hqc, architecture, "r1_origin_rollback", comparison_trial, anchor_trial, false, false, false, 0, &cf)) {
            fprintf(stderr, "suite_b_origin execution failed\n");
            recipient_free(&mlkem);
            recipient_free(&hqc);
            OQS_destroy();
            return EXIT_FAILURE;
        }
        bool pi_m = strcmp(base.peer_input_sha256, cf.peer_input_sha256) == 0;
        bool po_m = strcmp(base.peer_output_sha256, cf.peer_output_sha256) == 0;
        bool oi_c = strcmp(base.origin_input_sha256, cf.origin_input_sha256) != 0;
        bool oo_c = strcmp(base.origin_output_sha256, cf.origin_output_sha256) != 0;
        printf("{\"schema_version\":\"2.0\",\"suite\":\"suite_b_origin\",\"intervention\":\"R_o\",");
        printf("\"implementation\":\"liboqs-mlkem768-hqc3\",\"liboqs_version\":\"%s\",", OQS_VERSION_TEXT);
        printf("\"architecture\":\"%s\",\"anchor_trial\":%llu,\"comparison_trial\":%llu,",
               architecture, (unsigned long long) anchor_trial, (unsigned long long) comparison_trial);
        printf("\"baseline\":"); print_exec_record(&base);
        printf(",\"counterfactual\":"); print_exec_record(&cf);
        printf(",\"peer_input_exact_match\":%s,\"peer_output_exact_match\":%s,",
               pi_m ? "true" : "false", po_m ? "true" : "false");
        printf("\"origin_input_changed\":%s,\"origin_actually_changed\":%s,\"agreement_ok\":%s}\n",
               oi_c ? "true" : "false", oo_c ? "true" : "false",
               (base.agreement_ok && cf.agreement_ok) ? "true" : "false");
    } else if (strcmp(suite, "suite_b_peer") == 0) {
        struct exec_record base, cf;
        if (!run_execution(&mlkem, &hqc, architecture, "r0_nominal", comparison_trial, anchor_trial, false, false, false, 0, &base) ||
            !run_execution(&mlkem, &hqc, architecture, "r3_peer_only_rollback", comparison_trial, anchor_trial, false, false, false, 0, &cf)) {
            fprintf(stderr, "suite_b_peer execution failed\n");
            recipient_free(&mlkem);
            recipient_free(&hqc);
            OQS_destroy();
            return EXIT_FAILURE;
        }
        bool oi_m = strcmp(base.origin_input_sha256, cf.origin_input_sha256) == 0;
        bool oo_m = strcmp(base.origin_output_sha256, cf.origin_output_sha256) == 0;
        bool pi_c = strcmp(base.peer_input_sha256, cf.peer_input_sha256) != 0;
        bool po_c = strcmp(base.peer_output_sha256, cf.peer_output_sha256) != 0;
        printf("{\"schema_version\":\"2.0\",\"suite\":\"suite_b_peer\",\"intervention\":\"R_p\",");
        printf("\"implementation\":\"liboqs-mlkem768-hqc3\",\"liboqs_version\":\"%s\",", OQS_VERSION_TEXT);
        printf("\"architecture\":\"%s\",\"anchor_trial\":%llu,\"comparison_trial\":%llu,",
               architecture, (unsigned long long) anchor_trial, (unsigned long long) comparison_trial);
        printf("\"baseline\":"); print_exec_record(&base);
        printf(",\"counterfactual\":"); print_exec_record(&cf);
        printf(",\"origin_input_exact_match\":%s,\"origin_output_exact_match\":%s,",
               oi_m ? "true" : "false", oo_m ? "true" : "false");
        printf("\"peer_input_changed\":%s,\"peer_actually_changed\":%s,\"agreement_ok\":%s}\n",
               pi_c ? "true" : "false", po_c ? "true" : "false",
               (base.agreement_ok && cf.agreement_ok) ? "true" : "false");
    } else {
        fprintf(stderr, "unknown suite: %s\n", suite);
        recipient_free(&mlkem);
        recipient_free(&hqc);
        OQS_destroy();
        return EXIT_FAILURE;
    }

    recipient_free(&mlkem);
    recipient_free(&hqc);
    OQS_MEM_cleanse(rng_seed, sizeof(rng_seed));
    OQS_MEM_cleanse(rng_capture_buf, sizeof(rng_capture_buf));
    OQS_destroy();
    return EXIT_SUCCESS;
}
