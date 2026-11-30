#include "mp1_crypto.h"

#include <stdlib.h>
#include <string.h>

#include "mbedtls/base64.h"
#include "mbedtls/gcm.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"

#include "mp1_platform.h"
#include "randombytes.h"

/* PQClean "clean" implementations (third_party/pqclean) */
int PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair(uint8_t *pk, uint8_t *sk);
int PQCLEAN_MLKEM512_CLEAN_crypto_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int PQCLEAN_MLKEM512_CLEAN_crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
int PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair(uint8_t *pk, uint8_t *sk);
int PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,
                                                const uint8_t *sk);
int PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,
                                             const uint8_t *pk);

/* PQClean asks the application for randomness */
int randombytes(uint8_t *output, size_t n) {
    if (mp1_random(output, n) != 0) {
        mp1_log("fatal: no randomness available");
        abort();
    }
    return 0;
}

static const mbedtls_md_info_t *sha256_info(void) { return mbedtls_md_info_from_type(MBEDTLS_MD_SHA256); }

int mp1_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    return mbedtls_md(sha256_info(), data, len, out);
}

int mp1_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t len, uint8_t out[32]) {
    return mbedtls_md_hmac(sha256_info(), key, key_len, data, len, out);
}

int mp1_hkdf(const uint8_t *secret, size_t secret_len, const uint8_t *info, size_t info_len, uint8_t out[32]) {
    return mbedtls_hkdf(sha256_info(), NULL, 0, secret, secret_len, info, info_len, out, 32);
}

int mp1_gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                    const uint8_t *plain, size_t len, uint8_t *out, uint8_t tag[16]) {
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    int rc = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (rc == 0)
        rc = mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT, len, nonce, 12, aad, aad_len, plain, out, 16, tag);
    mbedtls_gcm_free(&ctx);
    return rc;
}

int mp1_gcm_decrypt(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                    const uint8_t *cipher, size_t len, const uint8_t tag[16], uint8_t *out) {
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    int rc = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (rc == 0)
        rc = mbedtls_gcm_auth_decrypt(&ctx, len, nonce, 12, aad, aad_len, tag, 16, cipher, out);
    mbedtls_gcm_free(&ctx);
    return rc;
}

int mp1_kem_keypair(uint8_t pk[MP1_KEM_PK_LEN], uint8_t sk[MP1_KEM_SK_LEN]) {
    return PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair(pk, sk);
}
int mp1_kem_encaps(const uint8_t pk[MP1_KEM_PK_LEN], uint8_t ct[MP1_KEM_CT_LEN], uint8_t ss[32]) {
    return PQCLEAN_MLKEM512_CLEAN_crypto_kem_enc(ct, ss, pk);
}
int mp1_kem_decaps(const uint8_t sk[MP1_KEM_SK_LEN], const uint8_t ct[MP1_KEM_CT_LEN], uint8_t ss[32]) {
    return PQCLEAN_MLKEM512_CLEAN_crypto_kem_dec(ss, ct, sk);
}

int mp1_sig_keypair(uint8_t pk[MP1_SIG_PK_LEN], uint8_t sk[MP1_SIG_SK_LEN]) {
    return PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair(pk, sk);
}

int mp1_sig_sign(const uint8_t sk[MP1_SIG_SK_LEN], const uint8_t *msg, size_t len, uint8_t sig[MP1_SIG_LEN]) {
    size_t sig_len = 0;
    int rc = PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature(sig, &sig_len, msg, len, sk);
    return (rc == 0 && sig_len == MP1_SIG_LEN) ? 0 : -1;
}

int mp1_sig_verify(const uint8_t pk[MP1_SIG_PK_LEN], const uint8_t *msg, size_t len, const uint8_t *sig, size_t sig_len) {
    if (sig_len != MP1_SIG_LEN) return -1;
    return PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify(sig, sig_len, msg, len, pk);
}

char *mp1_b64_encode(const uint8_t *data, size_t len) {
    size_t size = 4 * ((len + 2) / 3) + 1, written = 0;
    char *out = malloc(size);
    if (!out) return NULL;
    if (mbedtls_base64_encode((unsigned char *)out, size, &written, data, len) != 0) {
        free(out);
        return NULL;
    }
    out[written] = '\0';
    return out;
}

uint8_t *mp1_b64_decode(const char *text, size_t *out_len) {
    if (!text) return NULL;
    size_t len = strlen(text), size = len / 4 * 3 + 3;
    /* strict: length a multiple of four, no whitespace */
    if (len % 4 != 0 || strpbrk(text, " \r\n\t")) return NULL;
    uint8_t *out = malloc(size);
    if (!out) return NULL;
    if (mbedtls_base64_decode(out, size, out_len, (const unsigned char *)text, len) != 0) {
        free(out);
        return NULL;
    }
    return out;
}

int mp1_derive_topic_key(const uint8_t held_key[32], const char *held_path, const char *topic, uint8_t out[32]) {
    static const char domain[] = "MP1-TOPIC-KDF-v1";
    size_t path_len = strlen(held_path), topic_len = strlen(topic);
    if (path_len == 0 || topic_len < path_len || strncmp(topic, held_path, path_len) != 0) return -1;
    if (topic_len > path_len && topic[path_len] != '/') return -1;     /* sibling such as motor2 */
    if (strpbrk(topic, "+#")) return -1;
    memcpy(out, held_key, 32);
    const char *p = topic + path_len;
    while (*p == '/') {
        const char *segment = ++p;
        while (*p && *p != '/') p++;
        size_t n = (size_t)(p - segment);
        uint8_t info[sizeof(domain) - 1 + 2 + 256 + 1], next[32];
        if (n == 0 || n > 256) return -1;
        size_t at = sizeof(domain) - 1;
        memcpy(info, domain, at);
        info[at++] = (uint8_t)(n >> 8);
        info[at++] = (uint8_t)n;
        memcpy(info + at, segment, n);
        at += n;
        info[at++] = 0x01;                                             /* HKDF-Expand counter */
        if (mp1_hmac_sha256(out, 32, info, at, next) != 0) return -1;
        memcpy(out, next, 32);
    }
    return *p == '\0' ? 0 : -1;
}

void mp1_fingerprint(const uint8_t key[32], char out[9]) {
    static const char hex[] = "0123456789abcdef";
    uint8_t input[34] = {'f', 'p'}, digest[32];
    memcpy(input + 2, key, 32);
    mp1_sha256(input, sizeof(input), digest);
    for (int i = 0; i < 4; i++) {
        out[2 * i] = hex[digest[i] >> 4];
        out[2 * i + 1] = hex[digest[i] & 15];
    }
    out[8] = '\0';
}
