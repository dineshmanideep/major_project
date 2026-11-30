/* Cryptography, byte-compatible with the Python implementation in ../src. */
#ifndef MP1_CRYPTO_H
#define MP1_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#define MP1_KEY_LEN        32
#define MP1_NONCE_LEN      12
#define MP1_TAG_LEN        16

#define MP1_KEM_PK_LEN     800
#define MP1_KEM_SK_LEN     1632
#define MP1_KEM_CT_LEN     768

#define MP1_SIG_PK_LEN     1312
#define MP1_SIG_SK_LEN     2560
#define MP1_SIG_LEN        2420

/* all functions return 0 on success */
int mp1_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
int mp1_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t len, uint8_t out[32]);
/* HKDF-SHA-256 with an empty salt, 32 bytes of output */
int mp1_hkdf(const uint8_t *secret, size_t secret_len, const uint8_t *info, size_t info_len, uint8_t out[32]);

/* AES-256-GCM. `out` receives len bytes; the tag is separate. */
int mp1_gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                    const uint8_t *plain, size_t len, uint8_t *out, uint8_t tag[16]);
int mp1_gcm_decrypt(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                    const uint8_t *cipher, size_t len, const uint8_t tag[16], uint8_t *out);

int mp1_kem_keypair(uint8_t pk[MP1_KEM_PK_LEN], uint8_t sk[MP1_KEM_SK_LEN]);
int mp1_kem_encaps(const uint8_t pk[MP1_KEM_PK_LEN], uint8_t ct[MP1_KEM_CT_LEN], uint8_t ss[32]);
int mp1_kem_decaps(const uint8_t sk[MP1_KEM_SK_LEN], const uint8_t ct[MP1_KEM_CT_LEN], uint8_t ss[32]);

int mp1_sig_keypair(uint8_t pk[MP1_SIG_PK_LEN], uint8_t sk[MP1_SIG_SK_LEN]);
int mp1_sig_sign(const uint8_t sk[MP1_SIG_SK_LEN], const uint8_t *msg, size_t len, uint8_t sig[MP1_SIG_LEN]);
int mp1_sig_verify(const uint8_t pk[MP1_SIG_PK_LEN], const uint8_t *msg, size_t len,
                   const uint8_t *sig, size_t sig_len);

/* base64: results are malloc'ed (caller frees); NULL on error */
char    *mp1_b64_encode(const uint8_t *data, size_t len);
uint8_t *mp1_b64_decode(const char *text, size_t *out_len);

/* topic-hierarchical key derivation (src/topic_keys.py) */
int mp1_derive_topic_key(const uint8_t held_key[32], const char *held_path, const char *topic, uint8_t out[32]);
/* 8 hex characters for display, never the key itself */
void mp1_fingerprint(const uint8_t key[32], char out[9]);

#endif
