/* Feasibility check: time and stack use of the post-quantum operations on this chip. */
#include <stdio.h>
#include <stdlib.h>

#include "app.h"
#include "esp_heap_caps.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "mp1_crypto.h"
#include "mp1_platform.h"

#define ROUNDS 20

#define TIMED(name, call)                                                                     \
    do {                                                                                      \
        int64_t total = 0, worst = 0;                                                         \
        for (int i = 0; i < ROUNDS; i++) {                                                    \
            int64_t t = mp1_mono_us();                                                        \
            if ((call) != 0) printf("BENCH %s FAILED\n", name);                               \
            t = mp1_mono_us() - t;                                                            \
            total += t;                                                                       \
            if (t > worst) worst = t;                                                         \
            vTaskDelay(1);                                                                    \
        }                                                                                     \
        printf("BENCH %-18s mean %8.2f ms  max %8.2f ms\n", name, total / 1000.0 / ROUNDS,    \
               worst / 1000.0);                                                               \
    } while (0)

void mp1_benchmark(void) {
    uint8_t *kpk = malloc(MP1_KEM_PK_LEN), *ksk = malloc(MP1_KEM_SK_LEN), *ct = malloc(MP1_KEM_CT_LEN);
    uint8_t *spk = malloc(MP1_SIG_PK_LEN), *ssk = malloc(MP1_SIG_SK_LEN), *sig = malloc(MP1_SIG_LEN);
    uint8_t ss[32], message[256] = {1}, key[32] = {2}, nonce[12] = {3}, tag[16], out[256];
    if (!kpk || !ksk || !ct || !spk || !ssk || !sig) { printf("BENCH out of memory\n"); goto done; }
    printf("BENCH free heap before: %u bytes\n", (unsigned)esp_get_free_heap_size());
    TIMED("ML-KEM-512 keygen", mp1_kem_keypair(kpk, ksk));
    TIMED("ML-KEM-512 encaps", mp1_kem_encaps(kpk, ct, ss));
    TIMED("ML-KEM-512 decaps", mp1_kem_decaps(ksk, ct, ss));
    TIMED("ML-DSA-44 keygen", mp1_sig_keypair(spk, ssk));
    TIMED("ML-DSA-44 sign", mp1_sig_sign(ssk, message, sizeof(message), sig));
    TIMED("ML-DSA-44 verify", mp1_sig_verify(spk, message, sizeof(message), sig, MP1_SIG_LEN));
    TIMED("AES-256-GCM 256B", mp1_gcm_encrypt(key, nonce, NULL, 0, message, sizeof(message), out, tag));
    TIMED("topic key (1 step)", mp1_derive_topic_key(key, "a", "a/b", ss));
    printf("BENCH stack never used by this task: %u bytes\n", (unsigned)uxTaskGetStackHighWaterMark(NULL));
    printf("BENCH minimum free heap: %u bytes\n", (unsigned)esp_get_minimum_free_heap_size());
done:
    free(kpk); free(ksk); free(ct); free(spk); free(ssk); free(sig);
}
