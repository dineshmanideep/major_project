/* What the protocol core needs from the operating system.
 * Implemented in host/platform_posix.c and esp32/main/platform_esp.c. */
#ifndef MP1_PLATFORM_H
#define MP1_PLATFORM_H

#include <stddef.h>
#include <stdint.h>

int      mp1_random(uint8_t *out, size_t len);   /* cryptographic randomness, 0 on success */
int64_t  mp1_epoch_ms(void);                     /* wall clock */
int64_t  mp1_mono_us(void);                      /* monotonic, for timing */
void     mp1_log(const char *fmt, ...);

#endif
