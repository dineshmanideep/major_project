#include <stdarg.h>
#include <stdio.h>
#include <sys/time.h>

#include "esp_random.h"
#include "esp_timer.h"
#include "mp1_platform.h"

/* Hardware randomness. It is only truly random while Wi-Fi/Bluetooth is on (or after
 * bootloader_random_enable()); inside an emulator it must be treated as NOT secure. */
int mp1_random(uint8_t *out, size_t len) {
    esp_fill_random(out, len);
    return 0;
}

int64_t mp1_epoch_ms(void) {
    struct timeval t;
    gettimeofday(&t, NULL);
    return (int64_t)t.tv_sec * 1000 + t.tv_usec / 1000;
}

int64_t mp1_mono_us(void) { return esp_timer_get_time(); }

void mp1_log(const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    vprintf(fmt, args);
    va_end(args);
    putchar('\n');
}
