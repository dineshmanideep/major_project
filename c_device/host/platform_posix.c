#define _GNU_SOURCE
#include <stdarg.h>
#include <stdio.h>
#include <sys/random.h>
#include <time.h>

#include "mp1_platform.h"

int mp1_random(uint8_t *out, size_t len) {
    while (len) {
        ssize_t n = getrandom(out, len, 0);
        if (n <= 0) return -1;
        out += n;
        len -= (size_t)n;
    }
    return 0;
}

static int64_t now_ns(clockid_t clock) {
    struct timespec t;
    clock_gettime(clock, &t);
    return (int64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

int64_t mp1_epoch_ms(void) { return now_ns(CLOCK_REALTIME) / 1000000; }
int64_t mp1_mono_us(void) { return now_ns(CLOCK_MONOTONIC) / 1000; }

void mp1_log(const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    va_end(args);
    fputc('\n', stderr);
}
