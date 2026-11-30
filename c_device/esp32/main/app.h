#ifndef MP1_APP_H
#define MP1_APP_H
#include <stddef.h>
void board_init(void);
void board_status(const char *what, const char *detail);
void board_show(const char *device, int version, const char *fingerprint, int online);
int  board_button_pressed(void);
void mp1_benchmark(void);
#endif
