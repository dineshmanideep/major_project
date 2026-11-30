/* Demo hardware (real board or Wokwi): three LEDs, one button and a 20x4 I2C
 * character display (HD44780 behind a PCF8574 expander, address 0x27). */
#include <stdio.h>
#include <string.h>

#include "app.h"
#include "sdkconfig.h"

#if CONFIG_MP1_BOARD_IO
#include "driver/gpio.h"
#include "driver/i2c_master.h"
#include "esp_rom_sys.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#define LED_OK     GPIO_NUM_25   /* green: message accepted */
#define LED_BAD    GPIO_NUM_26   /* red: something rejected */
#define LED_BUSY   GPIO_NUM_27   /* yellow: onboarding or key change */
#define BUTTON     GPIO_NUM_14   /* to ground: toggle offline */
#define SDA        GPIO_NUM_21
#define SCL        GPIO_NUM_22

static i2c_master_dev_handle_t lcd;
static int64_t off_at[3];
static char last_event[21] = "starting";

static void lcd_nibble(uint8_t high, int is_data) {
    uint8_t base = (high & 0xf0) | 0x08 | (is_data ? 0x01 : 0);       /* 0x08 = backlight */
    uint8_t seq[2] = {base | 0x04, base};                            /* pulse enable */
    for (int i = 0; i < 2; i++) i2c_master_transmit(lcd, &seq[i], 1, 20);
    esp_rom_delay_us(50);
}
static void lcd_byte(uint8_t b, int is_data) { lcd_nibble(b, is_data); lcd_nibble((uint8_t)(b << 4), is_data); }

static void lcd_line(int row, const char *text) {
    static const uint8_t start[] = {0x00, 0x40, 0x14, 0x54};
    if (!lcd) return;
    lcd_byte(0x80 | start[row], 0);
    for (int i = 0, end = 0; i < 20; i++) {
        end |= !text[i];
        lcd_byte(end ? ' ' : (uint8_t)text[i], 1);
    }
}

void board_init(void) {
    const gpio_num_t leds[] = {LED_OK, LED_BAD, LED_BUSY};
    for (int i = 0; i < 3; i++) {
        gpio_reset_pin(leds[i]);
        gpio_set_direction(leds[i], GPIO_MODE_OUTPUT);
    }
    gpio_reset_pin(BUTTON);
    gpio_set_direction(BUTTON, GPIO_MODE_INPUT);
    gpio_set_pull_mode(BUTTON, GPIO_PULLUP_ONLY);
    i2c_master_bus_config_t bus_config = {.i2c_port = I2C_NUM_0, .sda_io_num = SDA, .scl_io_num = SCL,
        .clk_source = I2C_CLK_SRC_DEFAULT, .glitch_ignore_cnt = 7, .flags.enable_internal_pullup = true};
    i2c_device_config_t dev_config = {.dev_addr_length = I2C_ADDR_BIT_LEN_7, .device_address = 0x27,
                                      .scl_speed_hz = 100000};
    i2c_master_bus_handle_t bus;
    if (i2c_new_master_bus(&bus_config, &bus) != ESP_OK || i2c_master_probe(bus, 0x27, 100) != ESP_OK
        || i2c_master_bus_add_device(bus, &dev_config, &lcd) != ESP_OK) {
        lcd = NULL;
        printf("no I2C display found, continuing without it\n");
        return;
    }
    vTaskDelay(pdMS_TO_TICKS(50));
    for (int i = 0; i < 3; i++) { lcd_nibble(0x30, 0); vTaskDelay(pdMS_TO_TICKS(5)); }
    lcd_nibble(0x20, 0);                                             /* 4-bit mode */
    lcd_byte(0x28, 0); lcd_byte(0x0c, 0); lcd_byte(0x06, 0); lcd_byte(0x01, 0);
    vTaskDelay(pdMS_TO_TICKS(5));
}

static void flash(int index, gpio_num_t pin) {
    gpio_set_level(pin, 1);
    off_at[index] = esp_timer_get_time() + 200000;
}

void board_status(const char *what, const char *detail) {
    if (!strcmp(what, "decrypt_ok") || !strcmp(what, "published")) { flash(0, LED_OK); return; }
    if (strstr(what, "reject") || strstr(what, "failed") || strstr(what, "bad_signature")) {
        flash(1, LED_BAD);
        snprintf(last_event, sizeof(last_event), "%.20s", detail && *detail ? detail : what);
    } else if (strstr(what, "onboard") || strstr(what, "rekey") || strstr(what, "credential") || strstr(what, "resync")) {
        flash(2, LED_BUSY);
        snprintf(last_event, sizeof(last_event), "%.20s", what);
    }
}

void board_show(const char *device, int version, const char *fingerprint, int online) {
    static char shown[4][21];
    char lines[4][21];
    const gpio_num_t leds[] = {LED_OK, LED_BAD, LED_BUSY};
    for (int i = 0; i < 3; i++)
        if (off_at[i] && esp_timer_get_time() > off_at[i]) { gpio_set_level(leds[i], 0); off_at[i] = 0; }
    snprintf(lines[0], 21, "%.12s %s", device, online ? "online" : "OFFLINE");
    if (version) snprintf(lines[1], 21, "key v%d %s", version, fingerprint);
    else snprintf(lines[1], 21, "no key yet");
    snprintf(lines[2], 21, "%s", last_event);
    snprintf(lines[3], 21, "ML-KEM + ML-DSA");
    for (int i = 0; i < 4; i++)
        if (strcmp(lines[i], shown[i])) { lcd_line(i, lines[i]); strcpy(shown[i], lines[i]); }
}

int board_button_pressed(void) {
    static int last = 1;
    static int64_t changed;
    int level = gpio_get_level(BUTTON);
    if (level != last && esp_timer_get_time() - changed > 50000) {
        last = level;
        changed = esp_timer_get_time();
        return level == 0;
    }
    return 0;
}
#else
void board_init(void) {}
void board_status(const char *what, const char *detail) { (void)what; (void)detail; }
void board_show(const char *d, int v, const char *f, int o) { (void)d; (void)v; (void)f; (void)o; }
int board_button_pressed(void) { return 0; }
#endif
