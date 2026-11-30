/* The device protocol: a C port of docker_simulation/sim/device.py.
 * Transport-independent and single-threaded: call every function from one task. */
#ifndef MP1_DEVICE_H
#define MP1_DEVICE_H

#include <stddef.h>
#include <stdint.h>
#include "mp1_crypto.h"

#define MP1_MAX_BRANCHES   4
#define MP1_MAX_PATH       40    /* tree depth supported (far beyond log2 of any group here) */
#ifndef MP1_MAX_PUBLISHERS
#define MP1_MAX_PUBLISHERS 64    /* publisher keys remembered per branch (1.3 KB each) */
#endif
#ifndef MP1_REPLAY_SLOTS
#define MP1_REPLAY_SLOTS   128
#endif
#define MP1_NAME_LEN       64
#define MP1_TOPIC_LEN      160

typedef struct {
    void (*publish)(void *ctx, const char *topic, const void *data, size_t len, int qos);
    void (*subscribe)(void *ctx, const char *filter, int qos);
    /* optional: for LEDs / a display. `what` is an event kind such as "decrypt_ok" */
    void (*status)(void *ctx, const char *what, const char *detail);
    void *ctx;
    /* optional: apply delay/loss on this device's uplink; write a short result; 0 on success */
    int (*netem)(void *ctx, int delay_ms, double loss_pct, char *result, size_t size);
} mp1_transport;

typedef struct {
    char device_id[MP1_NAME_LEN];
    char branches[MP1_MAX_BRANCHES][MP1_TOPIC_LEN];   /* branches this device is configured for */
    int branch_count;
    int subscribes;
    int publishes;
    char publish_branch[MP1_TOPIC_LEN];
    char publish_topic[MP1_TOPIC_LEN];
    int interval_ms;
    uint8_t secret_key[MP1_SIG_SK_LEN];               /* ML-DSA identity key */
    uint8_t controller_key[MP1_SIG_PK_LEN];
    uint8_t operator_key[MP1_SIG_PK_LEN];             /* signs simulation commands */
    uint8_t event_key[32];                            /* authenticates our dashboard events */
} mp1_config;

typedef struct mp1_device mp1_device;

mp1_device *mp1_device_create(const mp1_config *config, const mp1_transport *transport);
void mp1_device_destroy(mp1_device *device);
void mp1_device_on_connect(mp1_device *device);
void mp1_device_on_message(mp1_device *device, const char *topic, const uint8_t *data, size_t len);
void mp1_device_tick(mp1_device *device);             /* call about every 100 ms */
void mp1_device_set_offline(mp1_device *device, int offline);   /* e.g. from a button */

/* state for displays and tests; returns 0 if no key is held for any branch */
int mp1_device_key_info(const mp1_device *device, int *version, char fingerprint[9]);

#endif
