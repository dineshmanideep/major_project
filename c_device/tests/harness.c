/* Test harness: drives the C device over stdin/stdout, one JSON object per line,
 * so that Python tests can connect it to the real Python controller without a broker.
 *
 * in : {"op":"create","id":..,"branches":[..],"subscribes":..,"publish":{..}|null,"sk":b64,"controller":b64}
 *      {"op":"connect"} {"op":"msg","topic":..,"payload":b64} {"op":"tick"}
 *      {"op":"canon","value":..} {"op":"topic_key","key":b64,"path":..,"topic":..}
 * out: {"pub":topic,"payload":b64} {"sub":filter} {"result":..} and finally {"done":true} */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cJSON.h"
#include "mp1_canon.h"
#include "mp1_device.h"

static void out(cJSON *o) {
    char *text = cJSON_PrintUnformatted(o);
    puts(text);
    free(text);
    cJSON_Delete(o);
}
static void h_publish(void *ctx, const char *topic, const void *data, size_t len, int qos) {
    (void)ctx; (void)qos;
    cJSON *o = cJSON_CreateObject();
    char *b64 = mp1_b64_encode(data, len);
    cJSON_AddStringToObject(o, "pub", topic);
    cJSON_AddStringToObject(o, "payload", b64);
    free(b64);
    out(o);
}
static void h_subscribe(void *ctx, const char *filter, int qos) {
    (void)ctx; (void)qos;
    cJSON *o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "sub", filter);
    out(o);
}
static const char *str(const cJSON *o, const char *k) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, k);
    return cJSON_IsString(v) ? v->valuestring : "";
}

int main(void) {
    char *line = NULL;
    size_t cap = 0;
    mp1_device *device = NULL;
    static mp1_config cfg;
    while (getline(&line, &cap, stdin) > 0) {
        cJSON *c = cJSON_Parse(line);
        const char *op = str(c, "op");
        if (!strcmp(op, "create")) {
            memset(&cfg, 0, sizeof(cfg));
            snprintf(cfg.device_id, sizeof(cfg.device_id), "%s", str(c, "id"));
            const cJSON *b;
            cJSON_ArrayForEach(b, cJSON_GetObjectItemCaseSensitive(c, "branches"))
                snprintf(cfg.branches[cfg.branch_count++], MP1_TOPIC_LEN, "%s", b->valuestring);
            cfg.subscribes = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(c, "subscribes"));
            const cJSON *p = cJSON_GetObjectItemCaseSensitive(c, "publish");
            if (cJSON_IsObject(p)) {
                cfg.publishes = 1;
                snprintf(cfg.publish_branch, MP1_TOPIC_LEN, "%s", str(p, "branch"));
                snprintf(cfg.publish_topic, MP1_TOPIC_LEN, "%s", str(p, "topic"));
                cfg.interval_ms = 1;
            }
            size_t n = 0;
            uint8_t *sk = mp1_b64_decode(str(c, "sk"), &n), *pk;
            if (sk && n == MP1_SIG_SK_LEN) memcpy(cfg.secret_key, sk, n);
            free(sk);
            pk = mp1_b64_decode(str(c, "controller"), &n);
            if (pk && n == MP1_SIG_PK_LEN) memcpy(cfg.controller_key, pk, n);
            free(pk);
            pk = mp1_b64_decode(str(c, "operator"), &n);
            if (pk && n == MP1_SIG_PK_LEN) memcpy(cfg.operator_key, pk, n);
            free(pk);
            pk = mp1_b64_decode(str(c, "event_key"), &n);
            if (pk && n == 32) memcpy(cfg.event_key, pk, n);
            free(pk);
            mp1_transport t = {h_publish, h_subscribe, NULL, NULL, NULL};
            mp1_device_destroy(device);
            device = mp1_device_create(&cfg, &t);
        } else if (!strcmp(op, "connect")) {
            mp1_device_on_connect(device);
        } else if (!strcmp(op, "msg")) {
            size_t n = 0;
            uint8_t *data = mp1_b64_decode(str(c, "payload"), &n);
            if (data) mp1_device_on_message(device, str(c, "topic"), data, n);
            free(data);
        } else if (!strcmp(op, "tick")) {
            mp1_device_tick(device);
        } else if (!strcmp(op, "canon")) {
            char *text = mp1_canon_json(cJSON_GetObjectItemCaseSensitive(c, "value"));
            cJSON *o = cJSON_CreateObject();
            cJSON_AddStringToObject(o, "result", text ? text : "");
            free(text);
            out(o);
        } else if (!strcmp(op, "topic_key")) {
            size_t n = 0;
            uint8_t *key = mp1_b64_decode(str(c, "key"), &n), derived[32];
            cJSON *o = cJSON_CreateObject();
            if (key && n == 32 && mp1_derive_topic_key(key, str(c, "path"), str(c, "topic"), derived) == 0) {
                char *b64 = mp1_b64_encode(derived, 32);
                cJSON_AddStringToObject(o, "result", b64);
                free(b64);
            } else cJSON_AddNullToObject(o, "result");
            free(key);
            out(o);
        }
        cJSON_Delete(c);
        puts("{\"done\":true}");
        fflush(stdout);
    }
    mp1_device_destroy(device);
    free(line);
    return 0;
}
