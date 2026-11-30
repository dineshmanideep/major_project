#include "mp1_canon.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { char *data; size_t len, size; int failed; } buffer;

static void put(buffer *b, const char *text, size_t n) {
    if (b->failed) return;
    if (b->len + n + 1 > b->size) {
        size_t size = b->size ? b->size * 2 : 256;
        while (size < b->len + n + 1) size *= 2;
        char *data = realloc(b->data, size);
        if (!data) { b->failed = 1; return; }
        b->data = data;
        b->size = size;
    }
    memcpy(b->data + b->len, text, n);
    b->len += n;
    b->data[b->len] = '\0';
}

static void put_str(buffer *b, const char *text) { put(b, text, strlen(text)); }

static void put_escape(buffer *b, uint32_t unit) {
    char tmp[16];
    snprintf(tmp, sizeof(tmp), "\\u%04x", (unsigned)unit);
    put_str(b, tmp);
}

static void put_string(buffer *b, const char *text) {
    const unsigned char *p = (const unsigned char *)text;
    put_str(b, "\"");
    while (*p) {
        uint32_t c = *p;
        if (c < 0x80) {
            switch (c) {
                case '"': put_str(b, "\\\""); break;
                case '\\': put_str(b, "\\\\"); break;
                case '\n': put_str(b, "\\n"); break;
                case '\r': put_str(b, "\\r"); break;
                case '\t': put_str(b, "\\t"); break;
                case '\b': put_str(b, "\\b"); break;
                case '\f': put_str(b, "\\f"); break;
                default:
                    if (c < 0x20 || c == 0x7f) put_escape(b, c);       /* Python escapes DEL too */
                    else put(b, (const char *)p, 1);
            }
            p++;
            continue;
        }
        int extra = (c >= 0xf0) ? 3 : (c >= 0xe0) ? 2 : (c >= 0xc0) ? 1 : -1;
        if (extra < 0) { b->failed = 1; return; }
        c &= 0x3f >> extra;
        for (int i = 1; i <= extra; i++) {
            if ((p[i] & 0xc0) != 0x80) { b->failed = 1; return; }
            c = (c << 6) | (p[i] & 0x3f);
        }
        p += extra + 1;
        if (c >= 0x10000) {                      /* UTF-16 surrogate pair, as Python does */
            c -= 0x10000;
            put_escape(b, 0xd800 | (c >> 10));
            put_escape(b, 0xdc00 | (c & 0x3ff));
        } else put_escape(b, c);
    }
    put_str(b, "\"");
}

static int by_key(const void *a, const void *b) {
    /* UTF-8 byte order equals code point order, which is Python's order */
    return strcmp((*(const cJSON *const *)a)->string, (*(const cJSON *const *)b)->string);
}

static void put_value(buffer *b, const cJSON *item, int depth) {
    if (!item || depth > 16) { b->failed = 1; return; }
    if (cJSON_IsNull(item)) put_str(b, "null");
    else if (cJSON_IsTrue(item)) put_str(b, "true");
    else if (cJSON_IsFalse(item)) put_str(b, "false");
    else if (cJSON_IsString(item)) put_string(b, item->valuestring);
    else if (cJSON_IsNumber(item)) {
        char tmp[40];
        double v = item->valuedouble;
        if (v == floor(v) && fabs(v) < 9.0e15) snprintf(tmp, sizeof(tmp), "%lld", (long long)v);
        else snprintf(tmp, sizeof(tmp), "%.6f", v);       /* only used for unsigned telemetry about timing */
        put_str(b, tmp);
    } else if (cJSON_IsArray(item)) {
        put_str(b, "[");
        for (const cJSON *c = item->child; c; c = c->next) {
            put_value(b, c, depth + 1);
            if (c->next) put_str(b, ",");
        }
        put_str(b, "]");
    } else if (cJSON_IsObject(item)) {
        int n = cJSON_GetArraySize(item), i = 0;
        const cJSON **sorted = malloc(sizeof(*sorted) * (size_t)(n ? n : 1));
        if (!sorted) { b->failed = 1; return; }
        for (const cJSON *c = item->child; c; c = c->next) sorted[i++] = c;
        qsort(sorted, (size_t)n, sizeof(*sorted), by_key);
        put_str(b, "{");
        for (i = 0; i < n; i++) {
            if (i && strcmp(sorted[i - 1]->string, sorted[i]->string) == 0) b->failed = 1;   /* duplicate key */
            if (i) put_str(b, ",");
            put_string(b, sorted[i]->string);
            put_str(b, ":");
            put_value(b, sorted[i], depth + 1);
        }
        put_str(b, "}");
        free(sorted);
    } else b->failed = 1;
}

char *mp1_canon_json(const cJSON *item) {
    buffer b = {0};
    put_value(&b, item, 0);
    if (b.failed) { free(b.data); return NULL; }
    return b.data;
}

uint8_t *mp1_canon_message(const char *label, const cJSON *content, size_t *len) {
    static const char version[] = "MP1-PQ-v2";
    char *json = mp1_canon_json(content);
    if (!json) return NULL;
    size_t n_label = strlen(label), n_json = strlen(json);
    size_t total = sizeof(version) + n_label + 1 + n_json;   /* sizeof includes the first NUL */
    uint8_t *out = malloc(total);
    if (out) {
        memcpy(out, version, sizeof(version));
        memcpy(out + sizeof(version), label, n_label + 1);
        memcpy(out + sizeof(version) + n_label + 1, json, n_json);
        *len = total;
    }
    free(json);
    return out;
}
