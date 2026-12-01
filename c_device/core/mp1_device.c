/* C port of docker_simulation/sim/device.py. Same topics, messages and checks. */
#include "mp1_device.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cJSON.h"
#include "mp1_canon.h"
#include "mp1_platform.h"

#define BOOTSTRAP "_bootstrap"
#define CONTROL "_sim/control"
#define EVENTS "_sim/events"
#define RESYNC_COOLDOWN_US 5000000
#define MAINTENANCE_US 3000000
#define CONTROL_WINDOW_MS 300000

typedef struct {
    char sender[MP1_NAME_LEN];
    char topic[MP1_TOPIC_LEN];
    uint8_t *key;                      /* ML-DSA public key, malloc'ed */
} publisher;

typedef struct {
    int used;                          /* branch known (configured or added later) */
    char name[MP1_TOPIC_LEN];
    int held;                          /* a credential is installed */
    int64_t version;
    int path_len;
    uint32_t node[MP1_MAX_PATH];
    uint8_t key[MP1_MAX_PATH][32];
    publisher pubs[MP1_MAX_PUBLISHERS];
    int64_t last_resync_us;
} branch_state;

typedef struct {
    uint8_t id[32];                    /* hash of (topic, sender, version) */
    int64_t sequence;
    int64_t used_at;
} replay_slot;

struct mp1_device {
    mp1_config cfg;
    char controller_id[65];            /* SHA-256 of the pinned controller key; our signatures name it */
    mp1_transport io;
    uint8_t kem_pk[MP1_KEM_PK_LEN], kem_sk[MP1_KEM_SK_LEN];
    int has_session;
    uint8_t session[32];
    char challenge[129];               /* onboarding challenge awaiting an answer, or "" */
    int64_t update_seen, resync_counter, sequence;
    int64_t hello_issued, control_own, control_all;      /* replay protection, survive restart() */
    branch_state branches[MP1_MAX_BRANCHES];
    replay_slot replay[MP1_REPLAY_SLOTS];
    int64_t replay_clock;
    int offline;
    int64_t next_maintenance_us, next_publish_us, started_us;
};

/* ------------------------------------------------------------------ helpers */
static void notify(mp1_device *d, const char *what, const char *detail) {
    if (d->io.status) d->io.status(d->io.ctx, what, detail ? detail : "");
}

/* publishes an object as canonical JSON and frees it */
static size_t send_json(mp1_device *d, const char *topic, cJSON *object, int qos) {
    char *text = mp1_canon_json(object);
    cJSON_Delete(object);
    if (!text) return 0;
    size_t n = strlen(text);
    d->io.publish(d->io.ctx, topic, text, n, qos);
    free(text);
    return n;
}

/* instrumentation events for the dashboard (metadata only, never key material) */
static cJSON *event_new(mp1_device *d, const char *kind) {
    cJSON *e = cJSON_CreateObject();
    cJSON_AddNumberToObject(e, "ts", (double)mp1_epoch_ms() / 1000.0);
    cJSON_AddStringToObject(e, "source", d->cfg.device_id);
    cJSON_AddStringToObject(e, "kind", kind);
    return e;
}

/* the event travels as {"body": <json text>, "mac": HMAC(event key, text)} */
static void event_send(mp1_device *d, cJSON *e) {
    char topic[MP1_NAME_LEN + 32];
    snprintf(topic, sizeof(topic), "%s/%s", EVENTS, d->cfg.device_id);
    const cJSON *kind = cJSON_GetObjectItemCaseSensitive(e, "kind");
    const cJSON *detail = cJSON_GetObjectItemCaseSensitive(e, "reason");
    if (!detail) detail = cJSON_GetObjectItemCaseSensitive(e, "error");
    if (cJSON_IsString(kind)) {
        notify(d, kind->valuestring, cJSON_IsString(detail) ? detail->valuestring : NULL);
        if (strcmp(kind->valuestring, "published") && strcmp(kind->valuestring, "decrypt_ok"))
            mp1_log("%s: %s %s", d->cfg.device_id, kind->valuestring,
                    cJSON_IsString(detail) ? detail->valuestring : "");
    }
    char *body = mp1_canon_json(e);
    cJSON_Delete(e);
    if (!body) return;
    uint8_t mac[32];
    char hex[65];
    if (mp1_hmac_sha256(d->cfg.event_key, 32, (const uint8_t *)body, strlen(body), mac) == 0) {
        for (int i = 0; i < 32; i++) snprintf(hex + 2 * i, 3, "%02x", mac[i]);
        cJSON *wrapper = cJSON_CreateObject();
        cJSON_AddStringToObject(wrapper, "body", body);
        cJSON_AddStringToObject(wrapper, "mac", hex);
        send_json(d, topic, wrapper, 0);
    }
    free(body);
}

static void emit(mp1_device *d, const char *kind) { event_send(d, event_new(d, kind)); }

static void emit_text(mp1_device *d, const char *kind, const char *name, const char *value,
                      const char *name2, const char *value2) {
    cJSON *e = event_new(d, kind);
    if (name) cJSON_AddStringToObject(e, name, value);
    if (name2) cJSON_AddStringToObject(e, name2, value2);
    event_send(d, e);
}

static const char *get_string(const cJSON *o, const char *name) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, name);
    return cJSON_IsString(v) ? v->valuestring : NULL;
}

static int get_int(const cJSON *o, const char *name, int64_t *out) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, name);
    if (!cJSON_IsNumber(v) || v->valuedouble != (double)(int64_t)v->valuedouble
        || v->valuedouble < 0 || v->valuedouble > 9.0e15) return -1;
    *out = (int64_t)v->valuedouble;
    return 0;
}

static void put_be(uint8_t *out, uint64_t value, int bytes) {
    for (int i = bytes - 1; i >= 0; i--, value >>= 8) out[i] = (uint8_t)value;
}

static cJSON *parse(const uint8_t *data, size_t len) {
    cJSON *o = cJSON_ParseWithLength((const char *)data, len);
    if (o && !cJSON_IsObject(o)) { cJSON_Delete(o); return NULL; }
    return o;
}

static int decode_fixed(const cJSON *o, const char *name, uint8_t *out, size_t want) {
    size_t n = 0;
    uint8_t *raw = mp1_b64_decode(get_string(o, name), &n);
    int ok = raw && n == want;
    if (ok) memcpy(out, raw, want);
    free(raw);
    return ok ? 0 : -1;
}

static void add_b64(cJSON *o, const char *name, const uint8_t *data, size_t len) {
    char *text = mp1_b64_encode(data, len);
    cJSON_AddStringToObject(o, name, text ? text : "");
    free(text);
}

/* ML-DSA over the canonical message; adds nothing to `content` */
static char *sign_content(mp1_device *d, const char *label, const cJSON *content) {
    size_t len = 0;
    uint8_t *msg = mp1_canon_message(label, content, &len), *sig = malloc(MP1_SIG_LEN);
    char *out = NULL;
    if (msg && sig && mp1_sig_sign(d->cfg.secret_key, msg, len, sig) == 0) out = mp1_b64_encode(sig, MP1_SIG_LEN);
    free(msg);
    free(sig);
    return out;
}

static int verify_content(const uint8_t *public_key, const char *label, const cJSON *content, const char *signature) {
    size_t len = 0, sig_len = 0;
    uint8_t *msg = mp1_canon_message(label, content, &len);
    uint8_t *sig = mp1_b64_decode(signature, &sig_len);
    int ok = msg && sig && mp1_sig_verify(public_key, msg, len, sig, sig_len) == 0;
    free(msg);
    free(sig);
    return ok;
}

/* associated data of everything sent under the session key (sim/common.py session_aad) */
static uint8_t *session_aad(mp1_device *d, const char *kind, const char *branch, int64_t number,
                            const int64_t *version, size_t *len) {
    char label[32];
    snprintf(label, sizeof(label), "session-%s", kind);
    cJSON *list = cJSON_CreateArray();
    cJSON_AddItemToArray(list, cJSON_CreateString(d->cfg.device_id));
    cJSON_AddItemToArray(list, cJSON_CreateString(branch));
    cJSON_AddItemToArray(list, cJSON_CreateNumber((double)number));
    uint8_t *msg = mp1_canon_message(label, list, len);
    cJSON_Delete(list);
    if (msg && version) {
        uint8_t *bigger = realloc(msg, *len + 8);
        if (!bigger) { free(msg); return NULL; }
        msg = bigger;
        put_be(msg + *len, (uint64_t)*version, 8);
        *len += 8;
    }
    return msg;
}

static branch_state *find_branch(mp1_device *d, const char *name) {
    for (int i = 0; i < MP1_MAX_BRANCHES; i++)
        if (d->branches[i].used && strcmp(d->branches[i].name, name) == 0) return &d->branches[i];
    return NULL;
}

static const uint8_t *path_key(const branch_state *b, uint32_t node) {
    for (int i = 0; i < b->path_len; i++)
        if (b->node[i] == node) return b->key[i];
    return NULL;
}

static void clear_publishers(branch_state *b) {
    for (int i = 0; i < MP1_MAX_PUBLISHERS; i++) {
        free(b->pubs[i].key);
        memset(&b->pubs[i], 0, sizeof(b->pubs[i]));
    }
}

static publisher *find_publisher(branch_state *b, const char *sender) {
    for (int i = 0; i < MP1_MAX_PUBLISHERS; i++)
        if (b->pubs[i].key && strcmp(b->pubs[i].sender, sender) == 0) return &b->pubs[i];
    return NULL;
}

static void set_publisher(mp1_device *d, branch_state *b, const char *sender, const cJSON *entry) {
    const char *topic = get_string(entry, "topic");
    publisher *p = find_publisher(b, sender);
    if (!topic || strlen(sender) >= MP1_NAME_LEN || strlen(topic) >= MP1_TOPIC_LEN) return;
    for (int i = 0; !p && i < MP1_MAX_PUBLISHERS; i++)
        if (!b->pubs[i].key) p = &b->pubs[i];
    if (!p) { emit_text(d, "directory_full", "reason", "too many publishers for this device", NULL, NULL); return; }
    uint8_t *key = malloc(MP1_SIG_PK_LEN);
    if (!key || decode_fixed(entry, "public_key", key, MP1_SIG_PK_LEN) != 0) { free(key); return; }
    free(p->key);
    p->key = key;
    strcpy(p->sender, sender);
    strcpy(p->topic, topic);
}

static void emit_device_up(mp1_device *d) {
    cJSON *e = event_new(d, "device_up"), *list = cJSON_AddArrayToObject(e, "branches");
    for (int i = 0; i < MP1_MAX_BRANCHES; i++)
        if (d->branches[i].used) cJSON_AddItemToArray(list, cJSON_CreateString(d->branches[i].name));
    cJSON_AddBoolToObject(e, "offline", d->offline);
    cJSON_AddBoolToObject(e, "publishes", d->cfg.publishes);
    cJSON_AddBoolToObject(e, "subscribes", d->cfg.subscribes);
    if (d->cfg.publishes) cJSON_AddStringToObject(e, "publish_topic", d->cfg.publish_topic);
    else cJSON_AddNullToObject(e, "publish_topic");
    cJSON_AddStringToObject(e, "implementation", "c");
    event_send(d, e);
}

static void emit_credential(mp1_device *d, const char *kind, const branch_state *b, double process_us) {
    const uint8_t *root = path_key(b, 1);
    if (!root) return;
    char fp[9], node[12];
    cJSON *e = event_new(d, kind);
    cJSON_AddStringToObject(e, "branch", b->name);
    cJSON_AddNumberToObject(e, "key_version", (double)b->version);
    mp1_fingerprint(root, fp);
    cJSON_AddStringToObject(e, "key_fp", fp);
    cJSON *path = cJSON_AddObjectToObject(e, "path");
    for (int i = 0; i < b->path_len; i++) {
        snprintf(node, sizeof(node), "%u", (unsigned)b->node[i]);
        mp1_fingerprint(b->key[i], fp);
        cJSON_AddStringToObject(path, node, fp);
    }
    if (process_us >= 0) cJSON_AddNumberToObject(e, "process_us", process_us);
    event_send(d, e);
}

static void subscribe_branch(mp1_device *d, const char *branch) {
    char filter[MP1_TOPIC_LEN + 32];
    snprintf(filter, sizeof(filter), "%s/%s/lkh-rekey", BOOTSTRAP, branch);
    d->io.subscribe(d->io.ctx, filter, 1);
    if (d->cfg.subscribes) {
        snprintf(filter, sizeof(filter), "%s/#", branch);
        d->io.subscribe(d->io.ctx, filter, 0);
    }
}

/* -------------------------------------------------------------- onboarding */
static void device_topic(mp1_device *d, const char *leaf, char *out, size_t size) {
    snprintf(out, size, "%s/%s/%s", BOOTSTRAP, d->cfg.device_id, leaf);
}

/* step 1: signed and strictly increasing, so nobody else can ask for challenges */
static void send_hello(mp1_device *d) {
    char topic[MP1_NAME_LEN + 48];
    int64_t now = mp1_epoch_ms();
    d->hello_issued = now > d->hello_issued ? now : d->hello_issued + 1;
    cJSON *m = cJSON_CreateObject();
    cJSON_AddStringToObject(m, "device_id", d->cfg.device_id);
    cJSON_AddNumberToObject(m, "issued", (double)d->hello_issued);
    cJSON_AddStringToObject(m, "controller", d->controller_id);       /* signed, not sent */
    char *signature = sign_content(d, "onboard-hello", m);
    cJSON_DeleteItemFromObjectCaseSensitive(m, "controller");
    if (!signature) { cJSON_Delete(m); return; }
    cJSON_AddNumberToObject(m, "v", 2);
    cJSON_AddStringToObject(m, "signature", signature);
    free(signature);
    device_topic(d, "onboarding-hello", topic, sizeof(topic));
    send_json(d, topic, m, 1);
}

static void handle_challenge(mp1_device *d, const cJSON *m) {
    const char *challenge = get_string(m, "challenge");
    if (d->has_session || !challenge || strlen(challenge) >= sizeof(d->challenge)) return;
    strcpy(d->challenge, challenge);

    cJSON *request = cJSON_CreateObject();
    cJSON_AddStringToObject(request, "device_id", d->cfg.device_id);
    cJSON_AddStringToObject(request, "challenge", d->challenge);
    add_b64(request, "kem_public_key", d->kem_pk, MP1_KEM_PK_LEN);
    cJSON_AddStringToObject(request, "controller", d->controller_id);  /* signed, not sent */
    int64_t started = mp1_mono_us();
    char *signature = sign_content(d, "onboard-request", request);
    int64_t sign_us = mp1_mono_us() - started;
    cJSON_DeleteItemFromObjectCaseSensitive(request, "controller");
    if (!signature) { cJSON_Delete(request); emit_text(d, "onboard_failed", "error", "signing failed", NULL, NULL); return; }
    cJSON_AddNumberToObject(request, "v", 2);
    cJSON_AddStringToObject(request, "signature", signature);
    free(signature);
    char topic[MP1_NAME_LEN + 48];
    device_topic(d, "onboarding-request", topic, sizeof(topic));
    size_t bytes = send_json(d, topic, request, 1);
    cJSON *e = event_new(d, "onboard_requested");
    cJSON_AddNumberToObject(e, "bytes", (double)bytes);
    cJSON_AddNumberToObject(e, "sign_us", (double)sign_us);
    event_send(d, e);
}

static void handle_response(mp1_device *d, const cJSON *m) {
    const char *challenge = get_string(m, "challenge"), *ct_text = get_string(m, "kem_ciphertext");
    if (d->has_session || !d->challenge[0] || !challenge || strcmp(challenge, d->challenge) != 0) {
        emit_text(d, "onboard_response_ignored", "reason", "not the answer to our pending challenge", NULL, NULL);
        return;
    }
    uint8_t ct[MP1_KEM_CT_LEN], secret[32];
    cJSON *signed_part = cJSON_CreateObject();
    cJSON_AddStringToObject(signed_part, "device_id", d->cfg.device_id);
    cJSON_AddStringToObject(signed_part, "challenge", d->challenge);
    add_b64(signed_part, "kem_public_key", d->kem_pk, MP1_KEM_PK_LEN);
    cJSON_AddStringToObject(signed_part, "kem_ciphertext", ct_text ? ct_text : "");
    int ok = verify_content(d->cfg.controller_key, "onboard-response", signed_part, get_string(m, "signature"));
    cJSON_Delete(signed_part);
    if (!ok) { emit_text(d, "onboard_failed", "error", "invalid controller signature", NULL, NULL); return; }
    if (decode_fixed(m, "kem_ciphertext", ct, sizeof(ct)) != 0 || mp1_kem_decaps(d->kem_sk, ct, secret) != 0) {
        emit_text(d, "onboard_failed", "error", "bad KEM ciphertext", NULL, NULL);
        return;
    }
    cJSON *info = cJSON_CreateArray();
    cJSON_AddItemToArray(info, cJSON_CreateString(d->cfg.device_id));
    cJSON_AddItemToArray(info, cJSON_CreateString(d->challenge));
    size_t info_len = 0;
    uint8_t *info_bytes = mp1_canon_message("session", info, &info_len);
    cJSON_Delete(info);
    if (info_bytes && mp1_hkdf(secret, sizeof(secret), info_bytes, info_len, d->session) == 0) {
        d->has_session = 1;
        d->challenge[0] = '\0';
        d->update_seen = 0;
        d->resync_counter = 0;
        emit(d, "onboarded");
    }
    free(info_bytes);
    memset(secret, 0, sizeof(secret));
}

/* ------------------------------------------------------- credentials / LKH */
static void send_ack(mp1_device *d, const char *branch, int64_t version) {
    uint8_t nonce[12], ct[9], tag[16], joined[25];
    size_t aad_len = 0;
    uint8_t *aad = session_aad(d, "ack", branch, version, NULL, &aad_len);
    if (aad && mp1_random(nonce, sizeof(nonce)) == 0
        && mp1_gcm_encrypt(d->session, nonce, aad, aad_len, (const uint8_t *)"installed", 9, ct, tag) == 0) {
        memcpy(joined, ct, 9);
        memcpy(joined + 9, tag, 16);
        cJSON *m = cJSON_CreateObject();
        cJSON_AddNumberToObject(m, "v", 2);
        cJSON_AddStringToObject(m, "branch", branch);
        cJSON_AddNumberToObject(m, "key_version", (double)version);
        add_b64(m, "nonce", nonce, sizeof(nonce));
        add_b64(m, "ciphertext", joined, sizeof(joined));
        char topic[MP1_NAME_LEN + 48];
        device_topic(d, "branch-key-ack", topic, sizeof(topic));
        send_json(d, topic, m, 1);
    }
    free(aad);
}

static void handle_update(mp1_device *d, const cJSON *m) {
    if (!d->has_session) return;
    const char *branch = get_string(m, "branch");
    int64_t version = 0, counter = 0, v = 0;
    uint8_t nonce[12], *raw = NULL, *plain = NULL, *aad = NULL;
    size_t raw_len = 0, aad_len = 0;
    cJSON *body = NULL;
    if (get_int(m, "v", &v) || v != 2) return;
    if (!branch || strlen(branch) >= MP1_TOPIC_LEN || get_int(m, "key_version", &version)
        || get_int(m, "counter", &counter) || decode_fixed(m, "nonce", nonce, 12)) goto reject;
    raw = mp1_b64_decode(get_string(m, "ciphertext"), &raw_len);
    if (!raw || raw_len <= 16) goto reject;
    plain = malloc(raw_len - 16);
    aad = session_aad(d, "update", branch, counter, &version, &aad_len);
    if (!plain || !aad || mp1_gcm_decrypt(d->session, nonce, aad, aad_len, raw, raw_len - 16,
                                          raw + raw_len - 16, plain) != 0) goto reject;
    if (counter <= d->update_seen) {
        cJSON *e = event_new(d, "credential_replay_rejected");
        cJSON_AddStringToObject(e, "branch", branch);
        cJSON_AddNumberToObject(e, "counter", (double)counter);
        event_send(d, e);
        goto done;
    }
    body = cJSON_ParseWithLength((const char *)plain, raw_len - 16);
    const cJSON *paths = cJSON_GetObjectItemCaseSensitive(body, "path_keys");
    const cJSON *pubs = cJSON_GetObjectItemCaseSensitive(body, "publishers");
    int count = cJSON_GetArraySize(paths);
    if (!cJSON_IsObject(paths) || !cJSON_IsObject(pubs) || count < 1 || count > MP1_MAX_PATH) goto reject;
    d->update_seen = counter;

    branch_state *b = find_branch(d, branch);
    if (!b) {
        for (int i = 0; !b && i < MP1_MAX_BRANCHES; i++)
            if (!d->branches[i].used) b = &d->branches[i];
        if (!b) goto reject;
        b->used = 1;
        strcpy(b->name, branch);
        subscribe_branch(d, branch);          /* authenticated by the controller: we were added */
        emit_device_up(d);
    }
    if (!b->held || version >= b->version) {
        uint32_t node[MP1_MAX_PATH];
        uint8_t keys[MP1_MAX_PATH][32];
        int n = 0, has_root = 0;
        for (const cJSON *item = paths->child; item; item = item->next, n++) {
            size_t len = 0;
            uint8_t *key = mp1_b64_decode(cJSON_IsString(item) ? item->valuestring : NULL, &len);
            long id = strtol(item->string, NULL, 10);
            if (!key || len != 32 || id < 1) { free(key); goto reject; }
            node[n] = (uint32_t)id;
            has_root |= id == 1;
            memcpy(keys[n], key, 32);
            free(key);
        }
        if (!has_root) goto reject;
        b->path_len = n;
        memcpy(b->node, node, sizeof(node[0]) * (size_t)n);
        memcpy(b->key, keys, 32 * (size_t)n);
        b->version = version;
        b->held = 1;
        clear_publishers(b);
        for (const cJSON *item = pubs->child; item; item = item->next) set_publisher(d, b, item->string, item);
    }
    emit_credential(d, "credential_installed", b, -1);
    send_ack(d, branch, version);
    goto done;
reject:
    emit_text(d, "credential_rejected", "error", "invalid branch key update", NULL, NULL);
done:
    cJSON_Delete(body);
    free(raw);
    free(plain);
    free(aad);
}

/* one resync request under the session key, with a new counter; 0 if sent */
static int send_resync(mp1_device *d, const char *branch) {
    int sent = -1;
    int64_t counter = ++d->resync_counter;
    uint8_t nonce[12], joined[22];
    size_t aad_len = 0;
    uint8_t *aad = session_aad(d, "resync", branch, counter, NULL, &aad_len);
    if (aad && mp1_random(nonce, sizeof(nonce)) == 0
        && mp1_gcm_encrypt(d->session, nonce, aad, aad_len, (const uint8_t *)"resync", 6, joined, joined + 6) == 0) {
        cJSON *m = cJSON_CreateObject();
        cJSON_AddStringToObject(m, "branch", branch);
        cJSON_AddNumberToObject(m, "counter", (double)counter);
        add_b64(m, "nonce", nonce, sizeof(nonce));
        add_b64(m, "ciphertext", joined, sizeof(joined));
        char topic[MP1_NAME_LEN + 48];
        device_topic(d, "resync-request", topic, sizeof(topic));
        send_json(d, topic, m, 1);
        sent = 0;
    }
    free(aad);
    return sent;
}

static void request_resync(mp1_device *d, const char *branch, const char *reason) {
    branch_state *b = find_branch(d, branch);
    int64_t now = mp1_mono_us();
    if (!d->has_session || !b || (b->last_resync_us && now - b->last_resync_us < RESYNC_COOLDOWN_US)) return;
    b->last_resync_us = now;
    if (send_resync(d, branch) == 0) emit_text(d, "resync_requested", "branch", branch, "reason", reason);
}

static size_t lkh_aad(const char *branch, uint32_t target, uint32_t under, int64_t version, uint8_t *out) {
    static const char domain[] = "MP1-LKH-REKEY-v1";
    size_t at = sizeof(domain) - 1, n = strlen(branch);
    memcpy(out, domain, at);
    put_be(out + at, n, 2); at += 2;
    memcpy(out + at, branch, n); at += n;
    put_be(out + at, target, 4); at += 4;
    put_be(out + at, under, 4); at += 4;
    put_be(out + at, (uint64_t)version, 8); at += 8;
    return at;
}

/* LkhClient.process_rekey_package: open whatever our keys allow, until no progress;
 * succeed only if a new root (node 1) was obtained. */
static int lkh_apply(branch_state *b, const cJSON *entries, int64_t version) {
    uint8_t keys[MP1_MAX_PATH][32], done[MP1_MAX_PATH] = {0};
    memcpy(keys, b->key, sizeof(keys));
    int progress = 1, got_root = 0;
    while (progress) {
        progress = 0;
        for (const cJSON *item = entries->child; item; item = item->next) {
            int64_t target = 0, under = 0;
            if (get_int(item, "target_node_id", &target) || get_int(item, "encrypting_node_id", &under)) return -1;
            int t = -1, u = -1;
            for (int i = 0; i < b->path_len; i++) {
                if (b->node[i] == (uint32_t)target) t = i;
                if (b->node[i] == (uint32_t)under) u = i;
            }
            /* keys for nodes that are not on our path are useless to us */
            if (t < 0 || u < 0 || done[t]) continue;
            uint8_t nonce[12], aad[MP1_TOPIC_LEN + 64], blob[48], opened[32];
            if (decode_fixed(item, "nonce", nonce, 12) || decode_fixed(item, "ciphertext", blob, 48)) continue;
            size_t n = lkh_aad(b->name, (uint32_t)target, (uint32_t)under, version, aad);
            if (mp1_gcm_decrypt(keys[u], nonce, aad, n, blob, 32, blob + 32, opened) != 0) continue;
            memcpy(keys[t], opened, 32);
            done[t] = 1;
            progress = 1;
            got_root |= target == 1;
        }
    }
    if (!got_root) return -1;
    memcpy(b->key, keys, sizeof(keys));
    b->version = version;
    return 0;
}

static void handle_rekey(mp1_device *d, const char *branch, cJSON *m) {
    branch_state *b = find_branch(d, branch);
    if (!b || !b->held) return;
    cJSON *signature = cJSON_DetachItemFromObjectCaseSensitive(m, "signature");
    const char *error = NULL;
    int64_t target = 0;
    /* nothing in the broadcast is trusted until the controller signature checks out */
    if (!cJSON_IsString(signature)) error = "not a signed rekey message";
    else if (!verify_content(d->cfg.controller_key, "rekey", m, signature->valuestring))
        error = "controller signature is invalid";
    cJSON_Delete(signature);
    const char *signed_branch = get_string(m, "branch");
    const cJSON *entries = cJSON_GetObjectItemCaseSensitive(m, "entries");
    const cJSON *pubs = cJSON_GetObjectItemCaseSensitive(m, "publishers");
    const cJSON *added = cJSON_GetObjectItemCaseSensitive(pubs, "added");
    const cJSON *removed = cJSON_GetObjectItemCaseSensitive(pubs, "removed");
    if (!error && (!signed_branch || strcmp(signed_branch, branch) || get_int(m, "key_version", &target)
                   || !cJSON_IsArray(entries) || !cJSON_IsObject(added) || !cJSON_IsArray(removed)))
        error = "signed content does not match this branch";
    for (const cJSON *item = error ? NULL : entries->child; item; item = item->next) {
        int64_t v = 0;
        if (get_int(item, "key_version", &v) || v != target) error = "entry version differs from the signed version";
    }
    if (error) { emit_text(d, "rekey_bad_signature", "branch", branch, "error", error); return; }

    if (target < b->version) return;                                   /* old broadcast */
    for (const cJSON *item = removed->child; item; item = item->next) {
        publisher *p = cJSON_IsString(item) ? find_publisher(b, item->valuestring) : NULL;
        if (p) { free(p->key); memset(p, 0, sizeof(*p)); }
    }
    for (const cJSON *item = added->child; item; item = item->next) set_publisher(d, b, item->string, item);
    if (target == b->version) return;                                  /* keys already applied */
    if (target != b->version + 1) {
        emit_text(d, "rekey_gap", "branch", branch, NULL, NULL);
        request_resync(d, branch, "version gap");
        return;
    }
    int64_t started = mp1_mono_us();
    if (lkh_apply(b, entries, target) != 0) {
        cJSON *e = event_new(d, "rekey_failed");
        cJSON_AddStringToObject(e, "branch", branch);
        cJSON_AddNumberToObject(e, "target", (double)target);
        cJSON_AddStringToObject(e, "error", "could not decrypt a new root key");
        event_send(d, e);
        request_resync(d, branch, "rekey failed");
        return;
    }
    emit_credential(d, "rekey_applied", b, (double)(mp1_mono_us() - started));
}

/* --------------------------------------------------------------- telemetry */
static size_t message_aad(const char *topic, const char *sender, int64_t version, int64_t sequence, uint8_t *out) {
    static const char domain[] = "MP1-MSG-v1";
    size_t at = sizeof(domain) - 1, t = strlen(topic), s = strlen(sender);
    memcpy(out, domain, at);
    put_be(out + at, t, 2); at += 2;
    memcpy(out + at, topic, t); at += t;
    put_be(out + at, s, 2); at += 2;
    memcpy(out + at, sender, s); at += s;
    put_be(out + at, (uint64_t)version, 8); at += 8;
    put_be(out + at, (uint64_t)sequence, 8); at += 8;
    return at;
}

/* encrypt `text` for `topic` as `sender`, sign it with our identity key and publish */
static size_t publish_envelope(mp1_device *d, const branch_state *b, const char *topic, const char *sender,
                               const char *text, int64_t sequence) {
    const uint8_t *root = path_key(b, 1);
    size_t len = strlen(text);
    uint8_t topic_key[32], nonce[12], tag[16], aad[MP1_TOPIC_LEN + MP1_NAME_LEN + 40];
    uint8_t *cipher = malloc(len ? len : 1);
    size_t sent = 0;
    if (!cipher || !root || mp1_derive_topic_key(root, b->name, topic, topic_key) != 0
        || mp1_random(nonce, sizeof(nonce)) != 0) goto done;
    size_t aad_len = message_aad(topic, sender, b->version, sequence, aad);
    if (mp1_gcm_encrypt(topic_key, nonce, aad, aad_len, (const uint8_t *)text, len, cipher, tag) != 0) goto done;
    cJSON *wrapper = cJSON_CreateObject(), *envelope = cJSON_AddObjectToObject(wrapper, "envelope");
    cJSON_AddStringToObject(wrapper, "topic", topic);
    cJSON_AddNumberToObject(envelope, "protocol_version", 1);
    cJSON_AddNumberToObject(envelope, "key_version", (double)b->version);
    cJSON_AddNumberToObject(envelope, "sequence", (double)sequence);
    cJSON_AddStringToObject(envelope, "sender_id", sender);
    add_b64(envelope, "nonce", nonce, sizeof(nonce));
    add_b64(envelope, "ciphertext", cipher, len);
    add_b64(envelope, "tag", tag, sizeof(tag));
    char *signature = sign_content(d, "telemetry", wrapper);
    envelope = cJSON_DetachItemFromObjectCaseSensitive(wrapper, "envelope");
    cJSON_Delete(wrapper);
    if (signature) {
        cJSON_AddStringToObject(envelope, "signature", signature);
        sent = send_json(d, topic, envelope, 0);
        free(signature);
    } else cJSON_Delete(envelope);
done:
    free(cipher);
    return sent;
}

static void publish_reading(mp1_device *d) {
    branch_state *b = find_branch(d, d->cfg.publish_branch);
    if (!b || !b->held) return;
    uint8_t r[2];
    if (mp1_random(r, 2) != 0) return;
    char text[96];
    int64_t now = mp1_epoch_ms();
    snprintf(text, sizeof(text), "{\"v\": %u.%02u, \"ts\": %lld.%03d}", (unsigned)(r[0] % 100), (unsigned)(r[1] % 100),
             (long long)(now / 1000), (int)(now % 1000));
    int64_t sequence = ++d->sequence, started = mp1_mono_us();
    size_t bytes = publish_envelope(d, b, d->cfg.publish_topic, d->cfg.device_id, text, sequence);
    if (!bytes) return;
    cJSON *e = event_new(d, "published");
    cJSON_AddStringToObject(e, "topic", d->cfg.publish_topic);
    cJSON_AddNumberToObject(e, "key_version", (double)b->version);
    cJSON_AddNumberToObject(e, "seq", (double)sequence);
    cJSON_AddNumberToObject(e, "bytes", (double)bytes);
    cJSON_AddNumberToObject(e, "seal_us", (double)(mp1_mono_us() - started));
    event_send(d, e);
}

static void reject(mp1_device *d, const char *topic, const char *reason, const branch_state *b) {
    cJSON *e = event_new(d, "decrypt_reject");
    cJSON_AddStringToObject(e, "topic", topic);
    cJSON_AddStringToObject(e, "reason", reason);
    cJSON_AddNumberToObject(e, "held", (double)b->version);
    event_send(d, e);
}

/* strictly increasing sequence per (topic, sender, version); remembers the most recent senders */
static int replay_accept(mp1_device *d, const char *topic, const char *sender, int64_t version, int64_t sequence) {
    char text[MP1_TOPIC_LEN + MP1_NAME_LEN + 32];
    uint8_t id[32];
    int n = snprintf(text, sizeof(text), "%s\n%s\n%lld", topic, sender, (long long)version);
    mp1_sha256((const uint8_t *)text, (size_t)n, id);
    replay_slot *oldest = &d->replay[0];
    for (int i = 0; i < MP1_REPLAY_SLOTS; i++) {
        replay_slot *s = &d->replay[i];
        if (s->used_at && memcmp(s->id, id, 32) == 0) {
            if (sequence <= s->sequence) return -1;
            s->sequence = sequence;
            s->used_at = ++d->replay_clock;
            return 0;
        }
        if (s->used_at < oldest->used_at) oldest = s;
    }
    memcpy(oldest->id, id, 32);
    oldest->sequence = sequence;
    oldest->used_at = ++d->replay_clock;
    return 0;
}

static void handle_telemetry(mp1_device *d, const char *topic, const uint8_t *data, size_t len) {
    branch_state *b = NULL;
    for (int i = 0; !b && i < MP1_MAX_BRANCHES; i++) {
        branch_state *c = &d->branches[i];
        size_t n = strlen(c->name);
        if (c->used && c->held && strncmp(topic, c->name, n) == 0 && topic[n] == '/') b = c;
    }
    if (!b) return;
    cJSON *envelope = parse(data, len), *signature = NULL;
    int64_t version = 0, sequence = 0, protocol = 0;
    uint8_t nonce[12], tag[16], topic_key[32], aad[MP1_TOPIC_LEN + MP1_NAME_LEN + 40];
    uint8_t *cipher = NULL, *plain = NULL;
    size_t cipher_len = 0;
    if (!envelope || get_int(envelope, "key_version", &version)) { reject(d, topic, "malformed", b); goto done; }
    if (version > b->version) {
        reject(d, topic, "key_version_ahead", b);
        request_resync(d, b->name, "ahead of held key");
        goto done;
    }
    if (version < b->version) { reject(d, topic, "stale_version", b); goto done; }
    signature = cJSON_DetachItemFromObjectCaseSensitive(envelope, "signature");
    const char *sender = get_string(envelope, "sender_id");
    publisher *p = (sender && strlen(sender) < MP1_NAME_LEN) ? find_publisher(b, sender) : NULL;
    if (!p) { reject(d, topic, "unknown_sender", b); goto done; }
    if (strcmp(p->topic, topic) != 0) { reject(d, topic, "wrong_topic", b); goto done; }

    cJSON *wrapper = cJSON_CreateObject();
    cJSON_AddStringToObject(wrapper, "topic", topic);
    cJSON_AddItemToObject(wrapper, "envelope", cJSON_Duplicate(envelope, 1));
    int64_t started = mp1_mono_us();
    int genuine = cJSON_IsString(signature) && verify_content(p->key, "telemetry", wrapper, signature->valuestring);
    cJSON_Delete(wrapper);
    if (!genuine) { reject(d, topic, "bad_signature", b); goto done; }

    if (get_int(envelope, "protocol_version", &protocol) || protocol != 1 || cJSON_GetArraySize(envelope) != 7
        || get_int(envelope, "sequence", &sequence) || sequence < 1
        || decode_fixed(envelope, "nonce", nonce, 12) || decode_fixed(envelope, "tag", tag, 16)) {
        reject(d, topic, "auth_failed", b);
        goto done;
    }
    cipher = mp1_b64_decode(get_string(envelope, "ciphertext"), &cipher_len);
    plain = cipher ? malloc(cipher_len + 1) : NULL;
    const uint8_t *root = path_key(b, 1);
    if (!plain || !root || mp1_derive_topic_key(root, b->name, topic, topic_key) != 0) {
        reject(d, topic, "auth_failed", b);
        goto done;
    }
    size_t aad_len = message_aad(topic, sender, version, sequence, aad);
    if (mp1_gcm_decrypt(topic_key, nonce, aad, aad_len, cipher, cipher_len, tag, plain) != 0) {
        reject(d, topic, "auth_failed", b);
        goto done;
    }
    int64_t open_us = mp1_mono_us() - started;
    if (replay_accept(d, topic, sender, version, sequence) != 0) { reject(d, topic, "replay", b); goto done; }
    plain[cipher_len] = '\0';
    cJSON *e = event_new(d, "decrypt_ok");
    cJSON_AddStringToObject(e, "topic", topic);
    cJSON_AddStringToObject(e, "sender", sender);
    cJSON_AddNumberToObject(e, "key_version", (double)version);
    cJSON_AddNumberToObject(e, "seq", (double)sequence);
    cJSON *reading = cJSON_Parse((const char *)plain);
    const cJSON *ts = cJSON_GetObjectItemCaseSensitive(reading, "ts");
    if (cJSON_IsNumber(ts)) cJSON_AddNumberToObject(e, "latency_ms", (double)mp1_epoch_ms() - ts->valuedouble * 1000.0);
    else cJSON_AddNullToObject(e, "latency_ms");
    cJSON_Delete(reading);
    cJSON_AddNumberToObject(e, "open_us", (double)open_us);
    cJSON *sample = cJSON_CreateObject();
    cJSON_AddStringToObject(sample, "device", d->cfg.device_id);
    cJSON_AddStringToObject(sample, "topic", topic);
    cJSON_AddNumberToObject(sample, "seq", (double)sequence);
    cJSON_AddStringToObject(sample, "plaintext", (const char *)plain);
    char *sample_text = mp1_canon_json(sample);         /* for a local display; never sent over MQTT */
    if (sample_text) notify(d, "reading", sample_text);
    free(sample_text);
    cJSON_Delete(sample);
    event_send(d, e);
done:
    cJSON_Delete(signature);
    cJSON_Delete(envelope);
    free(cipher);
    free(plain);
}

/* ------------------------------------------------------- simulation control */
static void reset_secrets(mp1_device *d) {
    d->has_session = 0;
    memset(d->session, 0, sizeof(d->session));
    d->challenge[0] = '\0';
    for (int i = 0; i < MP1_MAX_BRANCHES; i++) clear_publishers(&d->branches[i]);
    memset(d->branches, 0, sizeof(d->branches));
    for (int i = 0; i < d->cfg.branch_count; i++) {
        d->branches[i].used = 1;
        strcpy(d->branches[i].name, d->cfg.branches[i]);
    }
    memset(d->replay, 0, sizeof(d->replay));
    mp1_kem_keypair(d->kem_pk, d->kem_sk);
}

static void restart(mp1_device *d) {
    reset_secrets(d);
    emit(d, "restarted");
    emit_device_up(d);
    send_hello(d);
}

void mp1_device_set_offline(mp1_device *d, int offline) {
    if (offline && !d->offline) {
        d->offline = 1;
        emit(d, "went_offline");
    } else if (!offline && d->offline) {
        d->offline = 0;
        emit(d, "back_online");
        if (!d->has_session) send_hello(d);
        for (int i = 0; i < MP1_MAX_BRANCHES; i++)
            if (d->branches[i].used) {
                d->branches[i].last_resync_us = 0;
                request_resync(d, d->branches[i].name, "back online");
            }
    }
}

static branch_state *attack_branch(mp1_device *d, const char *wanted) {
    for (int i = 0; i < MP1_MAX_BRANCHES; i++)
        if (d->branches[i].held && (!wanted || strcmp(d->branches[i].name, wanted) == 0)) return &d->branches[i];
    return NULL;
}

/* demonstration: push our own root key using only what a member knows */
static void attack_forge_rekey(mp1_device *d, const char *wanted) {
    branch_state *b = attack_branch(d, wanted);
    if (!b) return;
    int64_t target = b->version + 1;
    uint8_t nonce[12], evil[32], blob[48], aad[MP1_TOPIC_LEN + 64];
    mp1_random(nonce, sizeof(nonce));
    mp1_random(evil, sizeof(evil));
    size_t n = lkh_aad(b->name, 1, 1, target, aad);
    if (mp1_gcm_encrypt(path_key(b, 1), nonce, aad, n, evil, 32, blob, blob + 32) != 0) return;
    cJSON *m = cJSON_CreateObject(), *entries = cJSON_CreateArray(), *entry = cJSON_CreateObject();
    cJSON_AddStringToObject(m, "branch", b->name);
    cJSON_AddNumberToObject(m, "key_version", (double)target);
    cJSON_AddNumberToObject(entry, "target_node_id", 1);
    cJSON_AddNumberToObject(entry, "encrypting_node_id", 1);
    cJSON_AddNumberToObject(entry, "key_version", (double)target);
    add_b64(entry, "nonce", nonce, sizeof(nonce));
    add_b64(entry, "ciphertext", blob, sizeof(blob));
    cJSON_AddItemToArray(entries, entry);
    cJSON_AddItemToObject(m, "entries", entries);
    cJSON *pubs = cJSON_AddObjectToObject(m, "publishers");
    cJSON_AddObjectToObject(pubs, "added");
    cJSON_AddArrayToObject(pubs, "removed");
    char *signature = sign_content(d, "rekey", m);          /* signed with OUR key */
    if (!signature) { cJSON_Delete(m); return; }
    cJSON_AddStringToObject(m, "signature", signature);
    free(signature);
    char topic[MP1_TOPIC_LEN + 48];
    snprintf(topic, sizeof(topic), "%s/%s/lkh-rekey", BOOTSTRAP, b->name);
    emit_text(d, "insider_attack", "attack", "forge rekey", "branch", b->name);
    send_json(d, topic, m, 1);
}

static void attack_impersonate(mp1_device *d, const char *wanted) {
    branch_state *b = attack_branch(d, wanted);
    if (b)
        for (int i = 0; i < MP1_MAX_PUBLISHERS; i++)
            if (b->pubs[i].key && strcmp(b->pubs[i].sender, d->cfg.device_id) != 0) {
                char attack[MP1_NAME_LEN + 16];
                snprintf(attack, sizeof(attack), "impersonate %s", b->pubs[i].sender);
                publish_envelope(d, b, b->pubs[i].topic, b->pubs[i].sender, "{\"v\": 999.0, \"ts\": 0}",
                                 mp1_epoch_ms() + 1000000);
                emit_text(d, "insider_attack", "attack", attack, "branch", b->name);
                return;
            }
    emit_text(d, "insider_attack_skipped", "reason", "no other publisher known on a held branch", NULL, NULL);
}

/* rate-limit demonstration: misbehave by sending many genuine requests at once */
static void spam(mp1_device *d) {
    branch_state *b = attack_branch(d, NULL);
    if (!b || !d->has_session) {
        emit_text(d, "insider_attack_skipped", "reason", "no keys held yet", NULL, NULL);
        return;
    }
    for (int i = 0; i < 40; i++) send_resync(d, b->name);
    emit_text(d, "insider_attack", "attack", "send 40 resync requests at once", "branch", b->name);
}

static void report(mp1_device *d) {
    emit_device_up(d);
    if (d->has_session) emit(d, "onboarded");
    for (int i = 0; i < MP1_MAX_BRANCHES; i++)
        if (d->branches[i].held) emit_credential(d, "credential_installed", &d->branches[i], -1);
}

/* only fresh commands signed by the operator and addressed to this topic */
static int control_is_genuine(mp1_device *d, const char *target_topic, cJSON *m) {
    cJSON *signature = cJSON_DetachItemFromObjectCaseSensitive(m, "signature");
    const char *target = get_string(m, "target");
    int64_t issued = 0;
    int ok = cJSON_IsString(signature) && target && strcmp(target, target_topic) == 0
             && get_int(m, "issued", &issued) == 0;
    if (ok) {
        int64_t *last = strcmp(target, "all") == 0 ? &d->control_all : &d->control_own;
        int64_t age = mp1_epoch_ms() - issued;
        ok = age < CONTROL_WINDOW_MS && age > -CONTROL_WINDOW_MS && issued > *last
             && verify_content(d->cfg.operator_key, "control", m, signature->valuestring);
        if (ok) *last = issued;
    }
    cJSON_Delete(signature);
    return ok;
}

static void handle_control(mp1_device *d, const char *target_topic, cJSON *m) {
    if (!m || !control_is_genuine(d, target_topic, m)) {
        emit_text(d, "control_rejected", "reason", "not a fresh command signed by the operator", NULL, NULL);
        return;
    }
    const char *cmd = get_string(m, "cmd");
    if (!cmd) return;
    if (!strcmp(cmd, "offline")) mp1_device_set_offline(d, 1);
    else if (!strcmp(cmd, "online")) mp1_device_set_offline(d, 0);
    else if (!strcmp(cmd, "restart") || !strcmp(cmd, "reset")) {
        char ignored[96];
        if (!strcmp(cmd, "reset") && d->io.netem) d->io.netem(d->io.ctx, 0, 0, ignored, sizeof(ignored));
        d->offline = 0;
        restart(d);
    }
    else if (!strcmp(cmd, "report")) report(d);
    else if (!strcmp(cmd, "spam")) spam(d);
    else if (!strcmp(cmd, "attack_forge_rekey")) attack_forge_rekey(d, get_string(m, "branch"));
    else if (!strcmp(cmd, "attack_impersonate")) attack_impersonate(d, get_string(m, "branch"));
    else if (!strcmp(cmd, "netem")) {
        const cJSON *delay = cJSON_GetObjectItemCaseSensitive(m, "delay_ms");
        const cJSON *loss = cJSON_GetObjectItemCaseSensitive(m, "loss_pct");
        char result[96] = "network emulation is not available on this device";
        int rc = -1;
        if (d->io.netem)
            rc = d->io.netem(d->io.ctx, cJSON_IsNumber(delay) ? delay->valueint : 0,
                             cJSON_IsNumber(loss) ? loss->valuedouble : 0, result, sizeof(result));
        emit_text(d, rc == 0 ? "netem_applied" : "netem_failed", rc == 0 ? "setting" : "error", result, NULL, NULL);
    }
}

/* ------------------------------------------------------------------ public */
mp1_device *mp1_device_create(const mp1_config *config, const mp1_transport *transport) {
    if (config->branch_count < 0 || config->branch_count > MP1_MAX_BRANCHES) return NULL;
    mp1_device *d = calloc(1, sizeof(*d));
    if (!d) return NULL;
    d->cfg = *config;
    d->io = *transport;
    uint8_t digest[32];
    mp1_sha256(d->cfg.controller_key, MP1_SIG_PK_LEN, digest);
    for (int i = 0; i < 32; i++) snprintf(d->controller_id + 2 * i, 3, "%02x", digest[i]);
    d->sequence = mp1_epoch_ms();             /* restart-safe, strictly increasing */
    reset_secrets(d);
    return d;
}

void mp1_device_destroy(mp1_device *d) {
    if (!d) return;
    for (int i = 0; i < MP1_MAX_BRANCHES; i++) clear_publishers(&d->branches[i]);
    memset(d, 0, sizeof(*d));
    free(d);
}

void mp1_device_on_connect(mp1_device *d) {
    static const char *leaves[] = {"onboarding-challenge", "onboarding-response", "branch-key-update"};
    char filter[MP1_NAME_LEN + 48];
    for (int i = 0; i < 3; i++) {
        device_topic(d, leaves[i], filter, sizeof(filter));
        d->io.subscribe(d->io.ctx, filter, 1);
    }
    snprintf(filter, sizeof(filter), "%s/%s", CONTROL, d->cfg.device_id);
    d->io.subscribe(d->io.ctx, filter, 1);
    d->io.subscribe(d->io.ctx, CONTROL "/all", 1);
    for (int i = 0; i < MP1_MAX_BRANCHES; i++)
        if (d->branches[i].used) subscribe_branch(d, d->branches[i].name);
    emit_device_up(d);
    d->started_us = mp1_mono_us();
    d->next_maintenance_us = d->started_us + MAINTENANCE_US;
    if (!d->has_session) send_hello(d);
}

void mp1_device_on_message(mp1_device *d, const char *topic, const uint8_t *data, size_t len) {
    const size_t boot = strlen(BOOTSTRAP), control = strlen(CONTROL);
    if (strncmp(topic, CONTROL "/", control + 1) == 0) {
        cJSON *m = parse(data, len);
        handle_control(d, topic + control + 1, m);
        cJSON_Delete(m);
        return;
    }
    if (d->offline) return;                            /* simulated link outage */
    if (strncmp(topic, BOOTSTRAP "/", boot + 1) != 0) {
        if (d->cfg.subscribes && topic[0] != '_') handle_telemetry(d, topic, data, len);
        return;
    }
    const char *rest = topic + boot + 1;
    size_t n = strlen(rest), id = strlen(d->cfg.device_id);
    const char *leaf = (strncmp(rest, d->cfg.device_id, id) == 0 && rest[id] == '/') ? rest + id + 1 : NULL;
    int rekey = n > 10 && strcmp(rest + n - 10, "/lkh-rekey") == 0;
    if (!leaf && !rekey) return;
    cJSON *m = parse(data, len);
    if (rekey) {
        char branch[MP1_TOPIC_LEN];
        if (n - 10 < sizeof(branch)) {
            memcpy(branch, rest, n - 10);
            branch[n - 10] = '\0';
            if (m) handle_rekey(d, branch, m);
            else emit_text(d, "rekey_bad_signature", "branch", branch, "error", "not a signed rekey message");
        }
    } else if (m) {
        if (!strcmp(leaf, "onboarding-challenge")) handle_challenge(d, m);
        else if (!strcmp(leaf, "onboarding-response")) handle_response(d, m);
        else if (!strcmp(leaf, "branch-key-update")) handle_update(d, m);
    }
    cJSON_Delete(m);
}

void mp1_device_tick(mp1_device *d) {
    int64_t now = mp1_mono_us();
    if (d->offline) return;
    if (now >= d->next_maintenance_us) {
        d->next_maintenance_us = now + MAINTENANCE_US;
        if (!d->has_session) send_hello(d);
        else if (now - d->started_us > 2 * MAINTENANCE_US)
            for (int i = 0; i < MP1_MAX_BRANCHES; i++)
                if (d->branches[i].used && !d->branches[i].held)
                    request_resync(d, d->branches[i].name, "missing credential");
    }
    if (d->cfg.publishes && now >= d->next_publish_us) {
        d->next_publish_us = now + (int64_t)(d->cfg.interval_ms > 0 ? d->cfg.interval_ms : 2000) * 1000;
        publish_reading(d);
    }
}

int mp1_device_key_info(const mp1_device *d, int *version, char fingerprint[9]) {
    for (int i = 0; i < MP1_MAX_BRANCHES; i++)
        if (d->branches[i].held) {
            const uint8_t *root = path_key(&d->branches[i], 1);
            if (!root) continue;
            if (version) *version = (int)d->branches[i].version;
            if (fingerprint) mp1_fingerprint(root, fingerprint);
            return 1;
        }
    return 0;
}
