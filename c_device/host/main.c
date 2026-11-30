/* The C device as a Linux program, talking to the real Mosquitto broker.
 *
 *   mp1-device --id vendor                      (role taken from topology.json)
 *
 * Environment: BROKER_HOST, BROKER_PORT, PROVISION_DIR, TOPOLOGY (as for the Python parts). */
#include <netdb.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <mosquitto.h>

#include "cJSON.h"
#include "mp1_device.h"
#include "mp1_platform.h"

static volatile sig_atomic_t stopping;
static void on_signal(int sig) { (void)sig; stopping = 1; }

static const char *env_or(const char *name, const char *fallback) {
    const char *v = getenv(name);
    return v && *v ? v : fallback;
}

static char *read_file(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    rewind(f);
    char *data = size >= 0 ? malloc((size_t)size + 1) : NULL;
    if (data && fread(data, 1, (size_t)size, f) != (size_t)size) { free(data); data = NULL; }
    if (data) { data[size] = '\0'; if (len) *len = (size_t)size; }
    fclose(f);
    return data;
}

static int load_key(const char *path, uint8_t *out, size_t want) {
    size_t len = 0;
    char *data = read_file(path, &len);
    int ok = data && len == want;
    if (ok) memcpy(out, data, want);
    free(data);
    if (!ok) fprintf(stderr, "cannot read %zu-byte key %s\n", want, path);
    return ok ? 0 : -1;
}

static int load_config(const char *id, mp1_config *cfg) {
    char path[512];
    const char *dir = env_or("PROVISION_DIR", "/provision");
    memset(cfg, 0, sizeof(*cfg));
    if (strlen(id) >= sizeof(cfg->device_id)) return -1;
    strcpy(cfg->device_id, id);
    snprintf(path, sizeof(path), "%s/devices/%s.key", dir, id);
    if (load_key(path, cfg->secret_key, MP1_SIG_SK_LEN)) return -1;
    snprintf(path, sizeof(path), "%s/controller.pub", dir);
    if (load_key(path, cfg->controller_key, MP1_SIG_PK_LEN)) return -1;
    snprintf(path, sizeof(path), "%s/operator.pub", dir);
    if (load_key(path, cfg->operator_key, MP1_SIG_PK_LEN)) return -1;
    snprintf(path, sizeof(path), "%s/events/%s.key", dir, id);
    if (load_key(path, cfg->event_key, 32)) return -1;

    char *text = read_file(env_or("TOPOLOGY", "/config/topology.json"), NULL);
    cJSON *topology = text ? cJSON_Parse(text) : NULL;
    free(text);
    const cJSON *device = cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(topology, "devices"), id);
    if (!device) { fprintf(stderr, "%s is not in the topology\n", id); cJSON_Delete(topology); return -1; }
    const cJSON *branches = cJSON_GetObjectItemCaseSensitive(topology, "branches");
    for (const cJSON *b = branches ? branches->child : NULL; b; b = b->next)
        for (const cJSON *m = b->child; m; m = m->next)
            if (cJSON_IsString(m) && !strcmp(m->valuestring, id) && cfg->branch_count < MP1_MAX_BRANCHES)
                snprintf(cfg->branches[cfg->branch_count++], MP1_TOPIC_LEN, "%s", b->string);
    cfg->subscribes = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(device, "subscribe"));
    const cJSON *publish = cJSON_GetObjectItemCaseSensitive(device, "publish");
    if (cJSON_IsObject(publish)) {
        const cJSON *branch = cJSON_GetObjectItemCaseSensitive(publish, "branch");
        const cJSON *topic = cJSON_GetObjectItemCaseSensitive(publish, "topic");
        const cJSON *interval = cJSON_GetObjectItemCaseSensitive(publish, "interval");
        if (cJSON_IsString(branch) && cJSON_IsString(topic)) {
            cfg->publishes = 1;
            snprintf(cfg->publish_branch, MP1_TOPIC_LEN, "%s", branch->valuestring);
            snprintf(cfg->publish_topic, MP1_TOPIC_LEN, "%s", topic->valuestring);
            cfg->interval_ms = cJSON_IsNumber(interval) ? (int)(interval->valuedouble * 1000) : 2000;
        }
    }
    cJSON_Delete(topology);
    return 0;
}

static void transport_publish(void *ctx, const char *topic, const void *data, size_t len, int qos) {
    mosquitto_publish(ctx, NULL, topic, (int)len, data, qos, false);
}
static void transport_subscribe(void *ctx, const char *filter, int qos) { mosquitto_subscribe(ctx, NULL, filter, qos); }

/* DEMO ONLY: show a decrypted sample on the dashboard (plain HTTP, never over MQTT) */
static void post_sample(const char *json) {
    static int64_t last_ms;
    int64_t now = mp1_epoch_ms();
    if (now - last_ms < 500) return;
    last_ms = now;
    char url[256];
    snprintf(url, sizeof(url), "%s", env_or("DASHBOARD_URL", "http://dashboard:8000"));
    if (strncmp(url, "http://", 7)) return;
    char *host = url + 7, *port = strchr(host, ':');
    if (port) *port++ = '\0';
    struct addrinfo hints = {.ai_socktype = SOCK_STREAM}, *found = NULL;
    if (getaddrinfo(host, port ? port : "80", &hints, &found) != 0) return;
    int fd = socket(found->ai_family, found->ai_socktype, found->ai_protocol);
    struct timeval limit = {.tv_sec = 1};
    if (fd >= 0) {
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit));
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit));
        if (connect(fd, found->ai_addr, found->ai_addrlen) == 0) {
            char head[256], reply[64];
            int n = snprintf(head, sizeof(head), "POST /api/demo HTTP/1.0\r\nHost: %s\r\n"
                             "Content-Type: application/json\r\nContent-Length: %zu\r\n\r\n", host, strlen(json));
            if (send(fd, head, (size_t)n, MSG_NOSIGNAL) == n && send(fd, json, strlen(json), MSG_NOSIGNAL) > 0)
                (void)!recv(fd, reply, sizeof(reply), 0);
        }
        close(fd);
    }
    freeaddrinfo(found);
}

static void transport_status(void *ctx, const char *what, const char *detail) {
    (void)ctx;
    if (!strcmp(what, "reading")) post_sample(detail);
}

/* same limits as sim/common.py apply_netem; arguments are numbers only, no shell */
static int run_tc(char *const argv[]) {
    pid_t pid = fork();
    if (pid == 0) { execvp(argv[0], argv); _exit(127); }
    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static int transport_netem(void *ctx, int delay_ms, double loss_pct, char *result, size_t size) {
    (void)ctx;
    delay_ms = delay_ms < 0 ? 0 : delay_ms > 2000 ? 2000 : delay_ms;
    loss_pct = loss_pct < 0 ? 0 : loss_pct > 30 ? 30 : loss_pct;
    if (delay_ms == 0 && loss_pct == 0) {
        char *clear[] = {"tc", "qdisc", "del", "dev", "eth0", "root", NULL};
        run_tc(clear);
        snprintf(result, size, "cleared");
        return 0;
    }
    char delay[24], loss[24];
    snprintf(delay, sizeof(delay), "%dms", delay_ms);
    snprintf(loss, sizeof(loss), "%.1f%%", loss_pct);
    char *set[] = {"tc", "qdisc", "replace", "dev", "eth0", "root", "netem", "delay", delay, "loss", loss, NULL};
    if (run_tc(set) != 0) { snprintf(result, size, "tc failed"); return -1; }
    snprintf(result, size, "delay %d ms, loss %.1f%%", delay_ms, loss_pct);
    return 0;
}

static mp1_device *device;
static void on_connect(struct mosquitto *m, void *u, int rc) {
    (void)m; (void)u;
    if (rc == 0) mp1_device_on_connect(device);
}
static void on_message(struct mosquitto *m, void *u, const struct mosquitto_message *msg) {
    (void)m; (void)u;
    mp1_device_on_message(device, msg->topic, msg->payload, (size_t)msg->payloadlen);
}

int main(int argc, char **argv) {
    const char *id = NULL;
    for (int i = 1; i + 1 < argc; i += 2)
        if (!strcmp(argv[i], "--id")) id = argv[i + 1];
    if (!id) { fprintf(stderr, "usage: %s --id <device-id>\n", argv[0]); return 2; }
    static mp1_config cfg;
    if (load_config(id, &cfg)) return 1;

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    mosquitto_lib_init();
    char client_id[MP1_NAME_LEN + 8];
    snprintf(client_id, sizeof(client_id), "dev-%s", id);
    struct mosquitto *mosq = mosquitto_new(client_id, true, NULL);
    mp1_transport transport = {transport_publish, transport_subscribe, transport_status, mosq, transport_netem};
    device = mosq ? mp1_device_create(&cfg, &transport) : NULL;
    if (!device) return 1;
    mosquitto_int_option(mosq, MOSQ_OPT_TCP_NODELAY, 1);
    mosquitto_connect_callback_set(mosq, on_connect);
    mosquitto_message_callback_set(mosq, on_message);
    const char *host = env_or("BROKER_HOST", "mosquitto");
    int port = atoi(env_or("BROKER_PORT", "1883"));
    while (!stopping && mosquitto_connect(mosq, host, port, 30) != MOSQ_ERR_SUCCESS) sleep(1);
    mp1_log("%s: C device connected to %s:%d", id, host, port);
    while (!stopping) {
        if (mosquitto_loop(mosq, 50, 1) != MOSQ_ERR_SUCCESS) {
            sleep(1);
            mosquitto_reconnect(mosq);
        }
        mp1_device_tick(device);
    }
    mosquitto_disconnect(mosq);
    mp1_device_destroy(device);
    mosquitto_destroy(mosq);
    mosquitto_lib_cleanup();
    return 0;
}
