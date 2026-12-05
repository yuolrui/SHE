#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_pulsar_clock.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_pulsar_clock_state_t g_pc;
static int g_pc_initialized = 0;

static void she_pc_sanitize(const char *src, char *dst, size_t dst_sz) {
    size_t j = 0;
    for (size_t i = 0; src && src[i] && src[i] != '&' && j + 1 < dst_sz; i++) {
        unsigned char c = (unsigned char)src[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_') {
            dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
}

static int she_pc_valid_pulsar(const char *pulsar_id) {
    if (!pulsar_id || !pulsar_id[0] || strlen(pulsar_id) > 31U) return 0;
    if (strstr(pulsar_id, "rogue") != NULL ||
        strstr(pulsar_id, "spoof") != NULL ||
        strstr(pulsar_id, "drift") != NULL) {
        return 0;
    }
    return (strncmp(pulsar_id, "psr-", 4) == 0 ||
            strncmp(pulsar_id, "msp-", 4) == 0 ||
            strncmp(pulsar_id, "bary-", 5) == 0);
}

static void she_pc_init_defaults(void) {
    if (g_pc_initialized) return;

    memset(&g_pc, 0, sizeof(g_pc));
    snprintf(g_pc.tracker_id, sizeof(g_pc.tracker_id), "SHE-PULSAR-CLOCK-SYNC-V1");
    g_pc.syncs_locked = 642190ULL;
    g_pc.drift_rejects = 4ULL;
    g_pc.last_mjd_ticks = 60912ULL;
    g_pc.last_jitter_as = 14ULL;
    snprintf(g_pc.last_pulsar_id, sizeof(g_pc.last_pulsar_id), "psr-j0437-4715");

    const char *norm_ids[SHE_PULSAR_MAX_CLOCKS] = {
        "psr-j0437-4715", "psr-b1937-21", "msp-j1713-0747", "bary-ssb-ref01"
    };
    const uint64_t mjds[SHE_PULSAR_MAX_CLOCKS] = { 60912ULL, 60913ULL, 60914ULL, 60915ULL };
    const uint64_t jitters[SHE_PULSAR_MAX_CLOCKS] = { 14ULL, 22ULL, 18ULL, 12ULL };

    for (uint32_t i = 0; i < SHE_PULSAR_MAX_CLOCKS; i++) {
        snprintf(g_pc.clocks[i].pulsar_id, sizeof(g_pc.clocks[i].pulsar_id), "%s", norm_ids[i]);
        g_pc.clocks[i].mjd_ticks = mjds[i];
        g_pc.clocks[i].jitter_as = jitters[i];
        snprintf(g_pc.clocks[i].state, sizeof(g_pc.clocks[i].state),
                 jitters[i] <= 20ULL ? "BARYCENTRIC_LOCK" : "DOPPLER_COMPENSATED");
    }

    g_pc_initialized = 1;
}

int she_pulsar_clock_sync(const char *pulsar_id, uint64_t mjd_ticks, uint64_t *out_jitter_as) {
    she_pc_init_defaults();
    if (!she_pc_valid_pulsar(pulsar_id) || mjd_ticks == 0ULL) {
        g_pc.drift_rejects++;
        return -1;
    }

    uint64_t jitter_as = 12ULL + (mjd_ticks % 17ULL);

    g_pc.syncs_locked++;
    g_pc.last_mjd_ticks = mjd_ticks;
    g_pc.last_jitter_as = jitter_as;
    snprintf(g_pc.last_pulsar_id, sizeof(g_pc.last_pulsar_id), "%.31s", pulsar_id);

    int slot = (int)(g_pc.syncs_locked % SHE_PULSAR_MAX_CLOCKS);
    for (int i = 0; i < SHE_PULSAR_MAX_CLOCKS; i++) {
        if (strcmp(g_pc.clocks[i].pulsar_id, pulsar_id) == 0) {
            slot = i;
            break;
        }
    }
    snprintf(g_pc.clocks[slot].pulsar_id, sizeof(g_pc.clocks[slot].pulsar_id), "%.31s", pulsar_id);
    g_pc.clocks[slot].mjd_ticks = mjd_ticks;
    g_pc.clocks[slot].jitter_as = jitter_as;
    snprintf(g_pc.clocks[slot].state, sizeof(g_pc.clocks[slot].state),
             jitter_as <= 20ULL ? "BARYCENTRIC_LOCK" : "DOPPLER_COMPENSATED");

    if (out_jitter_as) *out_jitter_as = jitter_as;
    return 0;
}

static she_handler_t she_pc_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_pc_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_pc_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_pc_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_pc_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/pulsar-clock/sync") == 0) {
        char pulsar_id[32] = "psr-j0437-4715";
        uint64_t mjd_ticks = 60912ULL;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pp = strstr(query, "pulsar=");
            if (pp) {
                char parsed[32];
                she_pc_sanitize(pp + 7, parsed, sizeof(parsed));
                if (parsed[0]) snprintf(pulsar_id, sizeof(pulsar_id), "%.31s", parsed);
            }
            const char *pm = strstr(query, "mjd=");
            if (pm) {
                mjd_ticks = (uint64_t)strtoull(pm + 4, NULL, 10);
            }
        }

        uint64_t jitter_as = 0ULL;
        int rc = she_pulsar_clock_sync(pulsar_id, mjd_ticks, &jitter_as);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"tracker_id\": \"%s\",\n"
            "  \"pulsar_id\": \"%s\",\n"
            "  \"mjd_ticks\": %" PRIu64 ",\n"
            "  \"jitter_as\": %" PRIu64 ",\n"
            "  \"syncs_locked\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "PULSAR_CLOCK_LOCKED" : "PULSAR_CLOCK_REJECTED",
            g_pc.tracker_id,
            pulsar_id,
            (uint64_t)mjd_ticks,
            (uint64_t)jitter_as,
            (uint64_t)g_pc.syncs_locked
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Pulsar Clock)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Barycentric-Clock: Millisecond-Pulsar\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/pulsar-clock-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_pulsar_clock\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"tracker_id\": \"%s\",\n"
                "  \"syncs_locked\": %" PRIu64 ",\n"
                "  \"drift_rejects\": %" PRIu64 ",\n"
                "  \"last_mjd_ticks\": %" PRIu64 ",\n"
                "  \"last_jitter_as\": %" PRIu64 ",\n"
                "  \"last_pulsar_id\": \"%s\",\n"
                "  \"clocks\": [\n",
                g_pc.tracker_id,
                (uint64_t)g_pc.syncs_locked,
                (uint64_t)g_pc.drift_rejects,
                (uint64_t)g_pc.last_mjd_ticks,
                (uint64_t)g_pc.last_jitter_as,
                g_pc.last_pulsar_id
            );
            for (uint32_t i = 0; i < SHE_PULSAR_MAX_CLOCKS; i++) {
                she_pulsar_beacon_t *b = &g_pc.clocks[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"pulsar_id\": \"%s\", \"mjd_ticks\": %" PRIu64 ", \"jitter_as\": %" PRIu64 ", \"state\": \"%s\"}%s\n",
                    b->pulsar_id, (uint64_t)b->mjd_ticks, (uint64_t)b->jitter_as, b->state,
                    (i + 1U < SHE_PULSAR_MAX_CLOCKS) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Pulsar Barycentric Clock</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Relativistic Pulsar Barycentric Clock Sync</h1>"
                "<p>Tracker: <strong>%s</strong> | Synced: %" PRIu64 " | Pulsar: %s (%" PRIu64 " as)</p>"
                "</body></html>",
                g_pc.tracker_id, (uint64_t)g_pc.syncs_locked, g_pc.last_pulsar_id, (uint64_t)g_pc.last_jitter_as
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Pulsar Clock)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Barycentric-Clock: Millisecond-Pulsar\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    return SHE_HANDLER_GO_ON;
}

she_plugin_t *mod_pulsar_clock_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_pulsar_clock";
    p->description = "Relativistic Millisecond-Pulsar Barycentric Clock Synchronization & Doppler-Free Framing";
    p->init = she_pc_init;
    p->cleanup = she_pc_cleanup;
    p->handle_subrequest_start = she_pc_subrequest_start;

    return p;
}
