#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_schwinger_amp.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_schwinger_amp_state_t g_sa;
static int g_sa_initialized = 0;

static void she_sa_init_defaults(void) {
    if (g_sa_initialized) return;

    memset(&g_sa, 0, sizeof(g_sa));
    snprintf(g_sa.matrix_id, sizeof(g_sa.matrix_id), "SHE-SCHWINGER-AMP-V1");
    g_sa.amplifications_total = 964200ULL;
    g_sa.pair_breakdown_traps = 0ULL;
    g_sa.last_cavity_id = 1U;
    g_sa.last_field_kv_m = 2400U;
    g_sa.last_gain_mbps = 6450000ULL;

    const uint32_t fields[SHE_SCHW_MAX_CAVITIES] = { 2400U, 4800U, 9600U, 19200U };
    const uint64_t gains[SHE_SCHW_MAX_CAVITIES] = { 6450000ULL, 8900000ULL, 13750000ULL, 23400000ULL };

    for (uint32_t i = 0; i < SHE_SCHW_MAX_CAVITIES; i++) {
        g_sa.cavities[i].cavity_id = i + 1U;
        g_sa.cavities[i].field_kv_m = fields[i];
        g_sa.cavities[i].gain_mbps = gains[i];
        snprintf(g_sa.cavities[i].state, sizeof(g_sa.cavities[i].state), "VACUUM_COHERENT");
    }

    g_sa_initialized = 1;
}

int she_schwinger_amplify(uint32_t cavity_id, uint32_t field_kv_m, uint64_t *out_gain_mbps) {
    she_sa_init_defaults();
    if (cavity_id == 0U || cavity_id > 16U ||
        field_kv_m < 100U || field_kv_m > 100000U) {
        g_sa.pair_breakdown_traps++;
        return -1;
    }

    uint64_t gain_mbps = 4000000ULL +
                         (uint64_t)field_kv_m * 1000ULL +
                         (uint64_t)cavity_id * 50000ULL;

    g_sa.amplifications_total++;
    g_sa.last_cavity_id = cavity_id;
    g_sa.last_field_kv_m = field_kv_m;
    g_sa.last_gain_mbps = gain_mbps;

    uint32_t slot = (cavity_id - 1U) % SHE_SCHW_MAX_CAVITIES;
    g_sa.cavities[slot].cavity_id = cavity_id;
    g_sa.cavities[slot].field_kv_m = field_kv_m;
    g_sa.cavities[slot].gain_mbps = gain_mbps;
    snprintf(g_sa.cavities[slot].state, sizeof(g_sa.cavities[slot].state), "VACUUM_COHERENT");

    if (out_gain_mbps) *out_gain_mbps = gain_mbps;
    return 0;
}

static she_handler_t she_sa_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_sa_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_sa_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_sa_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_sa_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/schwinger-amp/amplify") == 0) {
        uint32_t cavity_id = 1U;
        uint32_t field_kv_m = 2400U;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pc = strstr(query, "cavity=");
            if (pc) {
                unsigned long v = strtoul(pc + 7, NULL, 10);
                if (v <= 0xFFFFFFFFUL) cavity_id = (uint32_t)v;
            }
            const char *pf = strstr(query, "field=");
            if (pf) {
                unsigned long v = strtoul(pf + 6, NULL, 10);
                if (v <= 0xFFFFFFFFUL) field_kv_m = (uint32_t)v;
            }
        }

        uint64_t gain_mbps = 0ULL;
        int rc = she_schwinger_amplify(cavity_id, field_kv_m, &gain_mbps);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"matrix_id\": \"%s\",\n"
            "  \"cavity_id\": %u,\n"
            "  \"field_kv_m\": %u,\n"
            "  \"gain_mbps\": %" PRIu64 ",\n"
            "  \"amplifications_total\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "SCHWINGER_AMPLIFIED" : "SCHWINGER_REJECTED",
            g_sa.matrix_id,
            cavity_id,
            field_kv_m,
            (uint64_t)gain_mbps,
            (uint64_t)g_sa.amplifications_total
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Schwinger Amp)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Schwinger-Amp: QED-Vacuum-Coherent\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/schwinger-amp-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_schwinger_amp\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"matrix_id\": \"%s\",\n"
                "  \"amplifications_total\": %" PRIu64 ",\n"
                "  \"pair_breakdown_traps\": %" PRIu64 ",\n"
                "  \"last_cavity_id\": %u,\n"
                "  \"last_field_kv_m\": %u,\n"
                "  \"last_gain_mbps\": %" PRIu64 ",\n"
                "  \"cavities\": [\n",
                g_sa.matrix_id,
                (uint64_t)g_sa.amplifications_total,
                (uint64_t)g_sa.pair_breakdown_traps,
                g_sa.last_cavity_id,
                g_sa.last_field_kv_m,
                (uint64_t)g_sa.last_gain_mbps
            );
            for (uint32_t i = 0; i < SHE_SCHW_MAX_CAVITIES; i++) {
                she_schwinger_cavity_t *cv = &g_sa.cavities[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"cavity_id\": %u, \"field_kv_m\": %u, \"gain_mbps\": %" PRIu64 ", \"state\": \"%s\"}%s\n",
                    cv->cavity_id, cv->field_kv_m, (uint64_t)cv->gain_mbps, cv->state,
                    (i + 1U < SHE_SCHW_MAX_CAVITIES) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Schwinger-Pair QED Vacuum Amplifier</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Schwinger-Pair QED Vacuum Optical Amplifier Matrix</h1>"
                "<p>Matrix: <strong>%s</strong> | Amplifications: %" PRIu64 " | Gain: %" PRIu64 " Mbps</p>"
                "</body></html>",
                g_sa.matrix_id, (uint64_t)g_sa.amplifications_total, (uint64_t)g_sa.last_gain_mbps
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Schwinger Amp)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Schwinger-Amp: QED-Vacuum-Coherent\r\n");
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

she_plugin_t *mod_schwinger_amp_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_schwinger_amp";
    p->description = "Schwinger-Pair QED Vacuum Zero-Attenuation Optical Relay Matrix";
    p->init = she_sa_init;
    p->cleanup = she_sa_cleanup;
    p->handle_subrequest_start = she_sa_subrequest_start;

    return p;
}
