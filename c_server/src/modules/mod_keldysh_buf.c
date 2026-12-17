#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_keldysh_buf.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_keldysh_buf_state_t g_kb;
static int g_kb_initialized = 0;

static void she_kb_init_defaults(void) {
    if (g_kb_initialized) return;

    memset(&g_kb, 0, sizeof(g_kb));
    snprintf(g_kb.buffer_id, sizeof(g_kb.buffer_id), "SHE-KELDYSH-CTP-V1");
    g_kb.contours_buffered = 2640000ULL;
    g_kb.action_anomalies = 0ULL;
    g_kb.last_contour_id = 1U;
    g_kb.last_action_fj = 120U;
    g_kb.last_rate_mpps = 3936ULL;

    const uint32_t actions[SHE_KELDYSH_MAX_CONTOURS] = { 120U, 240U, 480U, 960U };
    const uint64_t rates[SHE_KELDYSH_MAX_CONTOURS] = { 3936ULL, 4052ULL, 4164ULL, 4228ULL };

    for (uint32_t i = 0; i < SHE_KELDYSH_MAX_CONTOURS; i++) {
        g_kb.contours[i].contour_id = i + 1U;
        g_kb.contours[i].action_fj = actions[i];
        g_kb.contours[i].rate_mpps = rates[i];
        snprintf(g_kb.contours[i].state, sizeof(g_kb.contours[i].state), "CTP_ZERO_ACTION_LOCKED");
    }

    g_kb_initialized = 1;
}

int she_keldysh_buffer(uint32_t contour_id, uint32_t action_fj, uint64_t *out_rate_mpps) {
    she_kb_init_defaults();
    if (contour_id == 0U || contour_id > 16U ||
        action_fj == 0U || action_fj > 5000U) {
        g_kb.action_anomalies++;
        return -1;
    }

    uint64_t rate_mpps = 2800ULL +
                         (uint64_t)contour_id * 160ULL +
                         ((5000ULL - (uint64_t)action_fj) / 5ULL);

    g_kb.contours_buffered++;
    g_kb.last_contour_id = contour_id;
    g_kb.last_action_fj = action_fj;
    g_kb.last_rate_mpps = rate_mpps;

    uint32_t slot = (contour_id - 1U) % SHE_KELDYSH_MAX_CONTOURS;
    g_kb.contours[slot].contour_id = contour_id;
    g_kb.contours[slot].action_fj = action_fj;
    g_kb.contours[slot].rate_mpps = rate_mpps;
    snprintf(g_kb.contours[slot].state, sizeof(g_kb.contours[slot].state),
             action_fj < 1000U ? "CTP_ZERO_ACTION_LOCKED" : "KELDYSH_CONTOUR_STABLE");

    if (out_rate_mpps) *out_rate_mpps = rate_mpps;
    return 0;
}

static she_handler_t she_kb_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_kb_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_kb_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_kb_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_kb_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/keldysh-buf/buffer") == 0) {
        uint32_t contour_id = 1U;
        uint32_t action_fj = 120U;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pc = strstr(query, "contour=");
            if (pc) {
                unsigned long v = strtoul(pc + 8, NULL, 10);
                if (v <= 0xFFFFFFFFUL) contour_id = (uint32_t)v;
            }
            const char *pa = strstr(query, "action_fj=");
            if (pa) {
                unsigned long v = strtoul(pa + 10, NULL, 10);
                if (v <= 0xFFFFFFFFUL) action_fj = (uint32_t)v;
            }
        }

        uint64_t rate_mpps = 0ULL;
        int rc = she_keldysh_buffer(contour_id, action_fj, &rate_mpps);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"buffer_id\": \"%s\",\n"
            "  \"contour_id\": %u,\n"
            "  \"action_fj\": %u,\n"
            "  \"rate_mpps\": %" PRIu64 ",\n"
            "  \"contours_buffered\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "KELDYSH_BUFFERED" : "KELDYSH_REJECTED",
            g_kb.buffer_id,
            contour_id,
            action_fj,
            (uint64_t)rate_mpps,
            (uint64_t)g_kb.contours_buffered
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Keldysh Buffer)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Keldysh-CTP: Zero-Action-Contour\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/keldysh-buf-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_keldysh_buf\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"buffer_id\": \"%s\",\n"
                "  \"contours_buffered\": %" PRIu64 ",\n"
                "  \"action_anomalies\": %" PRIu64 ",\n"
                "  \"last_contour_id\": %u,\n"
                "  \"last_action_fj\": %u,\n"
                "  \"last_rate_mpps\": %" PRIu64 ",\n"
                "  \"contours\": [\n",
                g_kb.buffer_id,
                (uint64_t)g_kb.contours_buffered,
                (uint64_t)g_kb.action_anomalies,
                g_kb.last_contour_id,
                g_kb.last_action_fj,
                (uint64_t)g_kb.last_rate_mpps
            );
            for (uint32_t i = 0; i < SHE_KELDYSH_MAX_CONTOURS; i++) {
                she_keldysh_contour_t *ct = &g_kb.contours[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"contour_id\": %u, \"action_fj\": %u, \"rate_mpps\": %" PRIu64 ", \"state\": \"%s\"}%s\n",
                    ct->contour_id, ct->action_fj, (uint64_t)ct->rate_mpps, ct->state,
                    (i + 1U < SHE_KELDYSH_MAX_CONTOURS) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Schwinger-Keldysh CTP Buffer</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Schwinger-Keldysh Closed-Time-Path Zero-Action Packet Buffer</h1>"
                "<p>Buffer: <strong>%s</strong> | Contours Buffered: %" PRIu64 " | Rate: %" PRIu64 " Mpps</p>"
                "</body></html>",
                g_kb.buffer_id, (uint64_t)g_kb.contours_buffered, (uint64_t)g_kb.last_rate_mpps
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Keldysh Buffer)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Keldysh-CTP: Zero-Action-Contour\r\n");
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

she_plugin_t *mod_keldysh_buf_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_keldysh_buf";
    p->description = "Schwinger-Keldysh Closed-Time-Path Zero-Action Optical Packet Buffer";
    p->init = she_kb_init;
    p->cleanup = she_kb_cleanup;
    p->handle_subrequest_start = she_kb_subrequest_start;

    return p;
}
