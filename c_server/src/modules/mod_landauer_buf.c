#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_landauer_buf.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_landauer_buf_state_t g_lb;
static int g_lb_initialized = 0;

static void she_lb_init_defaults(void) {
    if (g_lb_initialized) return;

    memset(&g_lb, 0, sizeof(g_lb));
    snprintf(g_lb.array_id, sizeof(g_lb.array_id), "SHE-LANDAUER-REV-V1");
    g_lb.reversible_ops = 2148000ULL;
    g_lb.erasure_heat_traps = 0ULL;
    g_lb.last_gate_id = 1U;
    g_lb.last_entropy_pj = 12U;
    g_lb.last_ballistic_mpps = 3108ULL;

    const uint32_t pjs[SHE_LANDAUER_MAX_GATES] = { 12U, 24U, 48U, 96U };
    const uint64_t mpps_vals[SHE_LANDAUER_MAX_GATES] = { 3108ULL, 3216ULL, 3312ULL, 3384ULL };

    for (uint32_t i = 0; i < SHE_LANDAUER_MAX_GATES; i++) {
        g_lb.gates[i].gate_id = i + 1U;
        g_lb.gates[i].entropy_pj = pjs[i];
        g_lb.gates[i].ballistic_mpps = mpps_vals[i];
        snprintf(g_lb.gates[i].state, sizeof(g_lb.gates[i].state), "ADIABATIC_REVERSIBLE");
    }

    g_lb_initialized = 1;
}

int she_landauer_switch(uint32_t gate_id, uint32_t entropy_pj, uint64_t *out_ballistic_mpps) {
    she_lb_init_defaults();
    if (gate_id == 0U || gate_id > 16U ||
        entropy_pj == 0U || entropy_pj > 1000U) {
        g_lb.erasure_heat_traps++;
        return -1;
    }

    uint64_t ballistic_mpps = 2000ULL +
                              (uint64_t)gate_id * 120ULL +
                              (1000ULL - (uint64_t)entropy_pj);

    g_lb.reversible_ops++;
    g_lb.last_gate_id = gate_id;
    g_lb.last_entropy_pj = entropy_pj;
    g_lb.last_ballistic_mpps = ballistic_mpps;

    uint32_t slot = (gate_id - 1U) % SHE_LANDAUER_MAX_GATES;
    g_lb.gates[slot].gate_id = gate_id;
    g_lb.gates[slot].entropy_pj = entropy_pj;
    g_lb.gates[slot].ballistic_mpps = ballistic_mpps;
    snprintf(g_lb.gates[slot].state, sizeof(g_lb.gates[slot].state), "ADIABATIC_REVERSIBLE");

    if (out_ballistic_mpps) *out_ballistic_mpps = ballistic_mpps;
    return 0;
}

static she_handler_t she_lb_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_lb_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_lb_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_lb_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_lb_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/landauer-buf/switch") == 0) {
        uint32_t gate_id = 1U;
        uint32_t entropy_pj = 12U;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pg = strstr(query, "gate=");
            if (pg) {
                unsigned long v = strtoul(pg + 5, NULL, 10);
                if (v <= 0xFFFFFFFFUL) gate_id = (uint32_t)v;
            }
            const char *pp = strstr(query, "pj=");
            if (pp) {
                unsigned long v = strtoul(pp + 3, NULL, 10);
                if (v <= 0xFFFFFFFFUL) entropy_pj = (uint32_t)v;
            }
        }

        uint64_t ballistic_mpps = 0ULL;
        int rc = she_landauer_switch(gate_id, entropy_pj, &ballistic_mpps);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"array_id\": \"%s\",\n"
            "  \"gate_id\": %u,\n"
            "  \"entropy_pj\": %u,\n"
            "  \"ballistic_mpps\": %" PRIu64 ",\n"
            "  \"reversible_ops\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "LANDAUER_SWITCHED" : "LANDAUER_REJECTED",
            g_lb.array_id,
            gate_id,
            entropy_pj,
            (uint64_t)ballistic_mpps,
            (uint64_t)g_lb.reversible_ops
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Landauer Buffer)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Landauer-Rev: Zero-Joule-Ballistic\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/landauer-buf-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_landauer_buf\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"array_id\": \"%s\",\n"
                "  \"reversible_ops\": %" PRIu64 ",\n"
                "  \"erasure_heat_traps\": %" PRIu64 ",\n"
                "  \"last_gate_id\": %u,\n"
                "  \"last_entropy_pj\": %u,\n"
                "  \"last_ballistic_mpps\": %" PRIu64 ",\n"
                "  \"gates\": [\n",
                g_lb.array_id,
                (uint64_t)g_lb.reversible_ops,
                (uint64_t)g_lb.erasure_heat_traps,
                g_lb.last_gate_id,
                g_lb.last_entropy_pj,
                (uint64_t)g_lb.last_ballistic_mpps
            );
            for (uint32_t i = 0; i < SHE_LANDAUER_MAX_GATES; i++) {
                she_landauer_gate_t *gt = &g_lb.gates[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"gate_id\": %u, \"entropy_pj\": %u, \"ballistic_mpps\": %" PRIu64 ", \"state\": \"%s\"}%s\n",
                    gt->gate_id, gt->entropy_pj, (uint64_t)gt->ballistic_mpps, gt->state,
                    (i + 1U < SHE_LANDAUER_MAX_GATES) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Landauer Zero-Joule Ballistic Array</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Landauer-Limit Zero-Joule Reversible Ballistic Packet Array</h1>"
                "<p>Array: <strong>%s</strong> | Ops: %" PRIu64 " | Rate: %" PRIu64 " Mpps</p>"
                "</body></html>",
                g_lb.array_id, (uint64_t)g_lb.reversible_ops, (uint64_t)g_lb.last_ballistic_mpps
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Landauer Buffer)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Landauer-Rev: Zero-Joule-Ballistic\r\n");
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

she_plugin_t *mod_landauer_buf_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_landauer_buf";
    p->description = "Landauer-Limit Zero-Joule Reversible Ballistic Packet Switching Array";
    p->init = she_lb_init;
    p->cleanup = she_lb_cleanup;
    p->handle_subrequest_start = she_lb_subrequest_start;

    return p;
}
