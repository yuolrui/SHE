#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_casimir_switch.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_casimir_switch_state_t g_cs;
static int g_cs_initialized = 0;

static void she_cs_init_defaults(void) {
    if (g_cs_initialized) return;

    memset(&g_cs, 0, sizeof(g_cs));
    snprintf(g_cs.switch_id, sizeof(g_cs.switch_id), "SHE-CASIMIR-CAVITY-V1");
    g_cs.actuations_total = 651200ULL;
    g_cs.vacuum_faults = 1ULL;
    g_cs.last_cavity_id = 1U;
    g_cs.last_gap_nm = 25U;
    g_cs.last_switch_ps = 19ULL;

    const uint32_t gaps[SHE_CASIMIR_MAX_CAVITIES] = { 25U, 40U, 65U, 90U };
    const uint64_t ps_vals[SHE_CASIMIR_MAX_CAVITIES] = { 19ULL, 24ULL, 31ULL, 30ULL };

    for (uint32_t i = 0; i < SHE_CASIMIR_MAX_CAVITIES; i++) {
        g_cs.cavities[i].cavity_id = i + 1U;
        g_cs.cavities[i].gap_nm = gaps[i];
        g_cs.cavities[i].switch_ps = ps_vals[i];
        snprintf(g_cs.cavities[i].state, sizeof(g_cs.cavities[i].state), "CAVITY_ENGAGED");
    }

    g_cs_initialized = 1;
}

int she_casimir_actuate_cavity(uint32_t cavity_id, uint32_t gap_nm, uint64_t *out_switch_ps) {
    she_cs_init_defaults();
    if (cavity_id == 0U || cavity_id > 16U ||
        gap_nm < 5U || gap_nm > 250U) {
        g_cs.vacuum_faults++;
        return -1;
    }

    uint64_t switch_ps = 12ULL + (uint64_t)(gap_nm / 5U) + (uint64_t)(cavity_id % 4U) * 2ULL;

    g_cs.actuations_total++;
    g_cs.last_cavity_id = cavity_id;
    g_cs.last_gap_nm = gap_nm;
    g_cs.last_switch_ps = switch_ps;

    uint32_t slot = (cavity_id - 1U) % SHE_CASIMIR_MAX_CAVITIES;
    g_cs.cavities[slot].cavity_id = cavity_id;
    g_cs.cavities[slot].gap_nm = gap_nm;
    g_cs.cavities[slot].switch_ps = switch_ps;
    snprintf(g_cs.cavities[slot].state, sizeof(g_cs.cavities[slot].state), "CAVITY_ENGAGED");

    if (out_switch_ps) *out_switch_ps = switch_ps;
    return 0;
}

static she_handler_t she_cs_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_cs_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_cs_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_cs_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_cs_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/casimir-switch/actuate") == 0) {
        uint32_t cavity_id = 1U;
        uint32_t gap_nm = 25U;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pc = strstr(query, "cavity=");
            if (pc) {
                unsigned long v = strtoul(pc + 7, NULL, 10);
                if (v <= 0xFFFFFFFFUL) cavity_id = (uint32_t)v;
            }
            const char *pg = strstr(query, "gap_nm=");
            if (pg) {
                unsigned long v = strtoul(pg + 7, NULL, 10);
                if (v <= 0xFFFFFFFFUL) gap_nm = (uint32_t)v;
            }
        }

        uint64_t switch_ps = 0ULL;
        int rc = she_casimir_actuate_cavity(cavity_id, gap_nm, &switch_ps);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"switch_id\": \"%s\",\n"
            "  \"cavity_id\": %u,\n"
            "  \"gap_nm\": %u,\n"
            "  \"switch_ps\": %" PRIu64 ",\n"
            "  \"actuations_total\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "CASIMIR_CAVITY_ACTUATED" : "CASIMIR_CAVITY_REJECTED",
            g_cs.switch_id,
            cavity_id,
            gap_nm,
            (uint64_t)switch_ps,
            (uint64_t)g_cs.actuations_total
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Casimir Switch)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Casimir-Switch: Zero-Friction-QED\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/casimir-switch-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_casimir_switch\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"switch_id\": \"%s\",\n"
                "  \"actuations_total\": %" PRIu64 ",\n"
                "  \"vacuum_faults\": %" PRIu64 ",\n"
                "  \"last_cavity_id\": %u,\n"
                "  \"last_gap_nm\": %u,\n"
                "  \"last_switch_ps\": %" PRIu64 ",\n"
                "  \"cavities\": [\n",
                g_cs.switch_id,
                (uint64_t)g_cs.actuations_total,
                (uint64_t)g_cs.vacuum_faults,
                g_cs.last_cavity_id,
                g_cs.last_gap_nm,
                (uint64_t)g_cs.last_switch_ps
            );
            for (uint32_t i = 0; i < SHE_CASIMIR_MAX_CAVITIES; i++) {
                she_casimir_cavity_t *cv = &g_cs.cavities[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"cavity_id\": %u, \"gap_nm\": %u, \"switch_ps\": %" PRIu64 ", \"state\": \"%s\"}%s\n",
                    cv->cavity_id, cv->gap_nm, (uint64_t)cv->switch_ps, cv->state,
                    (i + 1U < SHE_CASIMIR_MAX_CAVITIES) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Casimir Vacuum Switch Matrix</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Casimir-Vacuum Zero-Friction Nanophotonic Switch Matrix</h1>"
                "<p>Switch: <strong>%s</strong> | Actuations: %" PRIu64 " | Latency: %" PRIu64 " ps</p>"
                "</body></html>",
                g_cs.switch_id, (uint64_t)g_cs.actuations_total, (uint64_t)g_cs.last_switch_ps
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Casimir Switch)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Casimir-Switch: Zero-Friction-QED\r\n");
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

she_plugin_t *mod_casimir_switch_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_casimir_switch";
    p->description = "Casimir-Vacuum Repulsive Zero-Friction Nanophotonic Switch Matrix";
    p->init = she_cs_init;
    p->cleanup = she_cs_cleanup;
    p->handle_subrequest_start = she_cs_subrequest_start;

    return p;
}
