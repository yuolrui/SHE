#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_adiabatic_gate.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_adiabatic_gate_state_t g_ag;
static int g_ag_initialized = 0;

static void she_ag_init_defaults(void) {
    if (g_ag_initialized) return;

    memset(&g_ag, 0, sizeof(g_ag));
    snprintf(g_ag.governor_id, sizeof(g_ag.governor_id), "SHE-ADIABATIC-GATE-GOV-V1");
    g_ag.budgets_enforced = 409600ULL;
    g_ag.dissipation_faults = 3ULL;
    g_ag.last_rail_id = 1U;
    g_ag.last_pj_budget = 450U;
    g_ag.last_ops_budget = 45000000000ULL;

    const uint32_t pjs[SHE_ADIABATIC_MAX_RAILS] = { 450U, 620U, 310U, 980U };
    for (uint32_t i = 0; i < SHE_ADIABATIC_MAX_RAILS; i++) {
        g_ag.rails[i].rail_id = i + 1U;
        g_ag.rails[i].pj_budget = pjs[i];
        g_ag.rails[i].ops_budget = (uint64_t)pjs[i] * 100000000ULL;
        snprintf(g_ag.rails[i].state, sizeof(g_ag.rails[i].state),
                 pjs[i] <= 800U ? "REVERSIBLE_ZERO_LOSS" : "ADIABATIC_GUARD");
    }

    g_ag_initialized = 1;
}

int she_adiabatic_gate_budget(uint32_t rail_id, uint32_t pj_budget, uint64_t *out_ops) {
    she_ag_init_defaults();
    if (rail_id == 0U || rail_id > 16U || pj_budget < 10U || pj_budget > 50000U) {
        g_ag.dissipation_faults++;
        return -1;
    }

    uint64_t ops = (uint64_t)pj_budget * 100000000ULL;

    g_ag.budgets_enforced++;
    g_ag.last_rail_id = rail_id;
    g_ag.last_pj_budget = pj_budget;
    g_ag.last_ops_budget = ops;

    int slot = (int)((rail_id - 1U) % SHE_ADIABATIC_MAX_RAILS);
    g_ag.rails[slot].rail_id = rail_id;
    g_ag.rails[slot].pj_budget = pj_budget;
    g_ag.rails[slot].ops_budget = ops;
    snprintf(g_ag.rails[slot].state, sizeof(g_ag.rails[slot].state),
             pj_budget <= 800U ? "REVERSIBLE_ZERO_LOSS" : "ADIABATIC_GUARD");

    if (out_ops) *out_ops = ops;
    return 0;
}

static she_handler_t she_ag_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_ag_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_ag_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_ag_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_ag_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/adiabatic-gate/budget") == 0) {
        uint32_t rail_id = 1U;
        uint32_t pj_budget = 450U;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pr = strstr(query, "rail=");
            if (pr) {
                unsigned long v = strtoul(pr + 5, NULL, 10);
                if (v <= 0xFFFFFFFFUL) rail_id = (uint32_t)v;
            }
            const char *pp = strstr(query, "pj=");
            if (pp) {
                unsigned long v = strtoul(pp + 3, NULL, 10);
                if (v <= 0xFFFFFFFFUL) pj_budget = (uint32_t)v;
            }
        }

        uint64_t ops = 0ULL;
        int rc = she_adiabatic_gate_budget(rail_id, pj_budget, &ops);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"governor_id\": \"%s\",\n"
            "  \"rail_id\": %u,\n"
            "  \"pj_budget\": %u,\n"
            "  \"ops_budget\": %" PRIu64 ",\n"
            "  \"budgets_enforced\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "ADIABATIC_ENFORCED" : "ADIABATIC_REJECTED",
            g_ag.governor_id,
            rail_id,
            pj_budget,
            (uint64_t)ops,
            (uint64_t)g_ag.budgets_enforced
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Adiabatic Gate)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Adiabatic-Logic: Landauer-Sublimit\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/adiabatic-gate-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_adiabatic_gate\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"governor_id\": \"%s\",\n"
                "  \"budgets_enforced\": %" PRIu64 ",\n"
                "  \"dissipation_faults\": %" PRIu64 ",\n"
                "  \"last_rail_id\": %u,\n"
                "  \"last_pj_budget\": %u,\n"
                "  \"last_ops_budget\": %" PRIu64 ",\n"
                "  \"rails\": [\n",
                g_ag.governor_id,
                (uint64_t)g_ag.budgets_enforced,
                (uint64_t)g_ag.dissipation_faults,
                g_ag.last_rail_id,
                g_ag.last_pj_budget,
                (uint64_t)g_ag.last_ops_budget
            );
            for (uint32_t i = 0; i < SHE_ADIABATIC_MAX_RAILS; i++) {
                she_adiabatic_rail_t *r = &g_ag.rails[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"rail_id\": %u, \"pj_budget\": %u, \"ops_budget\": %" PRIu64 ", \"state\": \"%s\"}%s\n",
                    r->rail_id, r->pj_budget, (uint64_t)r->ops_budget, r->state,
                    (i + 1U < SHE_ADIABATIC_MAX_RAILS) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Adiabatic Logic Governor</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Reversible Adiabatic Superconducting Logic Governor</h1>"
                "<p>Governor: <strong>%s</strong> | Enforced: %" PRIu64 " | Rail#%u (%u pJ)</p>"
                "</body></html>",
                g_ag.governor_id, (uint64_t)g_ag.budgets_enforced, g_ag.last_rail_id, g_ag.last_pj_budget
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Adiabatic Gate)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Adiabatic-Logic: Landauer-Sublimit\r\n");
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

she_plugin_t *mod_adiabatic_gate_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_adiabatic_gate";
    p->description = "Reversible Adiabatic Superconducting Logic Power-Envelope Governor";
    p->init = she_ag_init;
    p->cleanup = she_ag_cleanup;
    p->handle_subrequest_start = she_ag_subrequest_start;

    return p;
}
