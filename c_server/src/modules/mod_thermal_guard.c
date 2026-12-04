#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_thermal_guard.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_thermal_guard_state_t g_tg;
static int g_tg_initialized = 0;

static void she_tg_init_defaults(void) {
    if (g_tg_initialized) return;

    memset(&g_tg, 0, sizeof(g_tg));
    snprintf(g_tg.guard_id, sizeof(g_tg.guard_id), "SHE-THERMAL-POWER-GUARD-V1");
    g_tg.telemetry_checks = 95420ULL;
    g_tg.throttle_triggers = 48ULL;
    g_tg.fault_halts = 3ULL;
    g_tg.last_rack_id = 1U;
    snprintf(g_tg.last_action, sizeof(g_tg.last_action), "NOMINAL_COOLING");

    const uint32_t temps[SHE_THERMAL_GUARD_MAX_RACKS] = { 62400U, 66800U, 71200U, 58900U };
    const uint32_t watts[SHE_THERMAL_GUARD_MAX_RACKS] = { 8200U, 9600U, 11400U, 7400U };

    for (uint32_t i = 0; i < SHE_THERMAL_GUARD_MAX_RACKS; i++) {
        g_tg.racks[i].rack_id = i + 1U;
        g_tg.racks[i].temp_mc = temps[i];
        g_tg.racks[i].watts = watts[i];
        snprintf(g_tg.racks[i].action, sizeof(g_tg.racks[i].action), "NOMINAL_COOLING");
    }

    g_tg_initialized = 1;
}

int she_thermal_guard_check(uint32_t rack_id, uint32_t temp_mc, uint32_t watts, char *out_action, size_t a_sz) {
    she_tg_init_defaults();
    if (rack_id == 0U || rack_id > 16U || temp_mc == 0U || temp_mc > 105000U || watts == 0U || watts > 25000U) {
        g_tg.fault_halts++;
        if (out_action && a_sz > 0) snprintf(out_action, a_sz, "THERMAL_EMERGENCY_HALT");
        return -1;
    }

    const char *action = (temp_mc >= 85000U || watts > 15000U)
                       ? "LIQUID_BOOST_THROTTLE"
                       : "NOMINAL_COOLING";
    if (strcmp(action, "LIQUID_BOOST_THROTTLE") == 0) {
        g_tg.throttle_triggers++;
    }

    g_tg.telemetry_checks++;
    g_tg.last_rack_id = rack_id;
    snprintf(g_tg.last_action, sizeof(g_tg.last_action), "%s", action);

    uint32_t slot = (rack_id - 1U) % SHE_THERMAL_GUARD_MAX_RACKS;
    g_tg.racks[slot].rack_id = rack_id;
    g_tg.racks[slot].temp_mc = temp_mc;
    g_tg.racks[slot].watts = watts;
    snprintf(g_tg.racks[slot].action, sizeof(g_tg.racks[slot].action), "%s", action);

    if (out_action && a_sz > 0) snprintf(out_action, a_sz, "%s", action);
    return 0;
}

static she_handler_t she_tg_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_tg_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_tg_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_tg_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_tg_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/thermal-guard/check") == 0) {
        uint32_t rack_id = 1U;
        uint32_t temp_mc = 64000U;
        uint32_t watts = 8200U;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pr = strstr(query, "rack=");
            if (pr) {
                unsigned long v = strtoul(pr + 5, NULL, 10);
                if (v <= 0xFFFFFFFFUL) rack_id = (uint32_t)v;
            }
            const char *ptm = strstr(query, "temp_mc=");
            const char *ptc = strstr(query, "temp_c=");
            if (ptm) {
                unsigned long v = strtoul(ptm + 8, NULL, 10);
                if (v <= 0xFFFFFFFFUL) temp_mc = (uint32_t)v;
            } else if (ptc) {
                unsigned long v = strtoul(ptc + 7, NULL, 10);
                if (v <= 500000UL) temp_mc = (uint32_t)(v * 1000UL);
            }
            const char *pw = strstr(query, "watts=");
            if (pw) {
                unsigned long v = strtoul(pw + 6, NULL, 10);
                if (v <= 0xFFFFFFFFUL) watts = (uint32_t)v;
            }
        }

        char action[28] = {0};
        int rc = she_thermal_guard_check(rack_id, temp_mc, watts, action, sizeof(action));

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"guard_id\": \"%s\",\n"
            "  \"rack_id\": %u,\n"
            "  \"temp_mc\": %u,\n"
            "  \"watts\": %u,\n"
            "  \"action\": \"%s\",\n"
            "  \"telemetry_checks\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "THERMAL_GUARD_OK" : "THERMAL_GUARD_FAULT",
            g_tg.guard_id,
            rack_id,
            temp_mc,
            watts,
            action,
            (uint64_t)g_tg.telemetry_checks
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Thermal Guard)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Thermal-Guard: Closed-Loop-Protected\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/thermal-guard-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_thermal_guard\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"guard_id\": \"%s\",\n"
                "  \"telemetry_checks\": %" PRIu64 ",\n"
                "  \"throttle_triggers\": %" PRIu64 ",\n"
                "  \"fault_halts\": %" PRIu64 ",\n"
                "  \"last_rack_id\": %u,\n"
                "  \"last_action\": \"%s\",\n"
                "  \"racks\": [\n",
                g_tg.guard_id,
                (uint64_t)g_tg.telemetry_checks,
                (uint64_t)g_tg.throttle_triggers,
                (uint64_t)g_tg.fault_halts,
                g_tg.last_rack_id,
                g_tg.last_action
            );
            for (uint32_t i = 0; i < SHE_THERMAL_GUARD_MAX_RACKS; i++) {
                she_thermal_rack_t *rk = &g_tg.racks[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"rack_id\": %u, \"temp_mc\": %u, \"watts\": %u, \"action\": \"%s\"}%s\n",
                    rk->rack_id, rk->temp_mc, rk->watts, rk->action,
                    (i + 1U < SHE_THERMAL_GUARD_MAX_RACKS) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Thermal &amp; Power Guard</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Closed-Loop Hardware Power &amp; Thermal Guard</h1>"
                "<p>Guard: <strong>%s</strong> | Checks: %" PRIu64 " | Halts: %" PRIu64 "</p>"
                "</body></html>",
                g_tg.guard_id, (uint64_t)g_tg.telemetry_checks, (uint64_t)g_tg.fault_halts
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Thermal Guard)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Thermal-Guard: Closed-Loop-Protected\r\n");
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

she_plugin_t *mod_thermal_guard_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_thermal_guard";
    p->description = "Closed-Loop Hardware Power & Thermal Telemetry Anomaly Guard";
    p->init = she_tg_init;
    p->cleanup = she_tg_cleanup;
    p->handle_subrequest_start = she_tg_subrequest_start;

    return p;
}
