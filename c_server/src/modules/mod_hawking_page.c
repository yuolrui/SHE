#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_hawking_page.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_hawking_page_state_t g_hp;
static int g_hp_initialized = 0;

static void she_hp_init_defaults(void) {
    if (g_hp_initialized) return;

    memset(&g_hp, 0, sizeof(g_hp));
    snprintf(g_hp.balancer_id, sizeof(g_hp.balancer_id), "SHE-HAWKING-PAGE-V1");
    g_hp.phase_shifts_total = 2496000ULL;
    g_hp.thermal_collapses = 0ULL;
    g_hp.last_horizon_id = 1U;
    g_hp.last_temp_mk = 250U;
    g_hp.last_bulk_mpps = 3600ULL;

    const uint32_t temps[SHE_HAWKING_MAX_HORIZONS] = { 250U, 500U, 1000U, 2000U };
    const uint64_t mpps_vals[SHE_HAWKING_MAX_HORIZONS] = { 3600ULL, 3700ULL, 3750ULL, 3700ULL };

    for (uint32_t i = 0; i < SHE_HAWKING_MAX_HORIZONS; i++) {
        g_hp.horizons[i].horizon_id = i + 1U;
        g_hp.horizons[i].temp_mk = temps[i];
        g_hp.horizons[i].bulk_mpps = mpps_vals[i];
        snprintf(g_hp.horizons[i].state, sizeof(g_hp.horizons[i].state), "ADS_BLACKHOLE_EQUILIBRIUM");
    }

    g_hp_initialized = 1;
}

int she_hawking_balance(uint32_t horizon_id, uint32_t temp_mk, uint64_t *out_bulk_mpps) {
    she_hp_init_defaults();
    if (horizon_id == 0U || horizon_id > 16U ||
        temp_mk == 0U || temp_mk > 5000U) {
        g_hp.thermal_collapses++;
        return -1;
    }

    uint64_t bulk_mpps = 2500ULL +
                         (uint64_t)horizon_id * 150ULL +
                         ((5000ULL - (uint64_t)temp_mk) / 5ULL);

    g_hp.phase_shifts_total++;
    g_hp.last_horizon_id = horizon_id;
    g_hp.last_temp_mk = temp_mk;
    g_hp.last_bulk_mpps = bulk_mpps;

    uint32_t slot = (horizon_id - 1U) % SHE_HAWKING_MAX_HORIZONS;
    g_hp.horizons[slot].horizon_id = horizon_id;
    g_hp.horizons[slot].temp_mk = temp_mk;
    g_hp.horizons[slot].bulk_mpps = bulk_mpps;
    snprintf(g_hp.horizons[slot].state, sizeof(g_hp.horizons[slot].state),
             temp_mk < 1000U ? "ADS_BLACKHOLE_EQUILIBRIUM" : "THERMAL_ADS_STABLE");

    if (out_bulk_mpps) *out_bulk_mpps = bulk_mpps;
    return 0;
}

static she_handler_t she_hp_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_hp_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_hp_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_hp_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_hp_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/hawking-page/balance") == 0) {
        uint32_t horizon_id = 1U;
        uint32_t temp_mk = 250U;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *ph = strstr(query, "horizon=");
            if (ph) {
                unsigned long v = strtoul(ph + 8, NULL, 10);
                if (v <= 0xFFFFFFFFUL) horizon_id = (uint32_t)v;
            }
            const char *pt = strstr(query, "temp_mk=");
            if (pt) {
                unsigned long v = strtoul(pt + 8, NULL, 10);
                if (v <= 0xFFFFFFFFUL) temp_mk = (uint32_t)v;
            }
        }

        uint64_t bulk_mpps = 0ULL;
        int rc = she_hawking_balance(horizon_id, temp_mk, &bulk_mpps);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"balancer_id\": \"%s\",\n"
            "  \"horizon_id\": %u,\n"
            "  \"temp_mk\": %u,\n"
            "  \"bulk_mpps\": %" PRIu64 ",\n"
            "  \"phase_shifts_total\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "HAWKING_BALANCED" : "HAWKING_REJECTED",
            g_hp.balancer_id,
            horizon_id,
            temp_mk,
            (uint64_t)bulk_mpps,
            (uint64_t)g_hp.phase_shifts_total
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Hawking Page)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Hawking-Page: Holographic-Equilibrium\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/hawking-page-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_hawking_page\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"balancer_id\": \"%s\",\n"
                "  \"phase_shifts_total\": %" PRIu64 ",\n"
                "  \"thermal_collapses\": %" PRIu64 ",\n"
                "  \"last_horizon_id\": %u,\n"
                "  \"last_temp_mk\": %u,\n"
                "  \"last_bulk_mpps\": %" PRIu64 ",\n"
                "  \"horizons\": [\n",
                g_hp.balancer_id,
                (uint64_t)g_hp.phase_shifts_total,
                (uint64_t)g_hp.thermal_collapses,
                g_hp.last_horizon_id,
                g_hp.last_temp_mk,
                (uint64_t)g_hp.last_bulk_mpps
            );
            for (uint32_t i = 0; i < SHE_HAWKING_MAX_HORIZONS; i++) {
                she_hawking_horizon_t *hz = &g_hp.horizons[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"horizon_id\": %u, \"temp_mk\": %u, \"bulk_mpps\": %" PRIu64 ", \"state\": \"%s\"}%s\n",
                    hz->horizon_id, hz->temp_mk, (uint64_t)hz->bulk_mpps, hz->state,
                    (i + 1U < SHE_HAWKING_MAX_HORIZONS) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Hawking-Page Bulk Phase Balancer</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Hawking-Page Holographic Bulk-Phase Adaptive Congestion Balancer</h1>"
                "<p>Balancer: <strong>%s</strong> | Phase Shifts: %" PRIu64 " | Rate: %" PRIu64 " Mpps</p>"
                "</body></html>",
                g_hp.balancer_id, (uint64_t)g_hp.phase_shifts_total, (uint64_t)g_hp.last_bulk_mpps
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Hawking Page)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Hawking-Page: Holographic-Equilibrium\r\n");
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

she_plugin_t *mod_hawking_page_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_hawking_page";
    p->description = "Hawking-Page Holographic Bulk-Phase Adaptive Congestion Balancer";
    p->init = she_hp_init;
    p->cleanup = she_hp_cleanup;
    p->handle_subrequest_start = she_hp_subrequest_start;

    return p;
}
