#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_cryo_switch.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_cryo_switch_state_t g_cs;
static int g_cs_initialized = 0;

static void she_cs_init_defaults(void) {
    if (g_cs_initialized) return;

    memset(&g_cs, 0, sizeof(g_cs));
    snprintf(g_cs.controller_id, sizeof(g_cs.controller_id), "SHE-CRYO-OPTICAL-SWITCH-V1");
    g_cs.switches_completed = 74120ULL;
    g_cs.thermal_rejections = 8ULL;
    g_cs.last_bank = 1U;
    g_cs.last_kelvin_mk = 350U;
    g_cs.last_bw_gbps = 7200ULL;

    const uint32_t mks[SHE_CRYO_MAX_BANKS] = { 350U, 420U, 780U, 1200U };
    const uint64_t bws[SHE_CRYO_MAX_BANKS] = { 7200ULL, 7040ULL, 6880ULL, 3200ULL };
    for (uint32_t i = 0; i < SHE_CRYO_MAX_BANKS; i++) {
        g_cs.banks[i].cryo_bank = i + 1U;
        g_cs.banks[i].kelvin_mk = mks[i];
        g_cs.banks[i].bandwidth_gbps = bws[i];
        snprintf(g_cs.banks[i].state, sizeof(g_cs.banks[i].state),
                 mks[i] < 1000U ? "SUB_KELVIN_LOCK" : "CRYO_NOMINAL");
    }

    g_cs_initialized = 1;
}

int she_cryo_switch_route(uint32_t cryo_bank, uint32_t kelvin_mk, uint64_t *out_bw_gbps) {
    she_cs_init_defaults();
    if (cryo_bank == 0U || cryo_bank > 16U || kelvin_mk < 10U || kelvin_mk > 4200U) {
        g_cs.thermal_rejections++;
        return -1;
    }

    uint64_t bw_gbps = (kelvin_mk < 1000U)
        ? (4800ULL + (uint64_t)(16U - cryo_bank) * 160ULL)
        : 3200ULL;

    g_cs.switches_completed++;
    g_cs.last_bank = cryo_bank;
    g_cs.last_kelvin_mk = kelvin_mk;
    g_cs.last_bw_gbps = bw_gbps;

    int slot = (int)((cryo_bank - 1U) % SHE_CRYO_MAX_BANKS);
    g_cs.banks[slot].cryo_bank = cryo_bank;
    g_cs.banks[slot].kelvin_mk = kelvin_mk;
    g_cs.banks[slot].bandwidth_gbps = bw_gbps;
    snprintf(g_cs.banks[slot].state, sizeof(g_cs.banks[slot].state),
             kelvin_mk < 1000U ? "SUB_KELVIN_LOCK" : "CRYO_NOMINAL");

    if (out_bw_gbps) *out_bw_gbps = bw_gbps;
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

    if (strcmp(path, "/cryo-switch/route") == 0) {
        uint32_t bank = 1U;
        uint32_t kelvin_mk = 350U;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pb = strstr(query, "bank=");
            if (pb) {
                unsigned long v = strtoul(pb + 5, NULL, 10);
                if (v <= 0xFFFFFFFFUL) bank = (uint32_t)v;
            }
            const char *pk = strstr(query, "kelvin_mk=");
            if (pk) {
                unsigned long v = strtoul(pk + 10, NULL, 10);
                if (v <= 0xFFFFFFFFUL) kelvin_mk = (uint32_t)v;
            }
        }

        uint64_t bw_gbps = 0ULL;
        int rc = she_cryo_switch_route(bank, kelvin_mk, &bw_gbps);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"controller_id\": \"%s\",\n"
            "  \"cryo_bank\": %u,\n"
            "  \"kelvin_mk\": %u,\n"
            "  \"bandwidth_gbps\": %" PRIu64 ",\n"
            "  \"switches_completed\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "CRYO_SWITCH_ROUTED" : "CRYO_THERMAL_REJECTED",
            g_cs.controller_id,
            bank,
            kelvin_mk,
            (uint64_t)bw_gbps,
            (uint64_t)g_cs.switches_completed
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Cryo Switch)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Cryo-Photonic: Sub-Kelvin-Locked\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/cryo-switch-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_cryo_switch\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"controller_id\": \"%s\",\n"
                "  \"switches_completed\": %" PRIu64 ",\n"
                "  \"thermal_rejections\": %" PRIu64 ",\n"
                "  \"last_bank\": %u,\n"
                "  \"last_kelvin_mk\": %u,\n"
                "  \"last_bw_gbps\": %" PRIu64 ",\n"
                "  \"banks\": [\n",
                g_cs.controller_id,
                (uint64_t)g_cs.switches_completed,
                (uint64_t)g_cs.thermal_rejections,
                g_cs.last_bank,
                g_cs.last_kelvin_mk,
                (uint64_t)g_cs.last_bw_gbps
            );
            for (uint32_t i = 0; i < SHE_CRYO_MAX_BANKS; i++) {
                she_cryo_bank_t *bk = &g_cs.banks[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"cryo_bank\": %u, \"kelvin_mk\": %u, \"bandwidth_gbps\": %" PRIu64 ", \"state\": \"%s\"}%s\n",
                    bk->cryo_bank, bk->kelvin_mk, (uint64_t)bk->bandwidth_gbps, bk->state,
                    (i + 1U < SHE_CRYO_MAX_BANKS) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Cryogenic Photonic Switch</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Sub-Kelvin Cryogenic Photonic Optical Switch</h1>"
                "<p>Controller: <strong>%s</strong> | Switches: %" PRIu64 " | Temp: %u mK</p>"
                "</body></html>",
                g_cs.controller_id, (uint64_t)g_cs.switches_completed, g_cs.last_kelvin_mk
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Cryo Switch)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Cryo-Photonic: Sub-Kelvin-Locked\r\n");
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

she_plugin_t *mod_cryo_switch_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_cryo_switch";
    p->description = "Sub-Kelvin Cryogenic Superconducting Optical Packet Switching Controller";
    p->init = she_cs_init;
    p->cleanup = she_cs_cleanup;
    p->handle_subrequest_start = she_cs_subrequest_start;

    return p;
}
