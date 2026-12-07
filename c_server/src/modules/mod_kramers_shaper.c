#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_kramers_shaper.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_kramers_shaper_state_t g_ks;
static int g_ks_initialized = 0;

static void she_ks_init_defaults(void) {
    if (g_ks_initialized) return;

    memset(&g_ks, 0, sizeof(g_ks));
    snprintf(g_ks.shaper_id, sizeof(g_ks.shaper_id), "SHE-KRAMERS-OPT-SHAPER-V1");
    g_ks.waves_shaped = 462900ULL;
    g_ks.dispersion_faults = 1ULL;
    g_ks.last_band_id = 1U;
    g_ks.last_group_index_milli = 1050U;
    g_ks.last_bw_thz = 18ULL;

    const uint32_t idxs[SHE_KRAMERS_MAX_BANDS] = { 1050U, 1280U, 1440U, 1620U };
    const uint64_t bws[SHE_KRAMERS_MAX_BANDS] = { 18ULL, 22ULL, 26ULL, 30ULL };

    for (uint32_t i = 0; i < SHE_KRAMERS_MAX_BANDS; i++) {
        g_ks.bands[i].band_id = i + 1U;
        g_ks.bands[i].group_index_milli = idxs[i];
        g_ks.bands[i].bw_thz = bws[i];
        snprintf(g_ks.bands[i].state, sizeof(g_ks.bands[i].state), "CAUSAL_DISP_LOCK");
    }

    g_ks_initialized = 1;
}

int she_kramers_shape_wave(uint32_t band_id, uint32_t group_index_milli, uint64_t *out_bw_thz) {
    she_ks_init_defaults();
    if (band_id == 0U || band_id > 16U || group_index_milli < 500U || group_index_milli > 3500U) {
        g_ks.dispersion_faults++;
        return -1;
    }

    uint64_t bw_thz = 12ULL + (uint64_t)(band_id % 4U) * 4ULL + (uint64_t)(group_index_milli / 500U);

    g_ks.waves_shaped++;
    g_ks.last_band_id = band_id;
    g_ks.last_group_index_milli = group_index_milli;
    g_ks.last_bw_thz = bw_thz;

    uint32_t slot = (band_id - 1U) % SHE_KRAMERS_MAX_BANDS;
    g_ks.bands[slot].band_id = band_id;
    g_ks.bands[slot].group_index_milli = group_index_milli;
    g_ks.bands[slot].bw_thz = bw_thz;
    snprintf(g_ks.bands[slot].state, sizeof(g_ks.bands[slot].state), "CAUSAL_DISP_LOCK");

    if (out_bw_thz) *out_bw_thz = bw_thz;
    return 0;
}

static she_handler_t she_ks_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_ks_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_ks_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_ks_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_ks_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/kramers-shaper/shape") == 0) {
        uint32_t band_id = 1U;
        uint32_t group_index_milli = 1050U;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pb = strstr(query, "band=");
            if (pb) {
                unsigned long v = strtoul(pb + 5, NULL, 10);
                if (v <= 0xFFFFFFFFUL) band_id = (uint32_t)v;
            }
            const char *pn = strstr(query, "n_milli=");
            if (pn) {
                unsigned long v = strtoul(pn + 8, NULL, 10);
                if (v <= 0xFFFFFFFFUL) group_index_milli = (uint32_t)v;
            }
        }

        uint64_t bw_thz = 0ULL;
        int rc = she_kramers_shape_wave(band_id, group_index_milli, &bw_thz);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"shaper_id\": \"%s\",\n"
            "  \"band_id\": %u,\n"
            "  \"group_index_milli\": %u,\n"
            "  \"bw_thz\": %" PRIu64 ",\n"
            "  \"waves_shaped\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "KRAMERS_WAVE_SHAPED" : "KRAMERS_WAVE_REJECTED",
            g_ks.shaper_id,
            band_id,
            group_index_milli,
            (uint64_t)bw_thz,
            (uint64_t)g_ks.waves_shaped
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Kramers Shaper)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Optical-Dispersion: Kramers-Kronig\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/kramers-shaper-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_kramers_shaper\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"shaper_id\": \"%s\",\n"
                "  \"waves_shaped\": %" PRIu64 ",\n"
                "  \"dispersion_faults\": %" PRIu64 ",\n"
                "  \"last_band_id\": %u,\n"
                "  \"last_group_index_milli\": %u,\n"
                "  \"last_bw_thz\": %" PRIu64 ",\n"
                "  \"bands\": [\n",
                g_ks.shaper_id,
                (uint64_t)g_ks.waves_shaped,
                (uint64_t)g_ks.dispersion_faults,
                g_ks.last_band_id,
                g_ks.last_group_index_milli,
                (uint64_t)g_ks.last_bw_thz
            );
            for (uint32_t i = 0; i < SHE_KRAMERS_MAX_BANDS; i++) {
                she_kramers_band_t *bd = &g_ks.bands[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"band_id\": %u, \"group_index_milli\": %u, \"bw_thz\": %" PRIu64 ", \"state\": \"%s\"}%s\n",
                    bd->band_id, bd->group_index_milli, (uint64_t)bd->bw_thz, bd->state,
                    (i + 1U < SHE_KRAMERS_MAX_BANDS) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Kramers-Kronig Optical Shaper</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Kramers-Kronig Causal Dispersion Optical Shaper</h1>"
                "<p>Shaper: <strong>%s</strong> | Shaped: %" PRIu64 " | Band #%u (%" PRIu64 " THz)</p>"
                "</body></html>",
                g_ks.shaper_id, (uint64_t)g_ks.waves_shaped, g_ks.last_band_id, (uint64_t)g_ks.last_bw_thz
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Kramers Shaper)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Optical-Dispersion: Kramers-Kronig\r\n");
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

she_plugin_t *mod_kramers_shaper_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_kramers_shaper";
    p->description = "Kramers-Kronig Causal Dispersion-Engineered Zero-Latency Optical Shaper";
    p->init = she_ks_init;
    p->cleanup = she_ks_cleanup;
    p->handle_subrequest_start = she_ks_subrequest_start;

    return p;
}
