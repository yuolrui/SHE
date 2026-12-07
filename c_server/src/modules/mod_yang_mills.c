#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_yang_mills.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_yang_mills_state_t g_ym;
static int g_ym_initialized = 0;

static void she_ym_sanitize(const char *src, char *dst, size_t dst_sz) {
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

static void she_ym_init_defaults(void) {
    if (g_ym_initialized) return;

    memset(&g_ym, 0, sizeof(g_ym));
    snprintf(g_ym.router_id, sizeof(g_ym.router_id), "SHE-YANG-MILLS-ROUTER-V1");
    g_ym.flux_confined = 914200ULL;
    g_ym.gauge_violations = 1ULL;
    g_ym.last_gauge_rank = 3U;
    g_ym.last_bw_gbps = 3100ULL;
    snprintf(g_ym.last_flux_id, sizeof(g_ym.last_flux_id), "su3-flux-tube-01");

    const char *ids[SHE_YM_MAX_FLUX] = {
        "su3-flux-tube-01", "su4-gluon-ring-02", "su8-lattice-03", "su12-horizon-04"
    };
    const uint32_t ranks[SHE_YM_MAX_FLUX] = { 3U, 4U, 8U, 12U };
    const uint64_t bws[SHE_YM_MAX_FLUX] = { 3100ULL, 3600ULL, 5200ULL, 6800ULL };

    for (uint32_t i = 0; i < SHE_YM_MAX_FLUX; i++) {
        snprintf(g_ym.fluxes[i].flux_id, sizeof(g_ym.fluxes[i].flux_id), "%s", ids[i]);
        g_ym.fluxes[i].gauge_rank = ranks[i];
        g_ym.fluxes[i].bw_gbps = bws[i];
        snprintf(g_ym.fluxes[i].state, sizeof(g_ym.fluxes[i].state), "GAUGE_CONFINED");
    }

    g_ym_initialized = 1;
}

int she_yang_mills_confine(const char *flux_id, uint32_t gauge_rank, uint64_t *out_bw_gbps) {
    she_ym_init_defaults();
    if (!flux_id || !flux_id[0] || strlen(flux_id) > 31U ||
        gauge_rank < 2U || gauge_rank > 16U) {
        g_ym.gauge_violations++;
        return -1;
    }
    if (strstr(flux_id, "leak") != NULL ||
        strstr(flux_id, "unconfined") != NULL ||
        strstr(flux_id, "rogue") != NULL ||
        strstr(flux_id, "monopole") != NULL) {
        g_ym.gauge_violations++;
        return -1;
    }

    uint64_t bw_gbps = 1600ULL + (uint64_t)gauge_rank * 400ULL + ((uint64_t)(unsigned char)flux_id[0] % 8ULL) * 100ULL;

    g_ym.flux_confined++;
    g_ym.last_gauge_rank = gauge_rank;
    g_ym.last_bw_gbps = bw_gbps;
    snprintf(g_ym.last_flux_id, sizeof(g_ym.last_flux_id), "%.31s", flux_id);

    int slot = (int)(g_ym.flux_confined % SHE_YM_MAX_FLUX);
    for (int i = 0; i < SHE_YM_MAX_FLUX; i++) {
        if (strcmp(g_ym.fluxes[i].flux_id, flux_id) == 0) {
            slot = i;
            break;
        }
    }
    snprintf(g_ym.fluxes[slot].flux_id, sizeof(g_ym.fluxes[slot].flux_id), "%.31s", flux_id);
    g_ym.fluxes[slot].gauge_rank = gauge_rank;
    g_ym.fluxes[slot].bw_gbps = bw_gbps;
    snprintf(g_ym.fluxes[slot].state, sizeof(g_ym.fluxes[slot].state), "GAUGE_CONFINED");

    if (out_bw_gbps) *out_bw_gbps = bw_gbps;
    return 0;
}

static she_handler_t she_ym_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_ym_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_ym_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_ym_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_ym_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/yang-mills/confine") == 0) {
        char flux_id[32] = "su3-flux-tube-01";
        uint32_t gauge_rank = 3U;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pf = strstr(query, "flux=");
            if (pf) {
                char parsed[32];
                she_ym_sanitize(pf + 5, parsed, sizeof(parsed));
                if (parsed[0]) snprintf(flux_id, sizeof(flux_id), "%.31s", parsed);
            }
            const char *pr = strstr(query, "rank=");
            if (pr) {
                unsigned long v = strtoul(pr + 5, NULL, 10);
                if (v <= 0xFFFFFFFFUL) gauge_rank = (uint32_t)v;
            }
        }

        uint64_t bw_gbps = 0ULL;
        int rc = she_yang_mills_confine(flux_id, gauge_rank, &bw_gbps);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"router_id\": \"%s\",\n"
            "  \"flux_id\": \"%s\",\n"
            "  \"gauge_rank\": %u,\n"
            "  \"bw_gbps\": %" PRIu64 ",\n"
            "  \"flux_confined\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "YANG_MILLS_CONFINED" : "YANG_MILLS_REJECTED",
            g_ym.router_id,
            flux_id,
            gauge_rank,
            (uint64_t)bw_gbps,
            (uint64_t)g_ym.flux_confined
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Yang-Mills)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Gauge-Theory: Yang-Mills-SU(N)\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/yang-mills-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_yang_mills\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"router_id\": \"%s\",\n"
                "  \"flux_confined\": %" PRIu64 ",\n"
                "  \"gauge_violations\": %" PRIu64 ",\n"
                "  \"last_gauge_rank\": %u,\n"
                "  \"last_bw_gbps\": %" PRIu64 ",\n"
                "  \"last_flux_id\": \"%s\",\n"
                "  \"fluxes\": [\n",
                g_ym.router_id,
                (uint64_t)g_ym.flux_confined,
                (uint64_t)g_ym.gauge_violations,
                g_ym.last_gauge_rank,
                (uint64_t)g_ym.last_bw_gbps,
                g_ym.last_flux_id
            );
            for (uint32_t i = 0; i < SHE_YM_MAX_FLUX; i++) {
                she_yang_mills_flux_t *fx = &g_ym.fluxes[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"flux_id\": \"%s\", \"gauge_rank\": %u, \"bw_gbps\": %" PRIu64 ", \"state\": \"%s\"}%s\n",
                    fx->flux_id, fx->gauge_rank, (uint64_t)fx->bw_gbps, fx->state,
                    (i + 1U < SHE_YM_MAX_FLUX) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Yang-Mills Flux-Tube Router</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Yang-Mills Topological Flux-Tube HTTP Router</h1>"
                "<p>Router: <strong>%s</strong> | Confined: %" PRIu64 " | Bandwidth: %" PRIu64 " Gbps</p>"
                "</body></html>",
                g_ym.router_id, (uint64_t)g_ym.flux_confined, (uint64_t)g_ym.last_bw_gbps
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Yang-Mills)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Gauge-Theory: Yang-Mills-SU(N)\r\n");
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

she_plugin_t *mod_yang_mills_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_yang_mills";
    p->description = "Yang-Mills Non-Abelian Gauge-Invariant Multipath Flux-Tube Router";
    p->init = she_ym_init;
    p->cleanup = she_ym_cleanup;
    p->handle_subrequest_start = she_ym_subrequest_start;

    return p;
}
