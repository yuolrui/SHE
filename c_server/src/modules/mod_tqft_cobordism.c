#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_tqft_cobordism.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_tqft_cobordism_state_t g_tq;
static int g_tq_initialized = 0;

static void she_tq_sanitize(const char *src, char *dst, size_t dst_sz) {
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

static void she_tq_init_defaults(void) {
    if (g_tq_initialized) return;

    memset(&g_tq, 0, sizeof(g_tq));
    snprintf(g_tq.fabric_id, sizeof(g_tq.fabric_id), "SHE-TQFT-COBORDISM-V1");
    g_tq.gluings_completed = 1492000ULL;
    g_tq.cobordism_tears = 1ULL;
    g_tq.last_genus = 4U;
    g_tq.last_gbps = 14550ULL;
    snprintf(g_tq.last_manifold_id, sizeof(g_tq.last_manifold_id), "atiyah-segal-g2-eu");

    const char *ids[SHE_TQFT_MAX_MANIFOLDS] = {
        "atiyah-segal-g2-eu", "jones-chern-g4-us", "khovanov-knot-g8", "frobenius-alg-g12"
    };
    const uint32_t genera[SHE_TQFT_MAX_MANIFOLDS] = { 4U, 8U, 12U, 16U };
    const uint64_t gbps_vals[SHE_TQFT_MAX_MANIFOLDS] = {
        14550ULL, 17100ULL, 19650ULL, 22200ULL
    };

    for (uint32_t i = 0; i < SHE_TQFT_MAX_MANIFOLDS; i++) {
        snprintf(g_tq.manifolds[i].manifold_id, sizeof(g_tq.manifolds[i].manifold_id), "%s", ids[i]);
        g_tq.manifolds[i].genus = genera[i];
        g_tq.manifolds[i].throughput_gbps = gbps_vals[i];
        snprintf(g_tq.manifolds[i].state, sizeof(g_tq.manifolds[i].state), "COBORDISM_GLUED");
    }

    g_tq_initialized = 1;
}

int she_tqft_cobordism_glue(const char *manifold_id, uint32_t genus, uint64_t *out_gbps) {
    she_tq_init_defaults();
    if (!manifold_id || !manifold_id[0] || strlen(manifold_id) > 31U ||
        genus < 1U || genus > 64U) {
        g_tq.cobordism_tears++;
        return -1;
    }
    if (strstr(manifold_id, "torn") != NULL ||
        strstr(manifold_id, "singular") != NULL ||
        strstr(manifold_id, "rogue") != NULL ||
        strstr(manifold_id, "nonorientable") != NULL) {
        g_tq.cobordism_tears++;
        return -1;
    }

    uint64_t gbps = 12000ULL +
                    (uint64_t)genus * 600ULL +
                    ((uint64_t)(unsigned char)manifold_id[0] % 8ULL) * 150ULL;

    g_tq.gluings_completed++;
    g_tq.last_genus = genus;
    g_tq.last_gbps = gbps;
    snprintf(g_tq.last_manifold_id, sizeof(g_tq.last_manifold_id), "%.31s", manifold_id);

    int slot = (int)(g_tq.gluings_completed % SHE_TQFT_MAX_MANIFOLDS);
    for (int i = 0; i < SHE_TQFT_MAX_MANIFOLDS; i++) {
        if (strcmp(g_tq.manifolds[i].manifold_id, manifold_id) == 0) {
            slot = i;
            break;
        }
    }
    snprintf(g_tq.manifolds[slot].manifold_id, sizeof(g_tq.manifolds[slot].manifold_id), "%.31s", manifold_id);
    g_tq.manifolds[slot].genus = genus;
    g_tq.manifolds[slot].throughput_gbps = gbps;
    snprintf(g_tq.manifolds[slot].state, sizeof(g_tq.manifolds[slot].state), "COBORDISM_GLUED");

    if (out_gbps) *out_gbps = gbps;
    return 0;
}

static she_handler_t she_tq_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_tq_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_tq_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_tq_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_tq_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/tqft-cobordism/glue") == 0) {
        char manifold_id[32] = "atiyah-segal-g2-eu";
        uint32_t genus = 4U;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pm = strstr(query, "manifold=");
            if (pm) {
                char parsed[32];
                she_tq_sanitize(pm + 9, parsed, sizeof(parsed));
                if (parsed[0]) snprintf(manifold_id, sizeof(manifold_id), "%.31s", parsed);
            }
            const char *pg = strstr(query, "genus=");
            if (pg) {
                unsigned long v = strtoul(pg + 6, NULL, 10);
                if (v <= 0xFFFFFFFFUL) genus = (uint32_t)v;
            }
        }

        uint64_t gbps = 0ULL;
        int rc = she_tqft_cobordism_glue(manifold_id, genus, &gbps);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"fabric_id\": \"%s\",\n"
            "  \"manifold_id\": \"%s\",\n"
            "  \"genus\": %u,\n"
            "  \"throughput_gbps\": %" PRIu64 ",\n"
            "  \"gluings_completed\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "COBORDISM_GLUED" : "COBORDISM_REJECTED",
            g_tq.fabric_id,
            manifold_id,
            genus,
            (uint64_t)gbps,
            (uint64_t)g_tq.gluings_completed
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - TQFT Cobordism)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-TQFT-Cobordism: Atiyah-Segal-Functorial\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/tqft-cobordism-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_tqft_cobordism\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"fabric_id\": \"%s\",\n"
                "  \"gluings_completed\": %" PRIu64 ",\n"
                "  \"cobordism_tears\": %" PRIu64 ",\n"
                "  \"last_genus\": %u,\n"
                "  \"last_gbps\": %" PRIu64 ",\n"
                "  \"last_manifold_id\": \"%s\",\n"
                "  \"manifolds\": [\n",
                g_tq.fabric_id,
                (uint64_t)g_tq.gluings_completed,
                (uint64_t)g_tq.cobordism_tears,
                g_tq.last_genus,
                (uint64_t)g_tq.last_gbps,
                g_tq.last_manifold_id
            );
            for (uint32_t i = 0; i < SHE_TQFT_MAX_MANIFOLDS; i++) {
                she_tqft_manifold_t *mf = &g_tq.manifolds[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"manifold_id\": \"%s\", \"genus\": %u, \"throughput_gbps\": %" PRIu64 ", \"state\": \"%s\"}%s\n",
                    mf->manifold_id, mf->genus, (uint64_t)mf->throughput_gbps, mf->state,
                    (i + 1U < SHE_TQFT_MAX_MANIFOLDS) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE TQFT Atiyah-Segal Cobordism Fabric</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE TQFT Atiyah-Segal Cobordism Optical Stream Stitching Fabric</h1>"
                "<p>Fabric: <strong>%s</strong> | Gluings: %" PRIu64 " | Throughput: %" PRIu64 " Gbps</p>"
                "</body></html>",
                g_tq.fabric_id, (uint64_t)g_tq.gluings_completed, (uint64_t)g_tq.last_gbps
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - TQFT Cobordism)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-TQFT-Cobordism: Atiyah-Segal-Functorial\r\n");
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

she_plugin_t *mod_tqft_cobordism_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_tqft_cobordism";
    p->description = "TQFT Atiyah-Segal Topological Cobordism HTTP Stream Stitching Fabric";
    p->init = she_tq_init;
    p->cleanup = she_tq_cleanup;
    p->handle_subrequest_start = she_tq_subrequest_start;

    return p;
}
