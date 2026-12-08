#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_operad_router.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_operad_router_state_t g_or;
static int g_or_initialized = 0;

static void she_or_sanitize(const char *src, char *dst, size_t dst_sz) {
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

static void she_or_init_defaults(void) {
    if (g_or_initialized) return;

    memset(&g_or, 0, sizeof(g_or));
    snprintf(g_or.fabric_id, sizeof(g_or.fabric_id), "SHE-OPERAD-GRAPH-V1");
    g_or.trees_routed = 2048600ULL;
    g_or.dendroid_faults = 0ULL;
    g_or.last_arity = 12U;
    g_or.last_gbps = 29800ULL;
    snprintf(g_or.last_operad_id, sizeof(g_or.last_operad_id), "dendroid-inf-01");

    const char *ids[SHE_OPERAD_MAX_TREES] = {
        "dendroid-inf-01", "may-little-cubes-02", "cisinski-moerdijk-03", "boardman-vogt-04"
    };
    const uint32_t arities[SHE_OPERAD_MAX_TREES] = { 12U, 18U, 24U, 32U };
    const uint64_t gbps_vals[SHE_OPERAD_MAX_TREES] = {
        29800ULL, 35450ULL, 40350ULL, 47300ULL
    };

    for (uint32_t i = 0; i < SHE_OPERAD_MAX_TREES; i++) {
        snprintf(g_or.operads[i].operad_id, sizeof(g_or.operads[i].operad_id), "%s", ids[i]);
        g_or.operads[i].arity = arities[i];
        g_or.operads[i].throughput_gbps = gbps_vals[i];
        snprintf(g_or.operads[i].state, sizeof(g_or.operads[i].state), "DENDROID_SEGAL_COHERENT");
    }

    g_or_initialized = 1;
}

int she_operad_route(const char *operad_id, uint32_t arity, uint64_t *out_gbps) {
    she_or_init_defaults();
    if (!operad_id || !operad_id[0] || strlen(operad_id) > 31U ||
        arity < 1U || arity > 64U) {
        g_or.dendroid_faults++;
        return -1;
    }
    if (strstr(operad_id, "nonkan") != NULL ||
        strstr(operad_id, "fractured") != NULL ||
        strstr(operad_id, "rogue") != NULL ||
        strstr(operad_id, "cyclic_err") != NULL ||
        strstr(operad_id, "broken") != NULL) {
        g_or.dendroid_faults++;
        return -1;
    }

    uint64_t gbps = 18000ULL +
                    (uint64_t)arity * 900ULL +
                    ((uint64_t)(unsigned char)operad_id[0] % 8ULL) * 250ULL;

    g_or.trees_routed++;
    g_or.last_arity = arity;
    g_or.last_gbps = gbps;
    snprintf(g_or.last_operad_id, sizeof(g_or.last_operad_id), "%.31s", operad_id);

    int slot = (int)(g_or.trees_routed % SHE_OPERAD_MAX_TREES);
    for (int i = 0; i < SHE_OPERAD_MAX_TREES; i++) {
        if (strcmp(g_or.operads[i].operad_id, operad_id) == 0) {
            slot = i;
            break;
        }
    }
    snprintf(g_or.operads[slot].operad_id, sizeof(g_or.operads[slot].operad_id), "%.31s", operad_id);
    g_or.operads[slot].arity = arity;
    g_or.operads[slot].throughput_gbps = gbps;
    snprintf(g_or.operads[slot].state, sizeof(g_or.operads[slot].state), "DENDROID_SEGAL_COHERENT");

    if (out_gbps) *out_gbps = gbps;
    return 0;
}

static she_handler_t she_or_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_or_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_or_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_or_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_or_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/operad-router/route") == 0) {
        char operad_id[32] = "dendroid-inf-01";
        uint32_t arity = 12U;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *po = strstr(query, "operad=");
            if (po) {
                char parsed[32];
                she_or_sanitize(po + 7, parsed, sizeof(parsed));
                if (parsed[0]) snprintf(operad_id, sizeof(operad_id), "%.31s", parsed);
            }
            const char *pa = strstr(query, "arity=");
            if (pa) {
                unsigned long v = strtoul(pa + 6, NULL, 10);
                if (v <= 0xFFFFFFFFUL) arity = (uint32_t)v;
            }
        }

        uint64_t gbps = 0ULL;
        int rc = she_operad_route(operad_id, arity, &gbps);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"fabric_id\": \"%s\",\n"
            "  \"operad_id\": \"%s\",\n"
            "  \"arity\": %u,\n"
            "  \"throughput_gbps\": %" PRIu64 ",\n"
            "  \"trees_routed\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "OPERAD_ROUTED" : "OPERAD_REJECTED",
            g_or.fabric_id,
            operad_id,
            arity,
            (uint64_t)gbps,
            (uint64_t)g_or.trees_routed
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Operad Router)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Operad-Graph: Dendroidal-Inf-Operad\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/operad-router-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_operad_router\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"fabric_id\": \"%s\",\n"
                "  \"trees_routed\": %" PRIu64 ",\n"
                "  \"dendroid_faults\": %" PRIu64 ",\n"
                "  \"last_arity\": %u,\n"
                "  \"last_gbps\": %" PRIu64 ",\n"
                "  \"last_operad_id\": \"%s\",\n"
                "  \"operads\": [\n",
                g_or.fabric_id,
                (uint64_t)g_or.trees_routed,
                (uint64_t)g_or.dendroid_faults,
                g_or.last_arity,
                (uint64_t)g_or.last_gbps,
                g_or.last_operad_id
            );
            for (uint32_t i = 0; i < SHE_OPERAD_MAX_TREES; i++) {
                she_operad_tree_t *op = &g_or.operads[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"operad_id\": \"%s\", \"arity\": %u, \"throughput_gbps\": %" PRIu64 ", \"state\": \"%s\"}%s\n",
                    op->operad_id, op->arity, (uint64_t)op->throughput_gbps, op->state,
                    (i + 1U < SHE_OPERAD_MAX_TREES) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Dendroidal Inf-Operad Hypergraph</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Dendroidal Infinity-Operad Multi-Tree Optical Routing Hypergraph</h1>"
                "<p>Fabric: <strong>%s</strong> | Trees Routed: %" PRIu64 " | Throughput: %" PRIu64 " Gbps</p>"
                "</body></html>",
                g_or.fabric_id, (uint64_t)g_or.trees_routed, (uint64_t)g_or.last_gbps
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Operad Router)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Operad-Graph: Dendroidal-Inf-Operad\r\n");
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

she_plugin_t *mod_operad_router_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_operad_router";
    p->description = "Dendroidal Infinity-Operad Multi-Tree Optical HTTP Routing Hypergraph";
    p->init = she_or_init;
    p->cleanup = she_or_cleanup;
    p->handle_subrequest_start = she_or_subrequest_start;

    return p;
}
