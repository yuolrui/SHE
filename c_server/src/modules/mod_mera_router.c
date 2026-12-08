#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_mera_router.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_mera_router_state_t g_mr;
static int g_mr_initialized = 0;

static void she_mr_sanitize(const char *src, char *dst, size_t dst_sz) {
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

static void she_mr_init_defaults(void) {
    if (g_mr_initialized) return;

    memset(&g_mr, 0, sizeof(g_mr));
    snprintf(g_mr.fabric_id, sizeof(g_mr.fabric_id), "SHE-MERA-TENSOR-V1");
    g_mr.renorm_steps_total = 1284000ULL;
    g_mr.entanglement_faults = 1ULL;
    g_mr.last_scale_depth = 16U;
    g_mr.last_gbps = 16500ULL;
    snprintf(g_mr.last_tensor_id, sizeof(g_mr.last_tensor_id), "mera-ads-eu-01");

    const char *ids[SHE_MERA_MAX_TENSORS] = {
        "mera-ads-eu-01", "mera-bulk-cft-02", "mera-causal-cone-03", "mera-isometry-04"
    };
    const uint32_t depths[SHE_MERA_MAX_TENSORS] = { 16U, 24U, 32U, 48U };
    const uint64_t gbps_vals[SHE_MERA_MAX_TENSORS] = {
        16500ULL, 20500ULL, 24500ULL, 32500ULL
    };

    for (uint32_t i = 0; i < SHE_MERA_MAX_TENSORS; i++) {
        snprintf(g_mr.tensors[i].tensor_id, sizeof(g_mr.tensors[i].tensor_id), "%s", ids[i]);
        g_mr.tensors[i].scale_depth = depths[i];
        g_mr.tensors[i].throughput_gbps = gbps_vals[i];
        snprintf(g_mr.tensors[i].state, sizeof(g_mr.tensors[i].state), "ISOMETRY_LOCKED");
    }

    g_mr_initialized = 1;
}

int she_mera_renormalize(const char *tensor_id, uint32_t scale_depth, uint64_t *out_gbps) {
    she_mr_init_defaults();
    if (!tensor_id || !tensor_id[0] || strlen(tensor_id) > 31U ||
        scale_depth < 2U || scale_depth > 64U) {
        g_mr.entanglement_faults++;
        return -1;
    }
    if (strstr(tensor_id, "fracture") != NULL ||
        strstr(tensor_id, "disentangled") != NULL ||
        strstr(tensor_id, "rogue") != NULL ||
        strstr(tensor_id, "singular") != NULL) {
        g_mr.entanglement_faults++;
        return -1;
    }

    uint64_t gbps = 8000ULL +
                    (uint64_t)scale_depth * 500ULL +
                    ((uint64_t)(unsigned char)tensor_id[0] % 8ULL) * 100ULL;

    g_mr.renorm_steps_total++;
    g_mr.last_scale_depth = scale_depth;
    g_mr.last_gbps = gbps;
    snprintf(g_mr.last_tensor_id, sizeof(g_mr.last_tensor_id), "%.31s", tensor_id);

    int slot = (int)(g_mr.renorm_steps_total % SHE_MERA_MAX_TENSORS);
    for (int i = 0; i < SHE_MERA_MAX_TENSORS; i++) {
        if (strcmp(g_mr.tensors[i].tensor_id, tensor_id) == 0) {
            slot = i;
            break;
        }
    }
    snprintf(g_mr.tensors[slot].tensor_id, sizeof(g_mr.tensors[slot].tensor_id), "%.31s", tensor_id);
    g_mr.tensors[slot].scale_depth = scale_depth;
    g_mr.tensors[slot].throughput_gbps = gbps;
    snprintf(g_mr.tensors[slot].state, sizeof(g_mr.tensors[slot].state), "ISOMETRY_LOCKED");

    if (out_gbps) *out_gbps = gbps;
    return 0;
}

static she_handler_t she_mr_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_mr_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_mr_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_mr_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_mr_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/mera-router/renormalize") == 0) {
        char tensor_id[32] = "mera-ads-eu-01";
        uint32_t scale_depth = 16U;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pt = strstr(query, "tensor=");
            if (pt) {
                char parsed[32];
                she_mr_sanitize(pt + 7, parsed, sizeof(parsed));
                if (parsed[0]) snprintf(tensor_id, sizeof(tensor_id), "%.31s", parsed);
            }
            const char *pd = strstr(query, "depth=");
            if (pd) {
                unsigned long v = strtoul(pd + 6, NULL, 10);
                if (v <= 0xFFFFFFFFUL) scale_depth = (uint32_t)v;
            }
        }

        uint64_t gbps = 0ULL;
        int rc = she_mera_renormalize(tensor_id, scale_depth, &gbps);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"fabric_id\": \"%s\",\n"
            "  \"tensor_id\": \"%s\",\n"
            "  \"scale_depth\": %u,\n"
            "  \"throughput_gbps\": %" PRIu64 ",\n"
            "  \"renorm_steps_total\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "MERA_RENORMALIZED" : "MERA_REJECTED",
            g_mr.fabric_id,
            tensor_id,
            scale_depth,
            (uint64_t)gbps,
            (uint64_t)g_mr.renorm_steps_total
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - MERA Router)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-MERA-Tensor: AdS-Isometry-Locked\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/mera-router-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_mera_router\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"fabric_id\": \"%s\",\n"
                "  \"renorm_steps_total\": %" PRIu64 ",\n"
                "  \"entanglement_faults\": %" PRIu64 ",\n"
                "  \"last_scale_depth\": %u,\n"
                "  \"last_gbps\": %" PRIu64 ",\n"
                "  \"last_tensor_id\": \"%s\",\n"
                "  \"tensors\": [\n",
                g_mr.fabric_id,
                (uint64_t)g_mr.renorm_steps_total,
                (uint64_t)g_mr.entanglement_faults,
                g_mr.last_scale_depth,
                (uint64_t)g_mr.last_gbps,
                g_mr.last_tensor_id
            );
            for (uint32_t i = 0; i < SHE_MERA_MAX_TENSORS; i++) {
                she_mera_tensor_t *tn = &g_mr.tensors[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"tensor_id\": \"%s\", \"scale_depth\": %u, \"throughput_gbps\": %" PRIu64 ", \"state\": \"%s\"}%s\n",
                    tn->tensor_id, tn->scale_depth, (uint64_t)tn->throughput_gbps, tn->state,
                    (i + 1U < SHE_MERA_MAX_TENSORS) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE MERA Holographic Tensor Router</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE MERA Multi-Scale Entanglement Renormalization Optical Router</h1>"
                "<p>Fabric: <strong>%s</strong> | Steps: %" PRIu64 " | Throughput: %" PRIu64 " Gbps</p>"
                "</body></html>",
                g_mr.fabric_id, (uint64_t)g_mr.renorm_steps_total, (uint64_t)g_mr.last_gbps
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - MERA Router)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-MERA-Tensor: AdS-Isometry-Locked\r\n");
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

she_plugin_t *mod_mera_router_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_mera_router";
    p->description = "MERA Multi-Scale Entanglement Renormalization Holographic Optical Router";
    p->init = she_mr_init;
    p->cleanup = she_mr_cleanup;
    p->handle_subrequest_start = she_mr_subrequest_start;

    return p;
}
