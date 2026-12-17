#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_derived_stack.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_derived_stack_state_t g_ds;
static int g_ds_initialized = 0;

static void she_ds_sanitize(const char *src, char *dst, size_t dst_sz) {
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

static void she_ds_init_defaults(void) {
    if (g_ds_initialized) return;

    memset(&g_ds, 0, sizeof(g_ds));
    snprintf(g_ds.fabric_id, sizeof(g_ds.fabric_id), "SHE-DERIVED-STACK-V1");
    g_ds.stacks_routed = 2176400ULL;
    g_ds.descent_faults = 0ULL;
    g_ds.last_cotangent_dim = 12U;
    g_ds.last_gbps = 32650ULL;
    snprintf(g_ds.last_stack_id, sizeof(g_ds.last_stack_id), "etale-derived-01");

    const char *ids[SHE_DERIVED_MAX_STACKS] = {
        "etale-derived-01", "cotangent-perf-02", "lurie-spectral-03", "artin-analytic-04"
    };
    const uint32_t dims[SHE_DERIVED_MAX_STACKS] = { 12U, 18U, 24U, 32U };
    const uint64_t gbps_vals[SHE_DERIVED_MAX_STACKS] = {
        32650ULL, 38350ULL, 43800ULL, 50900ULL
    };

    for (uint32_t i = 0; i < SHE_DERIVED_MAX_STACKS; i++) {
        snprintf(g_ds.stacks[i].stack_id, sizeof(g_ds.stacks[i].stack_id), "%s", ids[i]);
        g_ds.stacks[i].cotangent_dim = dims[i];
        g_ds.stacks[i].throughput_gbps = gbps_vals[i];
        snprintf(g_ds.stacks[i].state, sizeof(g_ds.stacks[i].state), "ETALE_DESCENT_COHERENT");
    }

    g_ds_initialized = 1;
}

int she_derived_stack_route(const char *stack_id, uint32_t cotangent_dim, uint64_t *out_gbps) {
    she_ds_init_defaults();
    if (!stack_id || !stack_id[0] || strlen(stack_id) > 31U ||
        cotangent_dim < 1U || cotangent_dim > 64U) {
        g_ds.descent_faults++;
        return -1;
    }
    if (strstr(stack_id, "nondescent") != NULL ||
        strstr(stack_id, "singular") != NULL ||
        strstr(stack_id, "rogue") != NULL ||
        strstr(stack_id, "acyclic_err") != NULL ||
        strstr(stack_id, "broken") != NULL) {
        g_ds.descent_faults++;
        return -1;
    }

    uint64_t gbps = 20000ULL +
                    (uint64_t)cotangent_dim * 950ULL +
                    ((uint64_t)(unsigned char)stack_id[0] % 8ULL) * 250ULL;

    g_ds.stacks_routed++;
    g_ds.last_cotangent_dim = cotangent_dim;
    g_ds.last_gbps = gbps;
    snprintf(g_ds.last_stack_id, sizeof(g_ds.last_stack_id), "%.31s", stack_id);

    int slot = (int)(g_ds.stacks_routed % SHE_DERIVED_MAX_STACKS);
    for (int i = 0; i < SHE_DERIVED_MAX_STACKS; i++) {
        if (strcmp(g_ds.stacks[i].stack_id, stack_id) == 0) {
            slot = i;
            break;
        }
    }
    snprintf(g_ds.stacks[slot].stack_id, sizeof(g_ds.stacks[slot].stack_id), "%.31s", stack_id);
    g_ds.stacks[slot].cotangent_dim = cotangent_dim;
    g_ds.stacks[slot].throughput_gbps = gbps;
    snprintf(g_ds.stacks[slot].state, sizeof(g_ds.stacks[slot].state), "ETALE_DESCENT_COHERENT");

    if (out_gbps) *out_gbps = gbps;
    return 0;
}

static she_handler_t she_ds_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_ds_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_ds_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_ds_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_ds_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/derived-stack/route") == 0) {
        char stack_id[32] = "etale-derived-01";
        uint32_t dim = 12U;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *ps = strstr(query, "stack=");
            if (ps) {
                char parsed[32];
                she_ds_sanitize(ps + 6, parsed, sizeof(parsed));
                if (parsed[0]) snprintf(stack_id, sizeof(stack_id), "%.31s", parsed);
            }
            const char *pd = strstr(query, "dim=");
            if (pd) {
                unsigned long v = strtoul(pd + 4, NULL, 10);
                if (v <= 0xFFFFFFFFUL) dim = (uint32_t)v;
            }
        }

        uint64_t gbps = 0ULL;
        int rc = she_derived_stack_route(stack_id, dim, &gbps);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"fabric_id\": \"%s\",\n"
            "  \"stack_id\": \"%s\",\n"
            "  \"cotangent_dim\": %u,\n"
            "  \"throughput_gbps\": %" PRIu64 ",\n"
            "  \"stacks_routed\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "STACK_ROUTED" : "STACK_REJECTED",
            g_ds.fabric_id,
            stack_id,
            dim,
            (uint64_t)gbps,
            (uint64_t)g_ds.stacks_routed
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Derived Stack)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Derived-Stack: Etale-Cohomology-Mesh\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/derived-stack-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_derived_stack\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"fabric_id\": \"%s\",\n"
                "  \"stacks_routed\": %" PRIu64 ",\n"
                "  \"descent_faults\": %" PRIu64 ",\n"
                "  \"last_cotangent_dim\": %u,\n"
                "  \"last_gbps\": %" PRIu64 ",\n"
                "  \"last_stack_id\": \"%s\",\n"
                "  \"stacks\": [\n",
                g_ds.fabric_id,
                (uint64_t)g_ds.stacks_routed,
                (uint64_t)g_ds.descent_faults,
                g_ds.last_cotangent_dim,
                (uint64_t)g_ds.last_gbps,
                g_ds.last_stack_id
            );
            for (uint32_t i = 0; i < SHE_DERIVED_MAX_STACKS; i++) {
                she_derived_stack_t *st = &g_ds.stacks[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"stack_id\": \"%s\", \"cotangent_dim\": %u, \"throughput_gbps\": %" PRIu64 ", \"state\": \"%s\"}%s\n",
                    st->stack_id, st->cotangent_dim, (uint64_t)st->throughput_gbps, st->state,
                    (i + 1U < SHE_DERIVED_MAX_STACKS) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Derived Stack Etale Mesh</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Derived Algebraic-Geometry Etale Descent Optical Routing Mesh</h1>"
                "<p>Fabric: <strong>%s</strong> | Stacks Routed: %" PRIu64 " | Throughput: %" PRIu64 " Gbps</p>"
                "</body></html>",
                g_ds.fabric_id, (uint64_t)g_ds.stacks_routed, (uint64_t)g_ds.last_gbps
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Derived Stack)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Derived-Stack: Etale-Cohomology-Mesh\r\n");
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

she_plugin_t *mod_derived_stack_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_derived_stack";
    p->description = "Derived Algebraic-Geometry Etale Descent Optical HTTP Routing Mesh";
    p->init = she_ds_init;
    p->cleanup = she_ds_cleanup;
    p->handle_subrequest_start = she_ds_subrequest_start;

    return p;
}
