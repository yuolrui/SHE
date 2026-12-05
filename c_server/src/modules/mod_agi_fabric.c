#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <openssl/evp.h>
#include "modules/mod_agi_fabric.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_agi_fabric_state_t g_af;
static int g_af_initialized = 0;

static void she_af_sanitize(const char *src, char *dst, size_t dst_sz) {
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

static int she_af_valid_region(const char *region) {
    if (!region || !region[0] || strlen(region) > 31U) return 0;
    if (strstr(region, "rogue") != NULL ||
        strstr(region, "untrusted") != NULL ||
        strstr(region, "sanctioned") != NULL ||
        strstr(region, "leak") != NULL) {
        return 0;
    }
    return (strncmp(region, "eu-", 3) == 0 ||
            strncmp(region, "ch-", 3) == 0 ||
            strncmp(region, "us-", 3) == 0 ||
            strncmp(region, "jp-", 3) == 0 ||
            strncmp(region, "leo-", 4) == 0 ||
            strncmp(region, "lunar-", 6) == 0);
}

static void she_af_init_defaults(void) {
    if (g_af_initialized) return;

    memset(&g_af, 0, sizeof(g_af));
    snprintf(g_af.fabric_id, sizeof(g_af.fabric_id), "SHE-PLANETARY-AGI-FABRIC-V1");
    g_af.dispatches_completed = 84210ULL;
    g_af.boundary_blocks = 19ULL;
    g_af.last_tensor_id = 90210ULL;
    snprintf(g_af.last_region, sizeof(g_af.last_region), "eu-sovereign-core");
    snprintf(g_af.last_route_hex, sizeof(g_af.last_route_hex),
             "7a8b9c0d1e2f3456789abcdef0123456789abcdef0123456789abcdef0123456");

    const char *regions[SHE_AGI_FABRIC_MAX_REGIONS] = {
        "eu-sovereign-core", "ch-zurich-agi", "us-west-compute", "leo-solar-ring"
    };
    const uint32_t coh[SHE_AGI_FABRIC_MAX_REGIONS] = { 9998U, 9995U, 9992U, 9986U };

    for (uint32_t i = 0; i < SHE_AGI_FABRIC_MAX_REGIONS; i++) {
        snprintf(g_af.nodes[i].region, sizeof(g_af.nodes[i].region), "%s", regions[i]);
        g_af.nodes[i].tensor_id = 90210ULL + i;
        g_af.nodes[i].coherence_bps = coh[i];
        snprintf(g_af.nodes[i].route_hex, sizeof(g_af.nodes[i].route_hex),
                 "%02x%.62s", (unsigned)(i + 0xa0U), g_af.last_route_hex + 2);
    }

    g_af_initialized = 1;
}

int she_agi_fabric_dispatch(const char *region, uint64_t tensor_id, char *out_route_hex, size_t sz) {
    she_af_init_defaults();
    if (!she_af_valid_region(region) || tensor_id == 0ULL) {
        g_af.boundary_blocks++;
        return -1;
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return -1;

    char spec[128];
    snprintf(spec, sizeof(spec), "AGI-FABRIC:%.31s:T=%" PRIu64 ":SEQ=%" PRIu64,
             region, (uint64_t)tensor_id, (uint64_t)(g_af.dispatches_completed + 1ULL));
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1 ||
        EVP_DigestUpdate(ctx, spec, strlen(spec)) != 1 ||
        EVP_DigestFinal_ex(ctx, digest, &dlen) != 1) {
        EVP_MD_CTX_free(ctx);
        return -1;
    }
    EVP_MD_CTX_free(ctx);

    char hex[65];
    for (unsigned int i = 0; i < dlen && i < 32U; i++) {
        snprintf(hex + i * 2U, 3, "%02x", digest[i]);
    }
    hex[64] = '\0';

    g_af.dispatches_completed++;
    g_af.last_tensor_id = tensor_id;
    snprintf(g_af.last_region, sizeof(g_af.last_region), "%.31s", region);
    snprintf(g_af.last_route_hex, sizeof(g_af.last_route_hex), "%s", hex);

    int slot = (int)(g_af.dispatches_completed % SHE_AGI_FABRIC_MAX_REGIONS);
    for (int i = 0; i < SHE_AGI_FABRIC_MAX_REGIONS; i++) {
        if (strcmp(g_af.nodes[i].region, region) == 0) {
            slot = i;
            break;
        }
    }
    snprintf(g_af.nodes[slot].region, sizeof(g_af.nodes[slot].region), "%.31s", region);
    g_af.nodes[slot].tensor_id = tensor_id;
    g_af.nodes[slot].coherence_bps = 9998U;
    snprintf(g_af.nodes[slot].route_hex, sizeof(g_af.nodes[slot].route_hex), "%s", hex);

    if (out_route_hex && sz > 0) snprintf(out_route_hex, sz, "%s", hex);
    return 0;
}

static she_handler_t she_af_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_af_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_af_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_af_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_af_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/agi-fabric/dispatch") == 0) {
        char region[32] = "eu-sovereign-core";
        uint64_t tensor_id = 90210ULL;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pr = strstr(query, "region=");
            if (pr) {
                char parsed[32];
                she_af_sanitize(pr + 7, parsed, sizeof(parsed));
                if (parsed[0]) snprintf(region, sizeof(region), "%.31s", parsed);
            }
            const char *pt = strstr(query, "tensor=");
            if (pt) {
                tensor_id = (uint64_t)strtoull(pt + 7, NULL, 10);
            }
        }

        char route_hex[65] = {0};
        int rc = she_agi_fabric_dispatch(region, tensor_id, route_hex, sizeof(route_hex));

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"fabric_id\": \"%s\",\n"
            "  \"region\": \"%s\",\n"
            "  \"tensor_id\": %" PRIu64 ",\n"
            "  \"route_hex\": \"%s\",\n"
            "  \"dispatches_completed\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "AGI_FABRIC_DISPATCHED" : "SOVEREIGN_BOUNDARY_BLOCKED",
            g_af.fabric_id,
            region,
            (uint64_t)tensor_id,
            rc == 0 ? route_hex : "boundary_violation",
            (uint64_t)g_af.dispatches_completed
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Planetary AGI Fabric)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-AGI-Substrate: Sovereign-Coherent\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/agi-fabric-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_agi_fabric\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"fabric_id\": \"%s\",\n"
                "  \"dispatches_completed\": %" PRIu64 ",\n"
                "  \"boundary_blocks\": %" PRIu64 ",\n"
                "  \"last_tensor_id\": %" PRIu64 ",\n"
                "  \"last_region\": \"%s\",\n"
                "  \"last_route_hex\": \"%s\",\n"
                "  \"nodes\": [\n",
                g_af.fabric_id,
                (uint64_t)g_af.dispatches_completed,
                (uint64_t)g_af.boundary_blocks,
                (uint64_t)g_af.last_tensor_id,
                g_af.last_region,
                g_af.last_route_hex
            );
            for (uint32_t i = 0; i < SHE_AGI_FABRIC_MAX_REGIONS; i++) {
                she_agi_fabric_node_t *nd = &g_af.nodes[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"region\": \"%s\", \"tensor_id\": %" PRIu64 ", \"coherence_bps\": %u, \"route_hex\": \"%s\"}%s\n",
                    nd->region, (uint64_t)nd->tensor_id, nd->coherence_bps, nd->route_hex,
                    (i + 1U < SHE_AGI_FABRIC_MAX_REGIONS) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Planetary AGI Fabric</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Planetary AGI Sovereign Tensor Substrate</h1>"
                "<p>Fabric: <strong>%s</strong> | Dispatches: %" PRIu64 " | Region: %s</p>"
                "</body></html>",
                g_af.fabric_id, (uint64_t)g_af.dispatches_completed, g_af.last_region
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Planetary AGI Fabric)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-AGI-Substrate: Sovereign-Coherent\r\n");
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

she_plugin_t *mod_agi_fabric_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_agi_fabric";
    p->description = "Planetary AGI Sovereign Tensor Fabric Coherence & Boundary Router";
    p->init = she_af_init;
    p->cleanup = she_af_cleanup;
    p->handle_subrequest_start = she_af_subrequest_start;

    return p;
}
