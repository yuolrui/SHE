#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_holographic_mirror.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_holographic_mirror_state_t g_hm;
static int g_hm_initialized = 0;

static void she_hm_sanitize(const char *src, char *dst, size_t dst_sz) {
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

static int she_hm_valid_boundary(const char *boundary_id) {
    if (!boundary_id || !boundary_id[0] || strlen(boundary_id) > 31U) return 0;
    if (strstr(boundary_id, "leak") != NULL ||
        strstr(boundary_id, "corrupt") != NULL ||
        strstr(boundary_id, "rogue") != NULL) {
        return 0;
    }
    return (strncmp(boundary_id, "ads-", 4) == 0 ||
            strncmp(boundary_id, "cft-", 4) == 0 ||
            strncmp(boundary_id, "holo-", 5) == 0);
}

static void she_hm_init_defaults(void) {
    if (g_hm_initialized) return;

    memset(&g_hm, 0, sizeof(g_hm));
    snprintf(g_hm.controller_id, sizeof(g_hm.controller_id), "SHE-HOLO-BULK-MIRROR-V1");
    g_hm.mirrors_synced = 319420ULL;
    g_hm.entropy_violations = 1ULL;
    g_hm.last_entropy_bits = 4096ULL;
    g_hm.last_bulk_addr = 0x90100000ULL;
    snprintf(g_hm.last_boundary_id, sizeof(g_hm.last_boundary_id), "ads-cft-eu-01");

    const char *ids[SHE_HOLO_MAX_BOUNDARIES] = {
        "ads-cft-eu-01", "cft-edge-us-02", "holo-lunar-03", "ads-oort-04"
    };
    const uint64_t bits[SHE_HOLO_MAX_BOUNDARIES] = { 4096ULL, 8192ULL, 2048ULL, 16384ULL };

    for (uint32_t i = 0; i < SHE_HOLO_MAX_BOUNDARIES; i++) {
        snprintf(g_hm.boundaries[i].boundary_id, sizeof(g_hm.boundaries[i].boundary_id), "%s", ids[i]);
        g_hm.boundaries[i].entropy_bits = bits[i];
        g_hm.boundaries[i].bulk_addr = 0x90000000ULL + (bits[i] << 8) + i;
        snprintf(g_hm.boundaries[i].state, sizeof(g_hm.boundaries[i].state),
                 bits[i] <= 8192ULL ? "ZERO_ENTROPY_ISOM" : "RT_SURFACE_GUARD");
    }

    g_hm_initialized = 1;
}

int she_holographic_mirror(const char *boundary_id, uint64_t entropy_bits, uint64_t *out_bulk_addr) {
    she_hm_init_defaults();
    if (!she_hm_valid_boundary(boundary_id) || entropy_bits < 64ULL || entropy_bits > 1048576ULL) {
        g_hm.entropy_violations++;
        return -1;
    }

    uint64_t bulk_addr = 0x90000000ULL + (entropy_bits << 8) + (g_hm.mirrors_synced & 0xFFULL);

    g_hm.mirrors_synced++;
    g_hm.last_entropy_bits = entropy_bits;
    g_hm.last_bulk_addr = bulk_addr;
    snprintf(g_hm.last_boundary_id, sizeof(g_hm.last_boundary_id), "%.31s", boundary_id);

    int slot = (int)(g_hm.mirrors_synced % SHE_HOLO_MAX_BOUNDARIES);
    for (int i = 0; i < SHE_HOLO_MAX_BOUNDARIES; i++) {
        if (strcmp(g_hm.boundaries[i].boundary_id, boundary_id) == 0) {
            slot = i;
            break;
        }
    }
    snprintf(g_hm.boundaries[slot].boundary_id, sizeof(g_hm.boundaries[slot].boundary_id), "%.31s", boundary_id);
    g_hm.boundaries[slot].entropy_bits = entropy_bits;
    g_hm.boundaries[slot].bulk_addr = bulk_addr;
    snprintf(g_hm.boundaries[slot].state, sizeof(g_hm.boundaries[slot].state),
             entropy_bits <= 8192ULL ? "ZERO_ENTROPY_ISOM" : "RT_SURFACE_GUARD");

    if (out_bulk_addr) *out_bulk_addr = bulk_addr;
    return 0;
}

static she_handler_t she_hm_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_hm_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_hm_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_hm_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_hm_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/holographic-mirror/sync") == 0) {
        char boundary_id[32] = "ads-cft-eu-01";
        uint64_t entropy_bits = 4096ULL;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pb = strstr(query, "boundary=");
            if (pb) {
                char parsed[32];
                she_hm_sanitize(pb + 9, parsed, sizeof(parsed));
                if (parsed[0]) snprintf(boundary_id, sizeof(boundary_id), "%.31s", parsed);
            }
            const char *pi = strstr(query, "bits=");
            if (pi) {
                entropy_bits = (uint64_t)strtoull(pi + 5, NULL, 10);
            }
        }

        uint64_t bulk_addr = 0ULL;
        int rc = she_holographic_mirror(boundary_id, entropy_bits, &bulk_addr);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"controller_id\": \"%s\",\n"
            "  \"boundary_id\": \"%s\",\n"
            "  \"entropy_bits\": %" PRIu64 ",\n"
            "  \"bulk_addr\": \"0x%" PRIx64 "\",\n"
            "  \"mirrors_synced\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "HOLOGRAPHIC_MIRRORED" : "HOLOGRAPHIC_REJECTED",
            g_hm.controller_id,
            boundary_id,
            (uint64_t)entropy_bits,
            (uint64_t)bulk_addr,
            (uint64_t)g_hm.mirrors_synced
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Holographic Mirror)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Holographic-Dual: AdS-CFT-Exact\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/holographic-mirror-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_holographic_mirror\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"controller_id\": \"%s\",\n"
                "  \"mirrors_synced\": %" PRIu64 ",\n"
                "  \"entropy_violations\": %" PRIu64 ",\n"
                "  \"last_entropy_bits\": %" PRIu64 ",\n"
                "  \"last_bulk_addr\": \"0x%" PRIx64 "\",\n"
                "  \"last_boundary_id\": \"%s\",\n"
                "  \"boundaries\": [\n",
                g_hm.controller_id,
                (uint64_t)g_hm.mirrors_synced,
                (uint64_t)g_hm.entropy_violations,
                (uint64_t)g_hm.last_entropy_bits,
                (uint64_t)g_hm.last_bulk_addr,
                g_hm.last_boundary_id
            );
            for (uint32_t i = 0; i < SHE_HOLO_MAX_BOUNDARIES; i++) {
                she_holo_boundary_t *bd = &g_hm.boundaries[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"boundary_id\": \"%s\", \"entropy_bits\": %" PRIu64 ", \"bulk_addr\": \"0x%" PRIx64 "\", \"state\": \"%s\"}%s\n",
                    bd->boundary_id, (uint64_t)bd->entropy_bits, (uint64_t)bd->bulk_addr, bd->state,
                    (i + 1U < SHE_HOLO_MAX_BOUNDARIES) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Holographic Bulk Mirror</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Zero-Entropy Holographic Bulk-Boundary Mirror</h1>"
                "<p>Controller: <strong>%s</strong> | Synced: %" PRIu64 " | Boundary: %s (0x%" PRIx64 ")</p>"
                "</body></html>",
                g_hm.controller_id, (uint64_t)g_hm.mirrors_synced, g_hm.last_boundary_id, (uint64_t)g_hm.last_bulk_addr
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Holographic Mirror)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Holographic-Dual: AdS-CFT-Exact\r\n");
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

she_plugin_t *mod_holographic_mirror_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_holographic_mirror";
    p->description = "Zero-Entropy Holographic Bulk-Boundary HTTP State Mirroring Fabric";
    p->init = she_hm_init;
    p->cleanup = she_hm_cleanup;
    p->handle_subrequest_start = she_hm_subrequest_start;

    return p;
}
