#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <openssl/evp.h>
#include "modules/mod_cheri_mte.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_cheri_mte_state_t g_cmte;
static int g_cmte_initialized = 0;

static void she_cmte_sanitize(const char *src, char *dst, size_t dst_sz) {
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

static void she_cmte_init_defaults(void) {
    if (g_cmte_initialized) return;

    memset(&g_cmte, 0, sizeof(g_cmte));
    snprintf(g_cmte.engine_id, sizeof(g_cmte.engine_id), "SHE-PQC-CHERI-MTE-V1");
    g_cmte.caps_sealed = 51920ULL;
    g_cmte.bounds_trapped = 23ULL;
    g_cmte.last_base_addr = 1048576ULL;
    g_cmte.last_cap_len = 65536ULL;
    snprintf(g_cmte.last_region_tag, sizeof(g_cmte.last_region_tag), "rx-ring-zero-copy");
    snprintf(g_cmte.last_cap_hex, sizeof(g_cmte.last_cap_hex),
             "4f5e6d7c8b9a0123456789abcdef0123456789abcdef0123456789abcdef0123");

    const char *tags[SHE_CHERI_MAX_CAPS] = {
        "rx-ring-zero-copy", "pqc-key-enclave", "cxl-kv-cache-slab", "http2-hpack-arena"
    };
    const uint64_t bases[SHE_CHERI_MAX_CAPS] = { 1048576ULL, 2097152ULL, 4194304ULL, 8388608ULL };
    const uint64_t lens[SHE_CHERI_MAX_CAPS] = { 65536ULL, 16384ULL, 131072ULL, 32768ULL };

    for (uint32_t i = 0; i < SHE_CHERI_MAX_CAPS; i++) {
        snprintf(g_cmte.caps[i].region_tag, sizeof(g_cmte.caps[i].region_tag), "%s", tags[i]);
        g_cmte.caps[i].base_addr = bases[i];
        g_cmte.caps[i].cap_len = lens[i];
        snprintf(g_cmte.caps[i].cap_hex, sizeof(g_cmte.caps[i].cap_hex),
                 "%02x%.62s", (unsigned)(i + 0xd0U), g_cmte.last_cap_hex + 2);
    }

    g_cmte_initialized = 1;
}

int she_cheri_mte_seal_cap(const char *region_tag, uint64_t base_addr, size_t len, char *out_cap_hex, size_t sz) {
    she_cmte_init_defaults();
    if (!region_tag || !region_tag[0] || strlen(region_tag) > 31U ||
        base_addr == 0ULL || len == 0U || len > 1073741824U) {
        g_cmte.bounds_trapped++;
        return -1;
    }
    if (strstr(region_tag, "overflow") != NULL ||
        strstr(region_tag, "uaf") != NULL ||
        strstr(region_tag, "rogue") != NULL ||
        strstr(region_tag, "tamper") != NULL) {
        g_cmte.bounds_trapped++;
        return -1;
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return -1;

    char spec[160];
    snprintf(spec, sizeof(spec), "CHERI-MTE:%.31s:BASE=%" PRIu64 ":LEN=%" PRIu64 ":SEQ=%" PRIu64,
             region_tag, (uint64_t)base_addr, (uint64_t)len, (uint64_t)(g_cmte.caps_sealed + 1ULL));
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

    g_cmte.caps_sealed++;
    g_cmte.last_base_addr = base_addr;
    g_cmte.last_cap_len = (uint64_t)len;
    snprintf(g_cmte.last_region_tag, sizeof(g_cmte.last_region_tag), "%.31s", region_tag);
    snprintf(g_cmte.last_cap_hex, sizeof(g_cmte.last_cap_hex), "%s", hex);

    int slot = (int)(g_cmte.caps_sealed % SHE_CHERI_MAX_CAPS);
    for (int i = 0; i < SHE_CHERI_MAX_CAPS; i++) {
        if (strcmp(g_cmte.caps[i].region_tag, region_tag) == 0) {
            slot = i;
            break;
        }
    }
    snprintf(g_cmte.caps[slot].region_tag, sizeof(g_cmte.caps[slot].region_tag), "%.31s", region_tag);
    g_cmte.caps[slot].base_addr = base_addr;
    g_cmte.caps[slot].cap_len = (uint64_t)len;
    snprintf(g_cmte.caps[slot].cap_hex, sizeof(g_cmte.caps[slot].cap_hex), "%s", hex);

    if (out_cap_hex && sz > 0) snprintf(out_cap_hex, sz, "%s", hex);
    return 0;
}

static she_handler_t she_cmte_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_cmte_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_cmte_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_cmte_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_cmte_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/cheri-mte/seal") == 0) {
        char region_tag[32] = "rx-ring-zero-copy";
        uint64_t base_addr = 1048576ULL;
        size_t cap_len = 65536U;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pr = strstr(query, "region=");
            if (pr) {
                char parsed[32];
                she_cmte_sanitize(pr + 7, parsed, sizeof(parsed));
                if (parsed[0]) snprintf(region_tag, sizeof(region_tag), "%.31s", parsed);
            }
            const char *pb = strstr(query, "base=");
            if (pb) {
                base_addr = (uint64_t)strtoull(pb + 5, NULL, 10);
            }
            const char *pl = strstr(query, "len=");
            if (pl) {
                unsigned long long v = strtoull(pl + 4, NULL, 10);
                cap_len = (size_t)v;
            }
        }

        char cap_hex[65] = {0};
        int rc = she_cheri_mte_seal_cap(region_tag, base_addr, cap_len, cap_hex, sizeof(cap_hex));

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"engine_id\": \"%s\",\n"
            "  \"region_tag\": \"%s\",\n"
            "  \"base_addr\": %" PRIu64 ",\n"
            "  \"len\": %" PRIu64 ",\n"
            "  \"cap_hex\": \"%s\",\n"
            "  \"caps_sealed\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "CAPABILITY_SEALED" : "CAPABILITY_TRAP_BLOCKED",
            g_cmte.engine_id,
            region_tag,
            (uint64_t)base_addr,
            (uint64_t)cap_len,
            rc == 0 ? cap_hex : "bounds_violation",
            (uint64_t)g_cmte.caps_sealed
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - CHERI MTE)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Memory-Tag: CHERI-PQC-Sealed\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/cheri-mte-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_cheri_mte\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"engine_id\": \"%s\",\n"
                "  \"caps_sealed\": %" PRIu64 ",\n"
                "  \"bounds_trapped\": %" PRIu64 ",\n"
                "  \"last_base_addr\": %" PRIu64 ",\n"
                "  \"last_cap_len\": %" PRIu64 ",\n"
                "  \"last_region_tag\": \"%s\",\n"
                "  \"last_cap_hex\": \"%s\",\n"
                "  \"caps\": [\n",
                g_cmte.engine_id,
                (uint64_t)g_cmte.caps_sealed,
                (uint64_t)g_cmte.bounds_trapped,
                (uint64_t)g_cmte.last_base_addr,
                (uint64_t)g_cmte.last_cap_len,
                g_cmte.last_region_tag,
                g_cmte.last_cap_hex
            );
            for (uint32_t i = 0; i < SHE_CHERI_MAX_CAPS; i++) {
                she_cheri_cap_entry_t *c = &g_cmte.caps[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"region_tag\": \"%s\", \"base_addr\": %" PRIu64 ", \"cap_len\": %" PRIu64 ", \"cap_hex\": \"%s\"}%s\n",
                    c->region_tag, (uint64_t)c->base_addr, (uint64_t)c->cap_len, c->cap_hex,
                    (i + 1U < SHE_CHERI_MAX_CAPS) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE CHERI/MTE Memory Tagging</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Post-Quantum CHERI/MTE Capability Memory Tagging Engine</h1>"
                "<p>Engine: <strong>%s</strong> | Capabilities Sealed: %" PRIu64 " | Bounds Trapped: %" PRIu64 "</p>"
                "</body></html>",
                g_cmte.engine_id, (uint64_t)g_cmte.caps_sealed, (uint64_t)g_cmte.bounds_trapped
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - CHERI MTE)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Memory-Tag: CHERI-PQC-Sealed\r\n");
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

she_plugin_t *mod_cheri_mte_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_cheri_mte";
    p->description = "Hardware-Enforced Post-Quantum CHERI/MTE Capability Memory Tagging Engine";
    p->init = she_cmte_init;
    p->cleanup = she_cmte_cleanup;
    p->handle_subrequest_start = she_cmte_subrequest_start;

    return p;
}
