#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <openssl/evp.h>
#include "modules/mod_anyon_braid.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_anyon_braid_state_t g_ab;
static int g_ab_initialized = 0;

static void she_ab_sanitize(const char *src, char *dst, size_t dst_sz) {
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

static void she_ab_init_defaults(void) {
    if (g_ab_initialized) return;

    memset(&g_ab, 0, sizeof(g_ab));
    snprintf(g_ab.braider_id, sizeof(g_ab.braider_id), "SHE-ANYON-BRAID-V1");
    g_ab.braids_sealed = 514800ULL;
    g_ab.decoherence_traps = 3ULL;
    g_ab.last_charge = 8U;
    snprintf(g_ab.last_braid_id, sizeof(g_ab.last_braid_id), "fib-tau-lattice-01");
    snprintf(g_ab.last_unitary_hex, sizeof(g_ab.last_unitary_hex),
             "8e4c2a1b9d7f305162738495a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7f");

    const char *ids[SHE_ANYON_MAX_BRAIDS] = {
        "fib-tau-lattice-01", "ising-majorana-02", "toric-su2-k3-03", "nonabelian-edge-04"
    };
    const uint32_t charges[SHE_ANYON_MAX_BRAIDS] = { 8U, 12U, 6U, 16U };
    const uint32_t depths[SHE_ANYON_MAX_BRAIDS] = { 64U, 96U, 48U, 128U };

    for (uint32_t i = 0; i < SHE_ANYON_MAX_BRAIDS; i++) {
        snprintf(g_ab.braids[i].braid_id, sizeof(g_ab.braids[i].braid_id), "%s", ids[i]);
        g_ab.braids[i].topological_charge = charges[i];
        g_ab.braids[i].braid_depth = depths[i];
        snprintf(g_ab.braids[i].unitary_hex, sizeof(g_ab.braids[i].unitary_hex),
                 "%02x%.62s", (unsigned)(i + 0xb0U), g_ab.last_unitary_hex + 2);
    }

    g_ab_initialized = 1;
}

int she_anyon_braid_seal(const char *braid_id, uint32_t topological_charge, char *out_unitary_hex, size_t sz) {
    she_ab_init_defaults();
    if (!braid_id || !braid_id[0] || strlen(braid_id) > 31U ||
        topological_charge == 0U || topological_charge > 24U) {
        g_ab.decoherence_traps++;
        return -1;
    }
    if (strstr(braid_id, "decohere") != NULL ||
        strstr(braid_id, "tamper") != NULL ||
        strstr(braid_id, "rogue") != NULL ||
        strstr(braid_id, "unstable") != NULL) {
        g_ab.decoherence_traps++;
        return -1;
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return -1;

    char spec[160];
    snprintf(spec, sizeof(spec), "ANYON-FIB:%.31s:Q=%u:SEQ=%" PRIu64,
             braid_id, topological_charge, (uint64_t)(g_ab.braids_sealed + 1ULL));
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

    g_ab.braids_sealed++;
    g_ab.last_charge = topological_charge;
    snprintf(g_ab.last_braid_id, sizeof(g_ab.last_braid_id), "%.31s", braid_id);
    snprintf(g_ab.last_unitary_hex, sizeof(g_ab.last_unitary_hex), "%s", hex);

    int slot = (int)(g_ab.braids_sealed % SHE_ANYON_MAX_BRAIDS);
    for (int i = 0; i < SHE_ANYON_MAX_BRAIDS; i++) {
        if (strcmp(g_ab.braids[i].braid_id, braid_id) == 0) {
            slot = i;
            break;
        }
    }
    snprintf(g_ab.braids[slot].braid_id, sizeof(g_ab.braids[slot].braid_id), "%.31s", braid_id);
    g_ab.braids[slot].topological_charge = topological_charge;
    if (g_ab.braids[slot].braid_depth == 0U) g_ab.braids[slot].braid_depth = topological_charge * 8U;
    snprintf(g_ab.braids[slot].unitary_hex, sizeof(g_ab.braids[slot].unitary_hex), "%s", hex);

    if (out_unitary_hex && sz > 0) snprintf(out_unitary_hex, sz, "%s", hex);
    return 0;
}

static she_handler_t she_ab_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_ab_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_ab_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_ab_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_ab_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/anyon-braid/seal") == 0) {
        char braid_id[32] = "fib-tau-lattice-01";
        uint32_t charge = 8U;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pb = strstr(query, "braid=");
            if (pb) {
                char parsed[32];
                she_ab_sanitize(pb + 6, parsed, sizeof(parsed));
                if (parsed[0]) snprintf(braid_id, sizeof(braid_id), "%.31s", parsed);
            }
            const char *pc = strstr(query, "charge=");
            if (pc) {
                unsigned long v = strtoul(pc + 7, NULL, 10);
                if (v <= 0xFFFFFFFFUL) charge = (uint32_t)v;
            }
        }

        char unitary_hex[65] = {0};
        int rc = she_anyon_braid_seal(braid_id, charge, unitary_hex, sizeof(unitary_hex));

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"braider_id\": \"%s\",\n"
            "  \"braid_id\": \"%s\",\n"
            "  \"topological_charge\": %u,\n"
            "  \"unitary_hex\": \"%s\",\n"
            "  \"braids_sealed\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "ANYON_BRAID_SEALED" : "ANYON_BRAID_REJECTED",
            g_ab.braider_id,
            braid_id,
            charge,
            rc == 0 ? unitary_hex : "decoherence_braid_rejected",
            (uint64_t)g_ab.braids_sealed
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Anyon Braid)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Topological-Braid: Fibonacci-Anyon\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/anyon-braid-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_anyon_braid\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"braider_id\": \"%s\",\n"
                "  \"braids_sealed\": %" PRIu64 ",\n"
                "  \"decoherence_traps\": %" PRIu64 ",\n"
                "  \"last_charge\": %u,\n"
                "  \"last_braid_id\": \"%s\",\n"
                "  \"last_unitary_hex\": \"%s\",\n"
                "  \"braids\": [\n",
                g_ab.braider_id,
                (uint64_t)g_ab.braids_sealed,
                (uint64_t)g_ab.decoherence_traps,
                g_ab.last_charge,
                g_ab.last_braid_id,
                g_ab.last_unitary_hex
            );
            for (uint32_t i = 0; i < SHE_ANYON_MAX_BRAIDS; i++) {
                she_anyon_lattice_t *br = &g_ab.braids[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"braid_id\": \"%s\", \"topological_charge\": %u, \"braid_depth\": %u, \"unitary_hex\": \"%s\"}%s\n",
                    br->braid_id, br->topological_charge, br->braid_depth, br->unitary_hex,
                    (i + 1U < SHE_ANYON_MAX_BRAIDS) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Topological Anyon Braiding</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Fibonacci Anyon Topological Braiding Router</h1>"
                "<p>Braider: <strong>%s</strong> | Sealed: %" PRIu64 " | Trapped: %" PRIu64 "</p>"
                "</body></html>",
                g_ab.braider_id, (uint64_t)g_ab.braids_sealed, (uint64_t)g_ab.decoherence_traps
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Anyon Braid)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Topological-Braid: Fibonacci-Anyon\r\n");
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

she_plugin_t *mod_anyon_braid_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_anyon_braid";
    p->description = "Non-Abelian Fibonacci Anyon Topological Braiding Cryptographic Handoff Router";
    p->init = she_ab_init;
    p->cleanup = she_ab_cleanup;
    p->handle_subrequest_start = she_ab_subrequest_start;

    return p;
}
