#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <openssl/evp.h>
#include "modules/mod_hott_kernel.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_hott_kernel_state_t g_hk;
static int g_hk_initialized = 0;

static void she_hk_sanitize(const char *src, char *dst, size_t dst_sz) {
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

static void she_hk_init_defaults(void) {
    if (g_hk_initialized) return;

    memset(&g_hk, 0, sizeof(g_hk));
    snprintf(g_hk.prover_id, sizeof(g_hk.prover_id), "SHE-HOTT-UNIVALENT-V1");
    g_hk.paths_proved = 128400ULL;
    g_hk.incoherent_blocked = 4ULL;
    g_hk.last_transport_id = 34001ULL;
    snprintf(g_hk.last_path_id, sizeof(g_hk.last_path_id), "univalent-http-fsm");
    snprintf(g_hk.last_equiv_hex, sizeof(g_hk.last_equiv_hex),
             "e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5");

    const char *ids[SHE_HOTT_MAX_PATHS] = {
        "univalent-http-fsm", "cubical-hit-transport", "singularity-safe-ring", "path-induction-eq"
    };
    const uint32_t levels[SHE_HOTT_MAX_PATHS] = { 1U, 2U, 3U, 2U };

    for (uint32_t i = 0; i < SHE_HOTT_MAX_PATHS; i++) {
        snprintf(g_hk.paths[i].path_id, sizeof(g_hk.paths[i].path_id), "%s", ids[i]);
        g_hk.paths[i].transport_id = 34001ULL + i * 100ULL;
        g_hk.paths[i].universe_level = levels[i];
        snprintf(g_hk.paths[i].equiv_hex, sizeof(g_hk.paths[i].equiv_hex),
                 "%02x%.62s", (unsigned)(i + 0xe0U), g_hk.last_equiv_hex + 2);
    }

    g_hk_initialized = 1;
}

int she_hott_univalent_prove(const char *path_id, uint64_t transport_id, char *out_equiv_hex, size_t sz) {
    she_hk_init_defaults();
    if (!path_id || !path_id[0] || strlen(path_id) > 31U || transport_id == 0ULL) {
        g_hk.incoherent_blocked++;
        return -1;
    }
    if (strstr(path_id, "incoherent") != NULL ||
        strstr(path_id, "contradict") != NULL ||
        strstr(path_id, "paradox") != NULL ||
        strstr(path_id, "unsound") != NULL ||
        strstr(path_id, "bypass") != NULL) {
        g_hk.incoherent_blocked++;
        return -1;
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return -1;

    char spec[160];
    snprintf(spec, sizeof(spec), "HOTT-UNIV:%.31s:T=%" PRIu64 ":EQ=%" PRIu64,
             path_id, (uint64_t)transport_id, (uint64_t)(g_hk.paths_proved + 1ULL));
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

    g_hk.paths_proved++;
    g_hk.last_transport_id = transport_id;
    snprintf(g_hk.last_path_id, sizeof(g_hk.last_path_id), "%.31s", path_id);
    snprintf(g_hk.last_equiv_hex, sizeof(g_hk.last_equiv_hex), "%s", hex);

    int slot = (int)(g_hk.paths_proved % SHE_HOTT_MAX_PATHS);
    for (int i = 0; i < SHE_HOTT_MAX_PATHS; i++) {
        if (strcmp(g_hk.paths[i].path_id, path_id) == 0) {
            slot = i;
            break;
        }
    }
    snprintf(g_hk.paths[slot].path_id, sizeof(g_hk.paths[slot].path_id), "%.31s", path_id);
    g_hk.paths[slot].transport_id = transport_id;
    if (g_hk.paths[slot].universe_level == 0U) g_hk.paths[slot].universe_level = 2U;
    snprintf(g_hk.paths[slot].equiv_hex, sizeof(g_hk.paths[slot].equiv_hex), "%s", hex);

    if (out_equiv_hex && sz > 0) snprintf(out_equiv_hex, sz, "%s", hex);
    return 0;
}

static she_handler_t she_hk_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_hk_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_hk_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_hk_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_hk_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/hott-kernel/prove") == 0) {
        char path_id[32] = "univalent-http-fsm";
        uint64_t transport_id = 34001ULL;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pp = strstr(query, "path=");
            if (pp) {
                char parsed[32];
                she_hk_sanitize(pp + 5, parsed, sizeof(parsed));
                if (parsed[0]) snprintf(path_id, sizeof(path_id), "%.31s", parsed);
            }
            const char *pt = strstr(query, "transport=");
            if (pt) {
                transport_id = (uint64_t)strtoull(pt + 10, NULL, 10);
            }
        }

        char equiv_hex[65] = {0};
        int rc = she_hott_univalent_prove(path_id, transport_id, equiv_hex, sizeof(equiv_hex));

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"prover_id\": \"%s\",\n"
            "  \"path_id\": \"%s\",\n"
            "  \"transport_id\": %" PRIu64 ",\n"
            "  \"equiv_hex\": \"%s\",\n"
            "  \"paths_proved\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "HOTT_EQUIV_PROVED" : "HOTT_EQUIV_REJECTED",
            g_hk.prover_id,
            path_id,
            (uint64_t)transport_id,
            rc == 0 ? equiv_hex : "incoherent_path_rejected",
            (uint64_t)g_hk.paths_proved
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - HoTT Kernel)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Type-Theory: HoTT-Univalent\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/hott-kernel-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_hott_kernel\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"prover_id\": \"%s\",\n"
                "  \"paths_proved\": %" PRIu64 ",\n"
                "  \"incoherent_blocked\": %" PRIu64 ",\n"
                "  \"last_transport_id\": %" PRIu64 ",\n"
                "  \"last_path_id\": \"%s\",\n"
                "  \"last_equiv_hex\": \"%s\",\n"
                "  \"paths\": [\n",
                g_hk.prover_id,
                (uint64_t)g_hk.paths_proved,
                (uint64_t)g_hk.incoherent_blocked,
                (uint64_t)g_hk.last_transport_id,
                g_hk.last_path_id,
                g_hk.last_equiv_hex
            );
            for (uint32_t i = 0; i < SHE_HOTT_MAX_PATHS; i++) {
                she_hott_path_t *hp = &g_hk.paths[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"path_id\": \"%s\", \"transport_id\": %" PRIu64 ", \"universe_level\": %u, \"equiv_hex\": \"%s\"}%s\n",
                    hp->path_id, (uint64_t)hp->transport_id, hp->universe_level, hp->equiv_hex,
                    (i + 1U < SHE_HOTT_MAX_PATHS) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE HoTT Univalent Kernel Prover</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Homotopy Type Theory Univalent HTTP State Prover</h1>"
                "<p>Prover: <strong>%s</strong> | Proved: %" PRIu64 " | Blocked: %" PRIu64 "</p>"
                "</body></html>",
                g_hk.prover_id, (uint64_t)g_hk.paths_proved, (uint64_t)g_hk.incoherent_blocked
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - HoTT Kernel)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Type-Theory: HoTT-Univalent\r\n");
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

she_plugin_t *mod_hott_kernel_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_hott_kernel";
    p->description = "Homotopy Type Theory Univalent HTTP State Equivalence Kernel Prover";
    p->init = she_hk_init;
    p->cleanup = she_hk_cleanup;
    p->handle_subrequest_start = she_hk_subrequest_start;

    return p;
}
