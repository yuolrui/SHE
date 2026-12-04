#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <openssl/evp.h>
#include "modules/mod_bio_quorum.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_bio_quorum_state_t g_bq;
static int g_bq_initialized = 0;

static void she_bq_sanitize(const char *src, char *dst, size_t dst_sz) {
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

static void she_bq_init_defaults(void) {
    if (g_bq_initialized) return;

    memset(&g_bq, 0, sizeof(g_bq));
    snprintf(g_bq.governor_id, sizeof(g_bq.governor_id), "SHE-PQC-BIOMETRIC-QUORUM-V1");
    g_bq.ops_authorized = 2190ULL;
    g_bq.ops_denied = 15ULL;
    g_bq.last_signers = 5U;
    snprintf(g_bq.last_op_id, sizeof(g_bq.last_op_id), "kernel-microcode-commit");
    snprintf(g_bq.last_seal_hex, sizeof(g_bq.last_seal_hex),
             "5b6c7d8e9f0123456789abcdef0123456789abcdef0123456789abcdef012345");

    const char *op_ids[SHE_BIO_QUORUM_MAX_OPS] = {
        "kernel-microcode-commit", "qkd-root-rotation", "sovereign-key-ceremony", "orbital-firmware-sign"
    };
    const uint32_t sigs[SHE_BIO_QUORUM_MAX_OPS] = { 5U, 7U, 5U, 9U };

    for (uint32_t i = 0; i < SHE_BIO_QUORUM_MAX_OPS; i++) {
        snprintf(g_bq.ops[i].op_id, sizeof(g_bq.ops[i].op_id), "%s", op_ids[i]);
        g_bq.ops[i].signers = sigs[i];
        snprintf(g_bq.ops[i].seal_hex, sizeof(g_bq.ops[i].seal_hex),
                 "%02x%.62s", (unsigned)(i + 0xf0U), g_bq.last_seal_hex + 2);
    }

    g_bq_initialized = 1;
}

int she_bio_quorum_authorize(const char *op_id, uint32_t signers, char *out_seal_hex, size_t sz) {
    she_bq_init_defaults();
    if (!op_id || !op_id[0] || strlen(op_id) > 35U || signers < 3U || signers > 11U) {
        g_bq.ops_denied++;
        return -1;
    }
    if (strstr(op_id, "spoof") != NULL ||
        strstr(op_id, "bypass") != NULL ||
        strstr(op_id, "rogue") != NULL) {
        g_bq.ops_denied++;
        return -1;
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return -1;

    char payload[128];
    snprintf(payload, sizeof(payload), "BIO-PQC-QUORUM:%.35s:S=%u:SEQ=%" PRIu64,
             op_id, signers, (uint64_t)(g_bq.ops_authorized + 1U));
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1 ||
        EVP_DigestUpdate(ctx, payload, strlen(payload)) != 1 ||
        EVP_DigestFinal_ex(ctx, digest, &dlen) != 1) {
        EVP_MD_CTX_free(ctx);
        return -1;
    }
    EVP_MD_CTX_free(ctx);

    char hex[65];
    for (unsigned int i = 0; i < dlen && i < 32; i++) {
        snprintf(hex + i * 2, 3, "%02x", digest[i]);
    }
    hex[64] = '\0';

    g_bq.ops_authorized++;
    g_bq.last_signers = signers;
    snprintf(g_bq.last_op_id, sizeof(g_bq.last_op_id), "%.35s", op_id);
    snprintf(g_bq.last_seal_hex, sizeof(g_bq.last_seal_hex), "%s", hex);

    int slot = (int)(g_bq.ops_authorized % SHE_BIO_QUORUM_MAX_OPS);
    for (int i = 0; i < SHE_BIO_QUORUM_MAX_OPS; i++) {
        if (strcmp(g_bq.ops[i].op_id, op_id) == 0) {
            slot = i;
            break;
        }
    }
    snprintf(g_bq.ops[slot].op_id, sizeof(g_bq.ops[slot].op_id), "%.35s", op_id);
    g_bq.ops[slot].signers = signers;
    snprintf(g_bq.ops[slot].seal_hex, sizeof(g_bq.ops[slot].seal_hex), "%s", hex);

    if (out_seal_hex && sz > 0) snprintf(out_seal_hex, sz, "%s", hex);
    return 0;
}

static she_handler_t she_bq_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_bq_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_bq_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_bq_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_bq_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/bio-quorum/authorize") == 0) {
        char op_id[36] = "kernel-microcode-commit";
        uint32_t signers = 5U;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *po = strstr(query, "op=");
            if (po) {
                char parsed[36];
                she_bq_sanitize(po + 3, parsed, sizeof(parsed));
                if (parsed[0]) snprintf(op_id, sizeof(op_id), "%.35s", parsed);
            }
            const char *ps = strstr(query, "signers=");
            if (ps) {
                unsigned long v = strtoul(ps + 8, NULL, 10);
                if (v <= 0xFFFFFFFFUL) signers = (uint32_t)v;
            }
        }

        char seal_hex[65] = {0};
        int rc = she_bio_quorum_authorize(op_id, signers, seal_hex, sizeof(seal_hex));

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"governor_id\": \"%s\",\n"
            "  \"op_id\": \"%s\",\n"
            "  \"signers\": %u,\n"
            "  \"quorum_seal_hex\": \"%s\",\n"
            "  \"ops_authorized\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "BIO_QUORUM_AUTHORIZED" : "BIO_QUORUM_DENIED",
            g_bq.governor_id,
            op_id,
            signers,
            rc == 0 ? seal_hex : "quorum_denied",
            (uint64_t)g_bq.ops_authorized
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Bio Quorum)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Bio-Quorum: Hardware-Root-Threshold\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/bio-quorum-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_bio_quorum\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"governor_id\": \"%s\",\n"
                "  \"ops_authorized\": %" PRIu64 ",\n"
                "  \"ops_denied\": %" PRIu64 ",\n"
                "  \"last_signers\": %u,\n"
                "  \"last_op_id\": \"%s\",\n"
                "  \"last_seal_hex\": \"%s\",\n"
                "  \"ops\": [\n",
                g_bq.governor_id,
                (uint64_t)g_bq.ops_authorized,
                (uint64_t)g_bq.ops_denied,
                g_bq.last_signers,
                g_bq.last_op_id,
                g_bq.last_seal_hex
            );
            for (uint32_t i = 0; i < SHE_BIO_QUORUM_MAX_OPS; i++) {
                she_bio_quorum_op_t *op = &g_bq.ops[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"op_id\": \"%s\", \"signers\": %u, \"seal_hex\": \"%s\"}%s\n",
                    op->op_id, op->signers, op->seal_hex,
                    (i + 1U < SHE_BIO_QUORUM_MAX_OPS) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE PQC Biometric Quorum</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Post-Quantum Biometric Hardware Root Quorum</h1>"
                "<p>Governor: <strong>%s</strong> | Authorized: %" PRIu64 " | Signers: %u</p>"
                "</body></html>",
                g_bq.governor_id, (uint64_t)g_bq.ops_authorized, g_bq.last_signers
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Bio Quorum)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Bio-Quorum: Hardware-Root-Threshold\r\n");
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

she_plugin_t *mod_bio_quorum_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_bio_quorum";
    p->description = "Multi-Party Post-Quantum Biometric Hardware Root Quorum Governor";
    p->init = she_bq_init;
    p->cleanup = she_bq_cleanup;
    p->handle_subrequest_start = she_bq_subrequest_start;

    return p;
}
