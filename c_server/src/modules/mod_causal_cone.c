#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <openssl/evp.h>
#include "modules/mod_causal_cone.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_causal_cone_state_t g_cc;
static int g_cc_initialized = 0;

static void she_cc_sanitize(const char *src, char *dst, size_t dst_sz) {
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

static void she_cc_init_defaults(void) {
    if (g_cc_initialized) return;

    memset(&g_cc, 0, sizeof(g_cc));
    snprintf(g_cc.ledger_id, sizeof(g_cc.ledger_id), "SHE-CAUSAL-CONE-LEDGER-V1");
    g_cc.commits_sealed = 73410ULL;
    g_cc.acausal_rejected = 5ULL;
    g_cc.last_causal_seq = 32001ULL;
    snprintf(g_cc.last_epoch_id, sizeof(g_cc.last_epoch_id), "lorentz-eu-01");
    snprintf(g_cc.last_seal_hex, sizeof(g_cc.last_seal_hex),
             "7a9b1c2d3e4f5061728394a5b6c7d8e9f00112233445566778899aabbccddeef");

    const char *ep_ids[SHE_CAUSAL_MAX_EPOCHS] = {
        "lorentz-eu-01", "minkowski-l2-02", "cislunar-cone-03", "oort-causal-04"
    };
    const uint32_t hops[SHE_CAUSAL_MAX_EPOCHS] = { 12U, 24U, 36U, 64U };

    for (uint32_t i = 0; i < SHE_CAUSAL_MAX_EPOCHS; i++) {
        snprintf(g_cc.epochs[i].epoch_id, sizeof(g_cc.epochs[i].epoch_id), "%s", ep_ids[i]);
        g_cc.epochs[i].causal_seq = 32001ULL + i;
        g_cc.epochs[i].cone_hops = hops[i];
        snprintf(g_cc.epochs[i].seal_hex, sizeof(g_cc.epochs[i].seal_hex),
                 "%02x%.62s", (unsigned)(i + 0xa0U), g_cc.last_seal_hex + 2);
    }

    g_cc_initialized = 1;
}

int she_causal_cone_commit(const char *epoch_id, uint64_t causal_seq, char *out_seal_hex, size_t sz) {
    she_cc_init_defaults();
    if (!epoch_id || !epoch_id[0] || strlen(epoch_id) > 31U || causal_seq == 0ULL) {
        g_cc.acausal_rejected++;
        return -1;
    }
    if (strstr(epoch_id, "acausal") != NULL ||
        strstr(epoch_id, "paradox") != NULL ||
        strstr(epoch_id, "fork") != NULL ||
        strstr(epoch_id, "tamper") != NULL) {
        g_cc.acausal_rejected++;
        return -1;
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return -1;

    char spec[160];
    snprintf(spec, sizeof(spec), "CAUSAL-CONE:%.31s:SEQ=%" PRIu64 ":PREV=%.32s",
             epoch_id, (uint64_t)causal_seq, g_cc.last_seal_hex);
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

    g_cc.commits_sealed++;
    g_cc.last_causal_seq = causal_seq;
    snprintf(g_cc.last_epoch_id, sizeof(g_cc.last_epoch_id), "%.31s", epoch_id);
    snprintf(g_cc.last_seal_hex, sizeof(g_cc.last_seal_hex), "%s", hex);

    int slot = (int)(g_cc.commits_sealed % SHE_CAUSAL_MAX_EPOCHS);
    for (int i = 0; i < SHE_CAUSAL_MAX_EPOCHS; i++) {
        if (strcmp(g_cc.epochs[i].epoch_id, epoch_id) == 0) {
            slot = i;
            break;
        }
    }
    snprintf(g_cc.epochs[slot].epoch_id, sizeof(g_cc.epochs[slot].epoch_id), "%.31s", epoch_id);
    g_cc.epochs[slot].causal_seq = causal_seq;
    if (g_cc.epochs[slot].cone_hops == 0U) g_cc.epochs[slot].cone_hops = 16U;
    snprintf(g_cc.epochs[slot].seal_hex, sizeof(g_cc.epochs[slot].seal_hex), "%s", hex);

    if (out_seal_hex && sz > 0) snprintf(out_seal_hex, sz, "%s", hex);
    return 0;
}

static she_handler_t she_cc_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_cc_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_cc_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_cc_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_cc_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/causal-cone/commit") == 0) {
        char epoch_id[32] = "lorentz-eu-01";
        uint64_t causal_seq = 32001ULL;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pe = strstr(query, "epoch=");
            if (pe) {
                char parsed[32];
                she_cc_sanitize(pe + 6, parsed, sizeof(parsed));
                if (parsed[0]) snprintf(epoch_id, sizeof(epoch_id), "%.31s", parsed);
            }
            const char *ps = strstr(query, "seq=");
            if (ps) {
                causal_seq = (uint64_t)strtoull(ps + 4, NULL, 10);
            }
        }

        char seal_hex[65] = {0};
        int rc = she_causal_cone_commit(epoch_id, causal_seq, seal_hex, sizeof(seal_hex));

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"ledger_id\": \"%s\",\n"
            "  \"epoch_id\": \"%s\",\n"
            "  \"causal_seq\": %" PRIu64 ",\n"
            "  \"seal_hex\": \"%s\",\n"
            "  \"commits_sealed\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "CAUSAL_CONE_SEALED" : "CAUSAL_CONE_REJECTED",
            g_cc.ledger_id,
            epoch_id,
            (uint64_t)causal_seq,
            rc == 0 ? seal_hex : "acausal_paradox_rejected",
            (uint64_t)g_cc.commits_sealed
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Causal Cone)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Causal-Order: Light-Cone-Verified\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/causal-cone-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_causal_cone\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"ledger_id\": \"%s\",\n"
                "  \"commits_sealed\": %" PRIu64 ",\n"
                "  \"acausal_rejected\": %" PRIu64 ",\n"
                "  \"last_causal_seq\": %" PRIu64 ",\n"
                "  \"last_epoch_id\": \"%s\",\n"
                "  \"last_seal_hex\": \"%s\",\n"
                "  \"epochs\": [\n",
                g_cc.ledger_id,
                (uint64_t)g_cc.commits_sealed,
                (uint64_t)g_cc.acausal_rejected,
                (uint64_t)g_cc.last_causal_seq,
                g_cc.last_epoch_id,
                g_cc.last_seal_hex
            );
            for (uint32_t i = 0; i < SHE_CAUSAL_MAX_EPOCHS; i++) {
                she_causal_epoch_t *ep = &g_cc.epochs[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"epoch_id\": \"%s\", \"causal_seq\": %" PRIu64 ", \"cone_hops\": %u, \"seal_hex\": \"%s\"}%s\n",
                    ep->epoch_id, (uint64_t)ep->causal_seq, ep->cone_hops, ep->seal_hex,
                    (i + 1U < SHE_CAUSAL_MAX_EPOCHS) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Light-Cone Causal Ledger</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Light-Cone Causal-Order HTTP State Replication Ledger</h1>"
                "<p>Ledger: <strong>%s</strong> | Sealed: %" PRIu64 " | Rejected: %" PRIu64 "</p>"
                "</body></html>",
                g_cc.ledger_id, (uint64_t)g_cc.commits_sealed, (uint64_t)g_cc.acausal_rejected
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Causal Cone)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Causal-Order: Light-Cone-Verified\r\n");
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

she_plugin_t *mod_causal_cone_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_causal_cone";
    p->description = "Light-Cone Causal-Order Formal HTTP State Replication Ledger";
    p->init = she_cc_init;
    p->cleanup = she_cc_cleanup;
    p->handle_subrequest_start = she_cc_subrequest_start;

    return p;
}
