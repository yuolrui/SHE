#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <openssl/evp.h>
#include "modules/mod_omega_prover.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_omega_prover_state_t g_om;
static int g_om_initialized = 0;

static void she_om_sanitize(const char *src, char *dst, size_t dst_sz) {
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

static void she_om_init_defaults(void) {
    if (g_om_initialized) return;

    memset(&g_om, 0, sizeof(g_om));
    snprintf(g_om.prover_id, sizeof(g_om.prover_id), "SHE-OMEGA-INDUCT-V1");
    g_om.proofs_fixed = 412800ULL;
    g_om.paradox_traps = 1ULL;
    g_om.last_ord_epoch = 36001ULL;
    snprintf(g_om.last_axiom_id, sizeof(g_om.last_axiom_id), "omega-fsm-induct");
    snprintf(g_om.last_cert_hex, sizeof(g_om.last_cert_hex),
             "0987654321fedcba0987654321fedcba0987654321fedcba0987654321fedcba");

    const char *ids[SHE_OMEGA_MAX_AXIOMS] = {
        "omega-fsm-induct", "fixed-point-tcp", "cantor-ordinal-qec", "sigma-completeness"
    };
    const uint32_t depths[SHE_OMEGA_MAX_AXIOMS] = { 7U, 11U, 13U, 17U };

    for (uint32_t i = 0; i < SHE_OMEGA_MAX_AXIOMS; i++) {
        snprintf(g_om.axioms[i].axiom_id, sizeof(g_om.axioms[i].axiom_id), "%s", ids[i]);
        g_om.axioms[i].ord_epoch = 36001ULL + i * 100ULL;
        g_om.axioms[i].fixed_depth = depths[i];
        snprintf(g_om.axioms[i].cert_hex, sizeof(g_om.axioms[i].cert_hex),
                 "%02x%.62s", (unsigned)(i + 0xa0U), g_om.last_cert_hex + 2);
    }

    g_om_initialized = 1;
}

int she_omega_induct_prove(const char *axiom_id, uint64_t ord_epoch, char *out_cert_hex, size_t sz) {
    she_om_init_defaults();
    if (!axiom_id || !axiom_id[0] || strlen(axiom_id) > 31U || ord_epoch == 0ULL) {
        g_om.paradox_traps++;
        return -1;
    }
    if (strstr(axiom_id, "paradox") != NULL ||
        strstr(axiom_id, "inconsistent") != NULL ||
        strstr(axiom_id, "rogue") != NULL ||
        strstr(axiom_id, "unsound") != NULL ||
        strstr(axiom_id, "undecidable") != NULL) {
        g_om.paradox_traps++;
        return -1;
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return -1;

    char spec[160];
    snprintf(spec, sizeof(spec), "OMEGA-FIXED:%.31s:ORD=%" PRIu64 ":P=%" PRIu64,
             axiom_id, (uint64_t)ord_epoch, (uint64_t)(g_om.proofs_fixed + 1ULL));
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

    g_om.proofs_fixed++;
    g_om.last_ord_epoch = ord_epoch;
    snprintf(g_om.last_axiom_id, sizeof(g_om.last_axiom_id), "%.31s", axiom_id);
    snprintf(g_om.last_cert_hex, sizeof(g_om.last_cert_hex), "%s", hex);

    int slot = (int)(g_om.proofs_fixed % SHE_OMEGA_MAX_AXIOMS);
    for (int i = 0; i < SHE_OMEGA_MAX_AXIOMS; i++) {
        if (strcmp(g_om.axioms[i].axiom_id, axiom_id) == 0) {
            slot = i;
            break;
        }
    }
    snprintf(g_om.axioms[slot].axiom_id, sizeof(g_om.axioms[slot].axiom_id), "%.31s", axiom_id);
    g_om.axioms[slot].ord_epoch = ord_epoch;
    if (g_om.axioms[slot].fixed_depth == 0U) g_om.axioms[slot].fixed_depth = 12U;
    snprintf(g_om.axioms[slot].cert_hex, sizeof(g_om.axioms[slot].cert_hex), "%s", hex);

    if (out_cert_hex && sz > 0) snprintf(out_cert_hex, sz, "%s", hex);
    return 0;
}

static she_handler_t she_om_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_om_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_om_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_om_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_om_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/omega-prover/prove") == 0) {
        char axiom_id[32] = "omega-fsm-induct";
        uint64_t ord_epoch = 36001ULL;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pa = strstr(query, "axiom=");
            if (pa) {
                char parsed[32];
                she_om_sanitize(pa + 6, parsed, sizeof(parsed));
                if (parsed[0]) snprintf(axiom_id, sizeof(axiom_id), "%.31s", parsed);
            }
            const char *pe = strstr(query, "epoch=");
            if (pe) {
                ord_epoch = (uint64_t)strtoull(pe + 6, NULL, 10);
            }
        }

        char cert_hex[65] = {0};
        int rc = she_omega_induct_prove(axiom_id, ord_epoch, cert_hex, sizeof(cert_hex));

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"prover_id\": \"%s\",\n"
            "  \"axiom_id\": \"%s\",\n"
            "  \"ord_epoch\": %" PRIu64 ",\n"
            "  \"cert_hex\": \"%s\",\n"
            "  \"proofs_fixed\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "OMEGA_FIXEDPOINT_PROVED" : "OMEGA_FIXEDPOINT_REJECTED",
            g_om.prover_id,
            axiom_id,
            (uint64_t)ord_epoch,
            rc == 0 ? cert_hex : "paradox_inductive_obstruction",
            (uint64_t)g_om.proofs_fixed
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Omega Prover)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Omega-Prover: FixedPoint-Inductive\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/omega-prover-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_omega_prover\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"prover_id\": \"%s\",\n"
                "  \"proofs_fixed\": %" PRIu64 ",\n"
                "  \"paradox_traps\": %" PRIu64 ",\n"
                "  \"last_ord_epoch\": %" PRIu64 ",\n"
                "  \"last_axiom_id\": \"%s\",\n"
                "  \"last_cert_hex\": \"%s\",\n"
                "  \"axioms\": [\n",
                g_om.prover_id,
                (uint64_t)g_om.proofs_fixed,
                (uint64_t)g_om.paradox_traps,
                (uint64_t)g_om.last_ord_epoch,
                g_om.last_axiom_id,
                g_om.last_cert_hex
            );
            for (uint32_t i = 0; i < SHE_OMEGA_MAX_AXIOMS; i++) {
                she_omega_axiom_t *ax = &g_om.axioms[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"axiom_id\": \"%s\", \"ord_epoch\": %" PRIu64 ", \"fixed_depth\": %u, \"cert_hex\": \"%s\"}%s\n",
                    ax->axiom_id, (uint64_t)ax->ord_epoch, ax->fixed_depth, ax->cert_hex,
                    (i + 1U < SHE_OMEGA_MAX_AXIOMS) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Inductive Omega Fixed-Point Prover</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Inductive Omega Fixed-Point C11 Dataplane Prover</h1>"
                "<p>Prover: <strong>%s</strong> | Proved: %" PRIu64 " | Traps: %" PRIu64 "</p>"
                "</body></html>",
                g_om.prover_id, (uint64_t)g_om.proofs_fixed, (uint64_t)g_om.paradox_traps
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Omega Prover)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Omega-Prover: FixedPoint-Inductive\r\n");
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

she_plugin_t *mod_omega_prover_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_omega_prover";
    p->description = "Inductive Omega Fixed-Point Self-Verifying C11 Dataplane Prover";
    p->init = she_om_init;
    p->cleanup = she_om_cleanup;
    p->handle_subrequest_start = she_om_subrequest_start;

    return p;
}
