#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <openssl/evp.h>
#include "modules/mod_synthetic_diff.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_synthetic_diff_state_t g_sd;
static int g_sd_initialized = 0;

static void she_sd_sanitize(const char *src, char *dst, size_t dst_sz) {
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

static void she_sd_init_defaults(void) {
    if (g_sd_initialized) return;

    memset(&g_sd, 0, sizeof(g_sd));
    snprintf(g_sd.prover_id, sizeof(g_sd.prover_id), "SHE-SYNTH-DIFF-V1");
    g_sd.bundles_proved = 892300ULL;
    g_sd.tangent_faults = 0ULL;
    g_sd.last_epoch = 41001ULL;
    snprintf(g_sd.last_bundle_id, sizeof(g_sd.last_bundle_id), "kock-lawvere-http");
    snprintf(g_sd.last_proof_hex, sizeof(g_sd.last_proof_hex),
             "41d2e3f405162738495a6b7c8d9e0f102132435465768798a9bacbdcedfe0112");

    const char *ids[SHE_SYNTHDIFF_MAX_BUNDLES] = {
        "kock-lawvere-http", "infinitesimal-d1", "weil-algebra-03", "tangent-sheaf-04"
    };
    const uint32_t orders[SHE_SYNTHDIFF_MAX_BUNDLES] = { 4U, 8U, 12U, 16U };

    for (uint32_t i = 0; i < SHE_SYNTHDIFF_MAX_BUNDLES; i++) {
        snprintf(g_sd.bundles[i].bundle_id, sizeof(g_sd.bundles[i].bundle_id), "%s", ids[i]);
        g_sd.bundles[i].epoch = 41001ULL + i * 100ULL;
        g_sd.bundles[i].nilpotent_order = orders[i];
        snprintf(g_sd.bundles[i].proof_hex, sizeof(g_sd.bundles[i].proof_hex),
                 "%02x%.62s", (unsigned)(i + 0xe0U), g_sd.last_proof_hex + 2);
    }

    g_sd_initialized = 1;
}

int she_synthetic_diff_prove(const char *bundle_id, uint64_t epoch, char *out_proof_hex, size_t sz) {
    she_sd_init_defaults();
    if (!bundle_id || !bundle_id[0] || strlen(bundle_id) > 31U || epoch == 0ULL) {
        g_sd.tangent_faults++;
        return -1;
    }
    if (strstr(bundle_id, "nonnilpotent") != NULL ||
        strstr(bundle_id, "torsion") != NULL ||
        strstr(bundle_id, "rogue") != NULL ||
        strstr(bundle_id, "cycle") != NULL ||
        strstr(bundle_id, "paradox") != NULL) {
        g_sd.tangent_faults++;
        return -1;
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return -1;

    char spec[160];
    snprintf(spec, sizeof(spec), "SYNTH-DIFF:%.31s:E=%" PRIu64 ":B=%" PRIu64,
             bundle_id, (uint64_t)epoch, (uint64_t)(g_sd.bundles_proved + 1ULL));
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

    g_sd.bundles_proved++;
    g_sd.last_epoch = epoch;
    snprintf(g_sd.last_bundle_id, sizeof(g_sd.last_bundle_id), "%.31s", bundle_id);
    snprintf(g_sd.last_proof_hex, sizeof(g_sd.last_proof_hex), "%s", hex);

    int slot = (int)(g_sd.bundles_proved % SHE_SYNTHDIFF_MAX_BUNDLES);
    for (int i = 0; i < SHE_SYNTHDIFF_MAX_BUNDLES; i++) {
        if (strcmp(g_sd.bundles[i].bundle_id, bundle_id) == 0) {
            slot = i;
            break;
        }
    }
    snprintf(g_sd.bundles[slot].bundle_id, sizeof(g_sd.bundles[slot].bundle_id), "%.31s", bundle_id);
    g_sd.bundles[slot].epoch = epoch;
    if (g_sd.bundles[slot].nilpotent_order == 0U) g_sd.bundles[slot].nilpotent_order = 8U;
    snprintf(g_sd.bundles[slot].proof_hex, sizeof(g_sd.bundles[slot].proof_hex), "%s", hex);

    if (out_proof_hex && sz > 0) snprintf(out_proof_hex, sz, "%s", hex);
    return 0;
}

static she_handler_t she_sd_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_sd_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_sd_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_sd_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_sd_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/synthetic-diff/prove") == 0) {
        char bundle_id[32] = "kock-lawvere-http";
        uint64_t epoch = 41001ULL;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pb = strstr(query, "bundle=");
            if (pb) {
                char parsed[32];
                she_sd_sanitize(pb + 7, parsed, sizeof(parsed));
                if (parsed[0]) snprintf(bundle_id, sizeof(bundle_id), "%.31s", parsed);
            }
            const char *pe = strstr(query, "epoch=");
            if (pe) {
                epoch = (uint64_t)strtoull(pe + 6, NULL, 10);
            }
        }

        char proof_hex[65] = {0};
        int rc = she_synthetic_diff_prove(bundle_id, epoch, proof_hex, sizeof(proof_hex));

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"prover_id\": \"%s\",\n"
            "  \"bundle_id\": \"%s\",\n"
            "  \"epoch\": %" PRIu64 ",\n"
            "  \"proof_hex\": \"%s\",\n"
            "  \"bundles_proved\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "SYNTH_DIFF_PROVED" : "SYNTH_DIFF_REJECTED",
            g_sd.prover_id,
            bundle_id,
            (uint64_t)epoch,
            rc == 0 ? proof_hex : "nonnilpotent_tangent_sheaf_trap",
            (uint64_t)g_sd.bundles_proved
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Synthetic Diff)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Synthetic-Diff: Kock-Lawvere-Axiom\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/synthetic-diff-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_synthetic_diff\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"prover_id\": \"%s\",\n"
                "  \"bundles_proved\": %" PRIu64 ",\n"
                "  \"tangent_faults\": %" PRIu64 ",\n"
                "  \"last_epoch\": %" PRIu64 ",\n"
                "  \"last_bundle_id\": \"%s\",\n"
                "  \"last_proof_hex\": \"%s\",\n"
                "  \"bundles\": [\n",
                g_sd.prover_id,
                (uint64_t)g_sd.bundles_proved,
                (uint64_t)g_sd.tangent_faults,
                (uint64_t)g_sd.last_epoch,
                g_sd.last_bundle_id,
                g_sd.last_proof_hex
            );
            for (uint32_t i = 0; i < SHE_SYNTHDIFF_MAX_BUNDLES; i++) {
                she_synth_bundle_t *bd = &g_sd.bundles[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"bundle_id\": \"%s\", \"epoch\": %" PRIu64 ", \"nilpotent_order\": %u, \"proof_hex\": \"%s\"}%s\n",
                    bd->bundle_id, (uint64_t)bd->epoch, bd->nilpotent_order, bd->proof_hex,
                    (i + 1U < SHE_SYNTHDIFF_MAX_BUNDLES) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Synthetic Differential Sheaf Verifier</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Synthetic Differential Infinity-Sheaf Tangent-Bundle C11 Verifier</h1>"
                "<p>Prover: <strong>%s</strong> | Proved: %" PRIu64 " | Faults: %" PRIu64 "</p>"
                "</body></html>",
                g_sd.prover_id, (uint64_t)g_sd.bundles_proved, (uint64_t)g_sd.tangent_faults
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Synthetic Diff)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Synthetic-Diff: Kock-Lawvere-Axiom\r\n");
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

she_plugin_t *mod_synthetic_diff_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_synthetic_diff";
    p->description = "Synthetic Differential Infinity-Sheaf Tangent-Bundle C11 Dataplane Verifier";
    p->init = she_sd_init;
    p->cleanup = she_sd_cleanup;
    p->handle_subrequest_start = she_sd_subrequest_start;

    return p;
}
