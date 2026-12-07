#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <openssl/evp.h>
#include "modules/mod_topos_ledger.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_topos_ledger_state_t g_tl;
static int g_tl_initialized = 0;

static void she_tl_sanitize(const char *src, char *dst, size_t dst_sz) {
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

static void she_tl_init_defaults(void) {
    if (g_tl_initialized) return;

    memset(&g_tl, 0, sizeof(g_tl));
    snprintf(g_tl.consensus_id, sizeof(g_tl.consensus_id), "SHE-TOPOS-SHEAF-V1");
    g_tl.sheaves_glued = 349100ULL;
    g_tl.obstruction_traps = 2ULL;
    g_tl.last_epoch = 35001ULL;
    snprintf(g_tl.last_site_id, sizeof(g_tl.last_site_id), "grothendieck-eu-01");
    snprintf(g_tl.last_digest_hex, sizeof(g_tl.last_digest_hex),
             "f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706");

    const char *ids[SHE_TOPOS_MAX_SITES] = {
        "grothendieck-eu-01", "etale-site-02", "zariski-mesh-03", "sheaf-horizon-04"
    };
    const uint32_t sections[SHE_TOPOS_MAX_SITES] = { 12U, 16U, 24U, 32U };

    for (uint32_t i = 0; i < SHE_TOPOS_MAX_SITES; i++) {
        snprintf(g_tl.sites[i].site_id, sizeof(g_tl.sites[i].site_id), "%s", ids[i]);
        g_tl.sites[i].cohomology_epoch = 35001ULL + i * 100ULL;
        g_tl.sites[i].sheaf_sections = sections[i];
        snprintf(g_tl.sites[i].digest_hex, sizeof(g_tl.sites[i].digest_hex),
                 "%02x%.62s", (unsigned)(i + 0xf0U), g_tl.last_digest_hex + 2);
    }

    g_tl_initialized = 1;
}

int she_topos_sheaf_glue(const char *site_id, uint64_t cohomology_epoch, char *out_digest_hex, size_t sz) {
    she_tl_init_defaults();
    if (!site_id || !site_id[0] || strlen(site_id) > 31U || cohomology_epoch == 0ULL) {
        g_tl.obstruction_traps++;
        return -1;
    }
    if (strstr(site_id, "inconsistent") != NULL ||
        strstr(site_id, "fracture") != NULL ||
        strstr(site_id, "rogue") != NULL ||
        strstr(site_id, "unverified") != NULL ||
        strstr(site_id, "split") != NULL) {
        g_tl.obstruction_traps++;
        return -1;
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return -1;

    char spec[160];
    snprintf(spec, sizeof(spec), "TOPOS-SHEAF:%.31s:E=%" PRIu64 ":C=%" PRIu64,
             site_id, (uint64_t)cohomology_epoch, (uint64_t)(g_tl.sheaves_glued + 1ULL));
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

    g_tl.sheaves_glued++;
    g_tl.last_epoch = cohomology_epoch;
    snprintf(g_tl.last_site_id, sizeof(g_tl.last_site_id), "%.31s", site_id);
    snprintf(g_tl.last_digest_hex, sizeof(g_tl.last_digest_hex), "%s", hex);

    int slot = (int)(g_tl.sheaves_glued % SHE_TOPOS_MAX_SITES);
    for (int i = 0; i < SHE_TOPOS_MAX_SITES; i++) {
        if (strcmp(g_tl.sites[i].site_id, site_id) == 0) {
            slot = i;
            break;
        }
    }
    snprintf(g_tl.sites[slot].site_id, sizeof(g_tl.sites[slot].site_id), "%.31s", site_id);
    g_tl.sites[slot].cohomology_epoch = cohomology_epoch;
    if (g_tl.sites[slot].sheaf_sections == 0U) g_tl.sites[slot].sheaf_sections = 16U;
    snprintf(g_tl.sites[slot].digest_hex, sizeof(g_tl.sites[slot].digest_hex), "%s", hex);

    if (out_digest_hex && sz > 0) snprintf(out_digest_hex, sz, "%s", hex);
    return 0;
}

static she_handler_t she_tl_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_tl_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_tl_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_tl_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_tl_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/topos-ledger/glue") == 0) {
        char site_id[32] = "grothendieck-eu-01";
        uint64_t epoch = 35001ULL;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *ps = strstr(query, "site=");
            if (ps) {
                char parsed[32];
                she_tl_sanitize(ps + 5, parsed, sizeof(parsed));
                if (parsed[0]) snprintf(site_id, sizeof(site_id), "%.31s", parsed);
            }
            const char *pe = strstr(query, "epoch=");
            if (pe) {
                epoch = (uint64_t)strtoull(pe + 6, NULL, 10);
            }
        }

        char digest_hex[65] = {0};
        int rc = she_topos_sheaf_glue(site_id, epoch, digest_hex, sizeof(digest_hex));

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"consensus_id\": \"%s\",\n"
            "  \"site_id\": \"%s\",\n"
            "  \"cohomology_epoch\": %" PRIu64 ",\n"
            "  \"digest_hex\": \"%s\",\n"
            "  \"sheaves_glued\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "TOPOS_SHEAF_GLUED" : "TOPOS_SHEAF_REJECTED",
            g_tl.consensus_id,
            site_id,
            (uint64_t)epoch,
            rc == 0 ? digest_hex : "cohomology_obstruction_trapped",
            (uint64_t)g_tl.sheaves_glued
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Topos Ledger)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Topos-Consensus: Grothendieck-Sheaf\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/topos-ledger-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_topos_ledger\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"consensus_id\": \"%s\",\n"
                "  \"sheaves_glued\": %" PRIu64 ",\n"
                "  \"obstruction_traps\": %" PRIu64 ",\n"
                "  \"last_epoch\": %" PRIu64 ",\n"
                "  \"last_site_id\": \"%s\",\n"
                "  \"last_digest_hex\": \"%s\",\n"
                "  \"sites\": [\n",
                g_tl.consensus_id,
                (uint64_t)g_tl.sheaves_glued,
                (uint64_t)g_tl.obstruction_traps,
                (uint64_t)g_tl.last_epoch,
                g_tl.last_site_id,
                g_tl.last_digest_hex
            );
            for (uint32_t i = 0; i < SHE_TOPOS_MAX_SITES; i++) {
                she_topos_site_t *st = &g_tl.sites[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"site_id\": \"%s\", \"cohomology_epoch\": %" PRIu64 ", \"sheaf_sections\": %u, \"digest_hex\": \"%s\"}%s\n",
                    st->site_id, (uint64_t)st->cohomology_epoch, st->sheaf_sections, st->digest_hex,
                    (i + 1U < SHE_TOPOS_MAX_SITES) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Grothendieck Topos Sheaf Ledger</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Grothendieck Topos Sheaf-Cohomological State Consensus</h1>"
                "<p>Consensus: <strong>%s</strong> | Glued: %" PRIu64 " | Obstructions: %" PRIu64 "</p>"
                "</body></html>",
                g_tl.consensus_id, (uint64_t)g_tl.sheaves_glued, (uint64_t)g_tl.obstruction_traps
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Topos Ledger)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Topos-Consensus: Grothendieck-Sheaf\r\n");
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

she_plugin_t *mod_topos_ledger_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_topos_ledger";
    p->description = "Grothendieck Topos Sheaf-Cohomological Distributed HTTP State Consensus";
    p->init = she_tl_init;
    p->cleanup = she_tl_cleanup;
    p->handle_subrequest_start = she_tl_subrequest_start;

    return p;
}
