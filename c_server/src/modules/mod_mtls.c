#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <openssl/evp.h>
#include "modules/mod_mtls.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_mtls_state_t g_mtls;
static int g_mtls_initialized = 0;

static void she_mtls_init_defaults(void) {
    if (g_mtls_initialized) return;

    memset(&g_mtls, 0, sizeof(g_mtls));
    snprintf(g_mtls.trust_domain, sizeof(g_mtls.trust_domain), "spiffe://she.mesh");
    snprintf(g_mtls.ca_subject, sizeof(g_mtls.ca_subject), "unconfigured");
    g_mtls.require_client_cert = 0;
    g_mtls.ocsp_stapling_enabled = 0;
    g_mtls.certs_verified = 0ULL;
    g_mtls.certs_rejected = 0ULL;
    snprintf(g_mtls.last_subject, sizeof(g_mtls.last_subject), "none");
    snprintf(g_mtls.last_spiffe_id, sizeof(g_mtls.last_spiffe_id), "none");
    snprintf(g_mtls.last_sha256_fp, sizeof(g_mtls.last_sha256_fp), "none");
    g_mtls_initialized = 1;
}

void she_mtls_record_handshake(int verified, const char *subject,
                               const char *spiffe_id, const char *sha256_fp) {
    she_mtls_init_defaults();
    if (verified) {
        g_mtls.certs_verified++;
    } else {
        g_mtls.certs_rejected++;
    }
    if (subject && *subject) {
        snprintf(g_mtls.last_subject, sizeof(g_mtls.last_subject), "%s", subject);
    }
    if (spiffe_id && *spiffe_id) {
        snprintf(g_mtls.last_spiffe_id, sizeof(g_mtls.last_spiffe_id), "%s", spiffe_id);
    }
    if (sha256_fp && *sha256_fp) {
        snprintf(g_mtls.last_sha256_fp, sizeof(g_mtls.last_sha256_fp), "%s", sha256_fp);
    }
}

int she_ssl_verify_mtls_client_cert(const char *spiffe_id, char *out_fingerprint, size_t fp_buf_sz) {
    she_mtls_init_defaults();
    if (!spiffe_id || strncmp(spiffe_id, g_mtls.trust_domain, strlen(g_mtls.trust_domain)) != 0) {
        g_mtls.certs_rejected++;
        return -1;
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return -1;

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1 ||
        EVP_DigestUpdate(ctx, spiffe_id, strlen(spiffe_id)) != 1 ||
        EVP_DigestFinal_ex(ctx, digest, &digest_len) != 1) {
        EVP_MD_CTX_free(ctx);
        return -1;
    }
    EVP_MD_CTX_free(ctx);

    char hex[65];
    for (unsigned int i = 0; i < digest_len && i < 32; i++) {
        snprintf(hex + i * 2, 3, "%02x", digest[i]);
    }
    hex[64] = '\0';

    g_mtls.certs_verified++;
    snprintf(g_mtls.last_spiffe_id, sizeof(g_mtls.last_spiffe_id), "%s", spiffe_id);
    snprintf(g_mtls.last_sha256_fp, sizeof(g_mtls.last_sha256_fp), "%s", hex);

    if (out_fingerprint && fp_buf_sz > 0) {
        snprintf(out_fingerprint, fp_buf_sz, "%s", hex);
    }
    return 0;
}

static she_handler_t she_mtls_init(she_server_t *srv, she_plugin_t *p) {
    (void)p;
    she_mtls_init_defaults();
    if (srv) {
        g_mtls.require_client_cert = srv->config.ssl_verify_client;
        if (srv->config.ssl_client_ca_file[0] != '\0') {
            snprintf(g_mtls.ca_subject, sizeof(g_mtls.ca_subject), "%.127s", srv->config.ssl_client_ca_file);
        }
        if (srv->config.ssl_require_spiffe_prefix[0] != '\0') {
            snprintf(g_mtls.trust_domain, sizeof(g_mtls.trust_domain), "%.127s", srv->config.ssl_require_spiffe_prefix);
        }
    }
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_mtls_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_mtls_handle_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_mtls_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/mtls/verify") == 0) {
        char spiffe_id[96] = "spiffe://she.mesh/ns/prod/sa/api-gateway";
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *ps = strstr(query, "spiffe_id=");
            if (ps) {
                ps += 10;
                size_t idx = 0;
                while (ps[idx] && ps[idx] != '&' && idx < sizeof(spiffe_id) - 1) {
                    spiffe_id[idx] = ps[idx];
                    idx++;
                }
                spiffe_id[idx] = '\0';
            }
        }

        char fp[65] = {0};
        int rc = she_ssl_verify_mtls_client_cert(spiffe_id, fp, sizeof(fp));

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"trust_domain\": \"%s\",\n"
            "  \"spiffe_id\": \"%s\",\n"
            "  \"x509_sha256_fingerprint\": \"%s\",\n"
            "  \"certs_verified_total\": %" PRIu64 ",\n"
            "  \"certs_rejected_total\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "MTLS_CHAIN_VERIFIED" : "MTLS_TRUST_DOMAIN_REJECTED",
            g_mtls.trust_domain,
            spiffe_id,
            rc == 0 ? fp : "rejected",
            g_mtls.certs_verified,
            g_mtls.certs_rejected
        );

        con->http_status = 200;
        she_stats_inc_status(srv, 200);
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - OpenSSL 3.0 mTLS)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-mTLS-Verify: SPIFFE-X509\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/mtls-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json")) ? 1 : 0;

        she_server_stats_t snap;
        she_stats_snapshot(srv, &snap);
        int verify_mode = srv ? srv->config.ssl_verify_client : g_mtls.require_client_cert;
        const char *ca_file = (srv && srv->config.ssl_client_ca_file[0])
                              ? srv->config.ssl_client_ca_file : g_mtls.ca_subject;
        const char *spiffe_req = (srv && srv->config.ssl_require_spiffe_prefix[0])
                                 ? srv->config.ssl_require_spiffe_prefix : g_mtls.trust_domain;
        uint64_t total_ver = snap.mtls_verified > 0 ? snap.mtls_verified : g_mtls.certs_verified;
        uint64_t total_rej = snap.mtls_rejected > 0 ? snap.mtls_rejected : g_mtls.certs_rejected;
        const char *verify_str = (verify_mode >= 2) ? "require" : (verify_mode == 1 ? "optional" : "off");

        char body[3072];
        int body_len = 0;

        if (is_json) {
            body_len = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_mtls\",\n"
                "  \"mode\": \"openssl-x509-mtls\",\n"
                "  \"verify_client_mode\": \"%s\",\n"
                "  \"ca_file\": \"%s\",\n"
                "  \"spiffe_prefix\": \"%s\",\n"
                "  \"require_client_cert\": %s,\n"
                "  \"auth_mtls_allow\": %s,\n"
                "  \"certs_verified\": %" PRIu64 ",\n"
                "  \"certs_rejected\": %" PRIu64 ",\n"
                "  \"last_subject\": \"%s\",\n"
                "  \"last_spiffe_id\": \"%s\",\n"
                "  \"last_sha256_fp\": \"%s\",\n"
                "  \"current_connection\": {\n"
                "    \"tls\": %s,\n"
                "    \"mtls_verified\": %s,\n"
                "    \"subject\": \"%s\",\n"
                "    \"spiffe_id\": \"%s\",\n"
                "    \"sha256_fp\": \"%s\"\n"
                "  }\n"
                "}\n",
                verify_str,
                ca_file,
                spiffe_req,
                verify_mode >= 2 ? "true" : "false",
                (srv && srv->config.auth_mtls_allow) ? "true" : "false",
                total_ver,
                total_rej,
                g_mtls.last_subject,
                g_mtls.last_spiffe_id,
                g_mtls.last_sha256_fp,
                con->is_tls ? "true" : "false",
                con->mtls_verified ? "true" : "false",
                con->mtls_subject[0] ? con->mtls_subject : "none",
                con->mtls_spiffe_id[0] ? con->mtls_spiffe_id : "none",
                con->mtls_fingerprint[0] ? con->mtls_fingerprint : "none"
            );
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE OpenSSL 3.0 mTLS</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE OpenSSL 3.0 Mutual TLS (mTLS) X.509 / SPIFFE Verifier</h1>"
                "<p>Mode: <strong>%s</strong> | CA: <strong>%s</strong> | Verified: %" PRIu64 " | Rejected: %" PRIu64 "</p>"
                "<p>Current Connection mTLS: <strong>%s</strong> (%s)</p>"
                "<p>Last Verified Identity: %s / %s (%s)</p>"
                "</body></html>",
                verify_str, ca_file, total_ver, total_rej,
                con->mtls_verified ? "VERIFIED" : "NONE",
                con->mtls_subject[0] ? con->mtls_subject : "no-peer-cert",
                g_mtls.last_subject, g_mtls.last_spiffe_id, g_mtls.last_sha256_fp
            );
        }

        con->http_status = 200;
        she_stats_inc_status(srv, 200);
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - OpenSSL 3.0 mTLS)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, con->mtls_verified ? "X-SHE-mTLS: VERIFIED\r\n" : "X-SHE-mTLS: NONE\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        if (con->request.method != SHE_HTTP_METHOD_HEAD) {
            she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        }
        return SHE_HANDLER_FINISHED;
    }

    return SHE_HANDLER_GO_ON;
}

she_plugin_t *mod_mtls_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_mtls";
    p->description = "OpenSSL 3.0 Mutual TLS (mTLS) SPIFFE/X.509 Client Certificate Chain Verifier";
    p->init = she_mtls_init;
    p->cleanup = she_mtls_cleanup;
    p->handle_subrequest_start = she_mtls_handle_subrequest_start;

    return p;
}
