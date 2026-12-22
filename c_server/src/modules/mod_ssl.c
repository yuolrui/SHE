#include "modules/mod_ssl.h"
#include "modules/mod_mtls.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/evp.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

static SSL_CTX *g_ssl_ctx = NULL;
static int g_ssl_cert_loaded = 0;
static int g_ssl_alpn_h2 = 1;
static int g_ssl_mtls_mode = 0;
static int g_ssl_mtls_ca_loaded = 0;
static int g_ssl_crl_loaded = 0;
static uint64_t g_ssl_tls_reloads = 0;

static int alpn_select_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                          const unsigned char *in, unsigned int inlen, void *arg) {
    (void)ssl;
    (void)arg;
    const unsigned char *h1_ptr = NULL;
    unsigned int i = 0;
    while (i < inlen) {
        unsigned char len = in[i++];
        if (i + len > inlen) break;
        if (g_ssl_alpn_h2 && len == 2 && memcmp(&in[i], "h2", 2) == 0) {
            *out = &in[i];
            *outlen = 2;
            return SSL_TLSEXT_ERR_OK;
        }
        if (len == 8 && memcmp(&in[i], "http/1.1", 8) == 0) {
            h1_ptr = &in[i];
        }
        i += len;
    }
    if (h1_ptr) {
        *out = h1_ptr;
        *outlen = 8;
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

static she_handler_t mod_ssl_init(she_server_t *srv, she_plugin_t *p) {
    (void)p;
    g_ssl_alpn_h2 = (srv && srv->config.http2_enabled) ? 1 : 0;
    
    SSL_library_init();
    OpenSSL_add_all_algorithms();
    SSL_load_error_strings();
    
    const SSL_METHOD *method = TLS_server_method();
    g_ssl_ctx = SSL_CTX_new(method);
    g_ssl_cert_loaded = 0;
    if (!g_ssl_ctx) {
        fprintf(stderr, "[WARN] mod_ssl: Failed to initialize OpenSSL SSL_CTX\n");
        return SHE_HANDLER_GO_ON;
    }
    
    /* Enforce modern TLS: Minimum TLS 1.2, preferred TLS 1.3 */
    SSL_CTX_set_min_proto_version(g_ssl_ctx, TLS1_2_VERSION);
    SSL_CTX_set_options(g_ssl_ctx, SSL_OP_NO_COMPRESSION | SSL_OP_CIPHER_SERVER_PREFERENCE);
    SSL_CTX_set_mode(g_ssl_ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    
    /* Configure TLS 1.3 Ciphersuites */
    SSL_CTX_set_ciphersuites(g_ssl_ctx, 
        "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256");
        
    /* Configure ALPN callback for HTTP/2 (h2) and HTTP/1.1 */
    SSL_CTX_set_alpn_select_cb(g_ssl_ctx, alpn_select_cb, NULL);
    
    return SHE_HANDLER_GO_ON;
}

static she_handler_t mod_ssl_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    g_ssl_cert_loaded = 0;
    if (g_ssl_ctx) {
        SSL_CTX_free(g_ssl_ctx);
        g_ssl_ctx = NULL;
    }
    return SHE_HANDLER_GO_ON;
}

SSL_CTX *she_ssl_get_context(void) {
    return g_ssl_ctx;
}

static SSL_CTX *ssl_create_base_ctx(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return NULL;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_CIPHER_SERVER_PREFERENCE);
    SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    SSL_CTX_set_ciphersuites(ctx,
        "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256");
    SSL_CTX_set_alpn_select_cb(ctx, alpn_select_cb, NULL);
    return ctx;
}

static int ssl_populate_ctx(SSL_CTX *ctx, const she_server_config_t *cfg,
                            int *out_cert_loaded, int *out_mtls_mode,
                            int *out_ca_loaded, int *out_crl_loaded) {
    *out_cert_loaded = 0;
    *out_mtls_mode = 0;
    *out_ca_loaded = 0;
    *out_crl_loaded = 0;

    if (!ctx) return -1;
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    if (!cfg || !cfg->ssl_enabled) return 0;

    if (!cfg->ssl_cert_file[0] || !cfg->ssl_key_file[0]) {
        fprintf(stderr, "[ERROR] mod_ssl: ssl.enable=1 requires ssl.cert and ssl.key PEM files\n");
        return -1;
    }
    if (SSL_CTX_use_certificate_chain_file(ctx, cfg->ssl_cert_file) != 1) {
        fprintf(stderr, "[ERROR] mod_ssl: Failed to load certificate file '%s'\n", cfg->ssl_cert_file);
        ERR_print_errors_fp(stderr);
        return -1;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, cfg->ssl_key_file, SSL_FILETYPE_PEM) != 1) {
        fprintf(stderr, "[ERROR] mod_ssl: Failed to load private key file '%s'\n", cfg->ssl_key_file);
        ERR_print_errors_fp(stderr);
        return -1;
    }
    if (SSL_CTX_check_private_key(ctx) != 1) {
        fprintf(stderr, "[ERROR] mod_ssl: Private key does not match certificate public key\n");
        return -1;
    }

    if (cfg->ssl_verify_client > 0) {
        if (!cfg->ssl_client_ca_file[0]) {
            fprintf(stderr, "[ERROR] mod_ssl: ssl.verify-client=%d requires ssl.client-ca PEM file\n",
                    cfg->ssl_verify_client);
            return -1;
        }
        if (SSL_CTX_load_verify_locations(ctx, cfg->ssl_client_ca_file, NULL) != 1) {
            fprintf(stderr, "[ERROR] mod_ssl: Failed to load client CA file '%s'\n", cfg->ssl_client_ca_file);
            ERR_print_errors_fp(stderr);
            return -1;
        }
        STACK_OF(X509_NAME) *ca_names = SSL_load_client_CA_file(cfg->ssl_client_ca_file);
        if (ca_names) {
            SSL_CTX_set_client_CA_list(ctx, ca_names);
        }

        if (cfg->ssl_crl_file[0] != '\0') {
            X509_STORE *store = SSL_CTX_get_cert_store(ctx);
            X509_LOOKUP *lookup = store ? X509_STORE_add_lookup(store, X509_LOOKUP_file()) : NULL;
            if (!lookup || X509_load_crl_file(lookup, cfg->ssl_crl_file, X509_FILETYPE_PEM) <= 0) {
                fprintf(stderr, "[ERROR] mod_ssl: Failed to load X.509 CRL file '%s'\n", cfg->ssl_crl_file);
                ERR_print_errors_fp(stderr);
                return -1;
            }
            X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL);
            *out_crl_loaded = 1;
        }

        int verify_flags = SSL_VERIFY_PEER;
        if (cfg->ssl_verify_client >= 2) {
            verify_flags |= SSL_VERIFY_FAIL_IF_NO_PEER_CERT | SSL_VERIFY_CLIENT_ONCE;
        }
        SSL_CTX_set_verify(ctx, verify_flags, NULL);
        SSL_CTX_set_verify_depth(ctx, 4);
        *out_mtls_mode = cfg->ssl_verify_client;
        *out_ca_loaded = 1;
    }

    *out_cert_loaded = 1;
    return 0;
}

int she_ssl_configure(const she_server_config_t *cfg) {
    g_ssl_cert_loaded = 0;
    g_ssl_mtls_mode = 0;
    g_ssl_mtls_ca_loaded = 0;
    g_ssl_crl_loaded = 0;
    if (!g_ssl_ctx) return -1;
    g_ssl_alpn_h2 = (cfg && cfg->http2_enabled) ? 1 : 0;

    /* Replace context cleanly so repeated calls (e.g. unit tests) never retain stale CA/CRL state */
    SSL_CTX *new_ctx = ssl_create_base_ctx();
    if (!new_ctx) return -1;
    int cert_ok = 0, mtls_mode = 0, ca_ok = 0, crl_ok = 0;
    if (ssl_populate_ctx(new_ctx, cfg, &cert_ok, &mtls_mode, &ca_ok, &crl_ok) != 0) {
        SSL_CTX_free(new_ctx);
        return -1;
    }
    SSL_CTX *old_ctx = g_ssl_ctx;
    g_ssl_ctx = new_ctx;
    g_ssl_cert_loaded = cert_ok;
    g_ssl_mtls_mode = mtls_mode;
    g_ssl_mtls_ca_loaded = ca_ok;
    g_ssl_crl_loaded = crl_ok;
    if (old_ctx) SSL_CTX_free(old_ctx);
    return 0;
}

int she_ssl_reload(const she_server_config_t *cfg) {
    if (!cfg || !cfg->ssl_enabled) return 0;
    SSL_CTX *candidate = ssl_create_base_ctx();
    if (!candidate) return -1;

    int prev_alpn = g_ssl_alpn_h2;
    int cert_ok = 0, mtls_mode = 0, ca_ok = 0, crl_ok = 0;
    if (ssl_populate_ctx(candidate, cfg, &cert_ok, &mtls_mode, &ca_ok, &crl_ok) != 0 || !cert_ok) {
        SSL_CTX_free(candidate);
        g_ssl_alpn_h2 = prev_alpn;
        return -1;
    }

    SSL_CTX *old_ctx = g_ssl_ctx;
    g_ssl_ctx = candidate;
    g_ssl_alpn_h2 = cfg->http2_enabled ? 1 : 0;
    g_ssl_cert_loaded = cert_ok;
    g_ssl_mtls_mode = mtls_mode;
    g_ssl_mtls_ca_loaded = ca_ok;
    g_ssl_crl_loaded = crl_ok;
    g_ssl_tls_reloads++;
    /* OpenSSL reference-counts active SSL* handshakes/connections, so freeing old_ctx is safe */
    if (old_ctx) SSL_CTX_free(old_ctx);
    return 0;
}

int she_ssl_is_ready(void) {
    return (g_ssl_ctx != NULL && g_ssl_cert_loaded);
}

static void sanitize_x509_text(char *buf, size_t max_len) {
    if (!buf || max_len == 0) return;
    buf[max_len - 1] = '\0';
    for (size_t i = 0; buf[i] != '\0'; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (c < 0x20 || c == 0x7f) {
            buf[i] = ' ';
        }
    }
}

int she_ssl_inspect_peer_certificate(she_server_t *srv, she_connection_t *con) {
    if (!con || !con->ssl) return 0;
    con->mtls_verified = 0;
    con->mtls_subject[0] = '\0';
    con->mtls_spiffe_id[0] = '\0';
    con->mtls_fingerprint[0] = '\0';

    int verify_mode = srv ? srv->config.ssl_verify_client : 0;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    X509 *peer = SSL_get1_peer_certificate(con->ssl);
#else
    X509 *peer = SSL_get_peer_certificate(con->ssl);
#endif
    if (!peer) {
        if (verify_mode >= 2) {
            she_stats_inc_mtls_rejected(srv);
            she_mtls_record_handshake(0, "NO_CLIENT_CERT", "", "");
            return -1;
        }
        return 0;
    }

    X509_NAME *subj = X509_get_subject_name(peer);
    if (subj) {
        X509_NAME_oneline(subj, con->mtls_subject, (int)sizeof(con->mtls_subject));
        sanitize_x509_text(con->mtls_subject, sizeof(con->mtls_subject));
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    if (X509_digest(peer, EVP_sha256(), digest, &dlen) == 1) {
        for (unsigned int i = 0; i < dlen && i < 32; i++) {
            snprintf(con->mtls_fingerprint + i * 2, 3, "%02x", digest[i]);
        }
        con->mtls_fingerprint[64] = '\0';
    }

    GENERAL_NAMES *sans = (GENERAL_NAMES *)X509_get_ext_d2i(peer, NID_subject_alt_name, NULL, NULL);
    if (sans) {
        int n = sk_GENERAL_NAME_num(sans);
        for (int i = 0; i < n; i++) {
            const GENERAL_NAME *gn = sk_GENERAL_NAME_value(sans, i);
            if (gn && gn->type == GEN_URI && gn->d.uniformResourceIdentifier) {
                const unsigned char *udata = ASN1_STRING_get0_data(gn->d.uniformResourceIdentifier);
                int ulen = ASN1_STRING_length(gn->d.uniformResourceIdentifier);
                if (udata && ulen > 0) {
                    size_t copy_len = (size_t)ulen;
                    if (copy_len >= sizeof(con->mtls_spiffe_id)) copy_len = sizeof(con->mtls_spiffe_id) - 1;
                    if (con->mtls_spiffe_id[0] == '\0' ||
                        (copy_len >= 9 && strncasecmp((const char *)udata, "spiffe://", 9) == 0)) {
                        memcpy(con->mtls_spiffe_id, udata, copy_len);
                        con->mtls_spiffe_id[copy_len] = '\0';
                        sanitize_x509_text(con->mtls_spiffe_id, sizeof(con->mtls_spiffe_id));
                        if (strncasecmp(con->mtls_spiffe_id, "spiffe://", 9) == 0) {
                            break;
                        }
                    }
                }
            }
        }
        sk_GENERAL_NAME_pop_free(sans, GENERAL_NAME_free);
    }

    X509_free(peer);

    long vres = SSL_get_verify_result(con->ssl);
    int spiffe_ok = 1;
    if (srv && srv->config.ssl_require_spiffe_prefix[0] != '\0') {
        size_t plen = strlen(srv->config.ssl_require_spiffe_prefix);
        spiffe_ok = (strncmp(con->mtls_spiffe_id, srv->config.ssl_require_spiffe_prefix, plen) == 0);
    }

    if ((verify_mode == 0 || vres == X509_V_OK) && spiffe_ok) {
        if (verify_mode > 0) {
            con->mtls_verified = 1;
            she_stats_inc_mtls_verified(srv);
            she_mtls_record_handshake(1, con->mtls_subject, con->mtls_spiffe_id, con->mtls_fingerprint);
        }
        return 0;
    }

    she_stats_inc_mtls_rejected(srv);
    she_mtls_record_handshake(0, con->mtls_subject, con->mtls_spiffe_id, con->mtls_fingerprint);
    if (verify_mode >= 2) {
        return -1;
    }
    return 0;
}

static she_handler_t mod_ssl_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)p_data;
    const char *uri = she_buffer_cstr(con->request.uri_path);
    if (!uri) return SHE_HANDLER_GO_ON;
    
    if (strcmp(uri, "/ssl-status") == 0) {
        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        
        char date_buf[64];
        time_t now = time(NULL);
        struct tm tm;
        gmtime_r(&now, &tm);
        strftime(date_buf, sizeof(date_buf), "%a, %d %b %Y %H:%M:%S GMT", &tm);
        
        int is_json = (con->request.uri_query && strstr(she_buffer_cstr(con->request.uri_query), "json"));
        char body[2048];
        int body_len;
        
        int listener_tls = (srv && srv->tls_active) ? 1 : 0;
        int tls_port = listener_tls
            ? (srv->config.ssl_tls_port > 0 ? srv->config.ssl_tls_port : srv->config.port)
            : 0;
        int conn_tls = (con->is_tls) ? 1 : 0;
        const char *alpn_json = g_ssl_alpn_h2 ? "[\"h2\", \"http/1.1\"]" : "[\"http/1.1\"]";
        const char *alpn_text = g_ssl_alpn_h2 ? "h2, http/1.1" : "http/1.1";

        if (is_json) {
            const char *verify_str = (g_ssl_mtls_mode >= 2) ? "require"
                                   : (g_ssl_mtls_mode == 1 ? "optional" : "off");
            body_len = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_ssl\",\n"
                "  \"status\": \"%s\",\n"
                "  \"listener_tls\": %s,\n"
                "  \"tls_port\": %d,\n"
                "  \"cert_loaded\": %s,\n"
                "  \"connection_encrypted\": %s,\n"
                "  \"mtls_verify_mode\": \"%s\",\n"
                "  \"mtls_ca_loaded\": %s,\n"
                "  \"crl_loaded\": %s,\n"
                "  \"tls_reloads\": %llu,\n"
                "  \"connection_mtls_verified\": %s,\n"
                "  \"tls_termination\": \"%s\",\n"
                "  \"openssl_version\": \"%s\",\n"
                "  \"min_tls_version\": \"TLSv1.2\",\n"
                "  \"max_tls_version\": \"TLSv1.3\",\n"
                "  \"alpn_protocols\": %s,\n"
                "  \"tls13_ciphers\": [\n"
                "    \"TLS_AES_256_GCM_SHA384\",\n"
                "    \"TLS_CHACHA20_POLY1305_SHA256\",\n"
                "    \"TLS_AES_128_GCM_SHA256\"\n"
                "  ]\n"
                "}\n",
                listener_tls ? "active_native_tls" : (g_ssl_ctx ? "context_ready_plaintext_listener" : "disabled"),
                listener_tls ? "true" : "false",
                tls_port,
                g_ssl_cert_loaded ? "true" : "false",
                conn_tls ? "true" : "false",
                verify_str,
                g_ssl_mtls_ca_loaded ? "true" : "false",
                g_ssl_crl_loaded ? "true" : "false",
                (unsigned long long)g_ssl_tls_reloads,
                con->mtls_verified ? "true" : "false",
                listener_tls ? "native-openssl" : "external-https-reverse-proxy",
                OpenSSL_version(OPENSSL_VERSION),
                alpn_json);
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE TLS 1.3 Transport Security</title>\n"
                "<style>\n"
                "  body{font-family:sans-serif;background:#0b0f19;color:#f1f5f9;padding:40px;margin:0;}\n"
                "  .card{max-width:720px;margin:0 auto;background:#111827;border:1px solid #059669;border-radius:12px;padding:30px;}\n"
                "  h2{color:#10b981;margin-top:0;}\n"
                "  pre{background:#030712;padding:14px;border-radius:8px;border:1px solid #064e3b;color:#34d399;font-family:monospace;font-size:13px;}\n"
                "  .badge{background:#064e3b;color:#6ee7b7;padding:3px 8px;border-radius:4px;font-size:11px;font-weight:bold;}\n"
                "</style></head>\n"
                "<body><div class=\"card\">\n"
                "  <span class=\"badge\">%s</span>\n"
                "  <h2>SHE Transport Layer Security Subsystem (mod_ssl)</h2>\n"
                "  <pre>"
                "Engine:             %s\n"
                "OpenSSL Version:    %s\n"
                "Listener Mode:      %s (TLS port: %d)\n"
                "Supported Versions: TLSv1.2, TLSv1.3\n"
                "ALPN Protocols:     %s\n"
                "TLS 1.3 Ciphers:    TLS_AES_256_GCM_SHA384\n"
                "                    TLS_CHACHA20_POLY1305_SHA256\n"
                "                    TLS_AES_128_GCM_SHA256\n"
                "</pre>\n"
                "  <p><a href=\"/ssl-status?json=1\" style=\"color:#10b981;\">View JSON Security Telemetry</a></p>\n"
                "</div></body></html>\n",
                listener_tls ? "NATIVE OPENSSL TLS 1.3 ACTIVE" : "TLS CONTEXT READY · EXTERNAL PROXY TERMINATION",
                srv->config.server_tag,
                OpenSSL_version(OPENSSL_VERSION),
                listener_tls ? "Native OpenSSL HTTPS" : "Plaintext HTTP/1.1 (terminate TLS at HTTPS reverse proxy for Basic Auth)",
                tls_port,
                alpn_text);
        }
        
        she_buffer_append_printf(con->response_headers,
            "HTTP/1.1 200 OK\r\n"
            "Date: %s\r\n"
            "Server: %s\r\n"
            "Content-Type: %s\r\n"
            "Content-Length: %d\r\n"
            "Connection: %s\r\n"
            "\r\n",
            date_buf,
            srv->config.server_tag,
            is_json ? "application/json; charset=utf-8" : "text/html; charset=utf-8",
            body_len,
            con->keep_alive ? "keep-alive" : "close");
            
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        if (con->request.method != SHE_HTTP_METHOD_HEAD) {
            she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        }
        
        con->state = SHE_CON_STATE_RESPONSE_START;
        return SHE_HANDLER_FINISHED;
    }
    
    return SHE_HANDLER_GO_ON;
}

she_plugin_t *mod_ssl_plugin_init(void) {
    static she_plugin_t p;
    memset(&p, 0, sizeof(p));
    p.version = 1;
    p.name = "mod_ssl";
    p.description = "SHE TLS 1.3 & TLS 1.2 Transport Security & ALPN Subsystem";
    p.init = mod_ssl_init;
    p.cleanup = mod_ssl_cleanup;
    p.handle_subrequest_start = mod_ssl_subrequest_start;
    return &p;
}
