#include "modules/mod_auth.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "security/she_security.h"
#include <openssl/crypto.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>

static const char base64_table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static int base64_decode(const char *src, size_t src_len, char *dst, size_t dst_max) {
    int dtable[256];
    memset(dtable, 0x80, sizeof(dtable));
    for (size_t i = 0; i < sizeof(base64_table) - 1; i++) {
        dtable[(unsigned char)base64_table[i]] = (int)i;
    }
    dtable['='] = 0;
    
    size_t di = 0;
    unsigned int buf = 0;
    int bits = 0;
    
    for (size_t i = 0; i < src_len; i++) {
        unsigned char c = (unsigned char)src[i];
        if (isspace(c)) continue;
        if (c == '=') break;
        int val = dtable[c];
        if (val & 0x80) return -1;
        
        buf = (buf << 6) | (unsigned int)val;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (di + 1 >= dst_max) return -1;
            dst[di++] = (char)((buf >> bits) & 0xff);
        }
    }
    dst[di] = '\0';
    return (int)di;
}

#include <limits.h>

static int path_matches_prefix(const char *path, const char *prefix) {
    if (!path || !prefix || !*prefix) return 0;
    char norm_prefix[256];
    strncpy(norm_prefix, prefix, sizeof(norm_prefix) - 1);
    norm_prefix[sizeof(norm_prefix) - 1] = '\0';
    size_t plen = strlen(norm_prefix);
    while (plen > 1 && norm_prefix[plen - 1] == '/') {
        norm_prefix[--plen] = '\0';
    }
    return (strcmp(path, norm_prefix) == 0 ||
            (strncmp(path, norm_prefix, plen) == 0 && (path[plen] == '/' || path[plen] == '\0')));
}

static void strip_trailing_dots_and_slashes(char *buf) {
    size_t len = strlen(buf);
    while (len > 1) {
        if (buf[len - 1] == '/') {
            buf[--len] = '\0';
        } else if (len >= 2 && buf[len - 2] == '/' && buf[len - 1] == '.') {
            buf[len - 2] = '\0';
            len -= 2;
            if (len == 0) {
                buf[0] = '/';
                buf[1] = '\0';
                len = 1;
            }
        } else {
            break;
        }
    }
}

static int path_zone_requires_auth(const char *rel_or_uri, const char *configured_prefix) {
    if (!rel_or_uri || !*rel_or_uri) return 0;
    if ((configured_prefix && path_matches_prefix(rel_or_uri, configured_prefix)) ||
        path_matches_prefix(rel_or_uri, "/secure") ||
        path_matches_prefix(rel_or_uri, "/admin") ||
        path_matches_prefix(rel_or_uri, "/private")) {
        return 1;
    }
    return 0;
}

static int vhost_docroot_is_protected(she_server_t *srv, she_connection_t *con, const char *configured_prefix) {
    if (!srv || !con) return 0;
    if (con->request.vhost_requires_auth) {
        return 1;
    }
    const char *docroot = she_buffer_cstr(con->request.vhost_docroot);
    if (!docroot || !*docroot) return 0;

    char real_base[PATH_MAX];
    char real_vhost[PATH_MAX];
    const char *base_cfg = srv->config.document_root[0] ? srv->config.document_root : "./www";

    if (realpath(base_cfg, real_base) != NULL && realpath(docroot, real_vhost) != NULL) {
        size_t blen = strlen(real_base);
        if (strncmp(real_vhost, real_base, blen) != 0 ||
            (real_vhost[blen] != '\0' && real_vhost[blen] != '/')) {
            /* Any vhost pointing outside global document_root requires auth unless explicitly marked :public */
            return 1;
        }
        const char *rel = real_vhost + blen;
        if (*rel == '\0') {
            return 0;
        }
        if (path_zone_requires_auth(rel, configured_prefix)) {
            return 1;
        }
        return 0;
    }

    /* Fallback if directory does not exist yet: normalize trailing '/' and '/.' segments */
    char norm_doc[512];
    snprintf(norm_doc, sizeof(norm_doc), "%s", docroot);
    strip_trailing_dots_and_slashes(norm_doc);
    const char *slash = strrchr(norm_doc, '/');
    const char *tail = slash ? slash : norm_doc;
    return path_zone_requires_auth(tail, configured_prefix);
}

int mod_auth_is_public_probe(const char *uri) {
    if (!uri) return 0;
    if (strcmp(uri, "/cloud-mesh/healthz") == 0 ||
        strcmp(uri, "/cloud-mesh/readyz") == 0 ||
        strncmp(uri, "/.well-known/acme-challenge/", 28) == 0) {
        return 1;
    }
    return 0;
}

static int is_protected_module_or_status_endpoint(const char *uri) {
    if (!uri || !*uri) return 0;
    if (mod_auth_is_public_probe(uri)) return 0;

    size_t ulen = strlen(uri);
    if (ulen > 7 && strcmp(uri + ulen - 7, "-status") == 0) {
        return 1;
    }
    if (strcmp(uri, "/metrics") == 0 ||
        strcmp(uri, "/metrics-json") == 0 ||
        strcmp(uri, "/server-status") == 0 ||
        strcmp(uri, "/h3-test") == 0 ||
        strcmp(uri, "/ws") == 0 ||
        strcmp(uri, "/proxy") == 0 ||
        strcmp(uri, "/fastcgi") == 0 ||
        strcmp(uri, "/upstream") == 0 ||
        strncmp(uri, "/ws/", 4) == 0 ||
        strncmp(uri, "/websocket", 10) == 0 ||
        strncmp(uri, "/proxy/", 7) == 0 ||
        strncmp(uri, "/fastcgi/", 9) == 0 ||
        strncmp(uri, "/upstream/", 10) == 0 ||
        strncmp(uri, "/v1/", 4) == 0) {
        return 1;
    }

    static const char *const module_action_prefixes[] = {
        "/acme/", "/adiabatic-gate/", "/afxdp/", "/agi-fabric/", "/ai/",
        "/anyon-braid/", "/bbr/", "/bekenstein-buf/", "/bio-quorum/", "/bisim-guard/",
        "/carbon-sla/", "/casimir-switch/", "/causal-cone/", "/chaos-governor/",
        "/cheri-mte/", "/cloud-mesh/", "/cpo/", "/cryo-switch/", "/cubical-modal/",
        "/cxl/", "/cxl-rdma/", "/derived-stack/", "/directed-univ/", "/dpdk/",
        "/dpu/", "/dtn/", "/ebpf/", "/edge/", "/enclave/", "/fabric/",
        "/federation/", "/floquet-qec/", "/formal/", "/gpu-tee/", "/grid/",
        "/grpc/", "/hawking-page/", "/holographic-mirror/", "/hott-kernel/",
        "/http4/", "/keldysh-buf/", "/keyvault/", "/kramers-shaper/",
        "/lagrange-relay/", "/landauer-buf/", "/lean-prover/", "/martinlof-kernel/",
        "/mera-router/", "/mesh/", "/micro-hv/", "/microcode-evolve/", "/mldsa/",
        "/mpc/", "/mtls/", "/nanocore/", "/neural/", "/neuro/", "/neutrino-ledger/",
        "/omega-prover/", "/oort-lens/", "/operad-router/", "/orbital/",
        "/orbital-cluster/", "/orbital-qkd/", "/photonic-allreduce/",
        "/photonic-hv/", "/photonic-sched/", "/policy-synth/", "/pqc/",
        "/profiler/", "/proxy-pool/", "/pulsar-clock/", "/qkd/", "/qrepeater/",
        "/raft/", "/rdma/", "/rdma-snap/", "/replay/", "/rtl-equiv/",
        "/sandbox/", "/schwinger-amp/", "/segal-space/", "/self-heal/",
        "/silicon-heal/", "/sovereign-migrate/", "/string-net/", "/swarm-beam/",
        "/symplectic-noether/", "/synthetic-diff/", "/tc/", "/tee-ledger/",
        "/thermal-guard/", "/threshold-bft/", "/topos-ledger/", "/tqft-cobordism/",
        "/uring/", "/vacuum-tdm/", "/verifiable-ai/", "/wasm/", "/waveguide/",
        "/wireguard/", "/xds/", "/yang-mills/", "/zk/", "/zk-invariance/",
        "/zk-optical/",
        NULL
    };
    for (int i = 0; module_action_prefixes[i] != NULL; i++) {
        size_t plen = strlen(module_action_prefixes[i]);
        if (strncmp(uri, module_action_prefixes[i], plen) == 0) {
            return 1;
        }
    }
    return 0;
}

void mod_auth_send_401(she_server_t *srv, she_connection_t *con) {
    con->http_status = 401;
    she_stats_inc_status(srv, 401);
    
    she_buffer_reset(con->response_headers);
    she_chunkqueue_reset(con->write_queue);
    
    time_t now = time(NULL);
    struct tm tm;
    gmtime_r(&now, &tm);
    char date_buf[64];
    strftime(date_buf, sizeof(date_buf), "%a, %d %b %Y %H:%M:%S GMT", &tm);
    
    const char *body = 
        "<!DOCTYPE html>\n"
        "<html><head><title>401 Authorization Required</title></head>\n"
        "<body style=\"font-family:sans-serif;text-align:center;padding:50px;background:#0b0f19;color:#f1f5f9;\">\n"
        "<h1 style=\"color:#f43f5e;\">401 Authorization Required</h1>\n"
        "<p>This area is protected by SHE (Secure HTTP Engine) Basic Authentication.</p>\n"
        "<p>Credentials required: realm 'SHE Secure Area'</p>\n"
        "<hr style=\"border-color:#334155;max-width:500px;\">\n"
        "<p style=\"color:#94a3b8;font-size:12px;\">SHE/1.0 Engine</p>\n"
        "</body></html>\n";
    int body_len = (int)strlen(body);
    
    she_buffer_append_printf(con->response_headers,
        "HTTP/1.1 401 Unauthorized\r\n"
        "Date: %s\r\n"
        "Server: %s\r\n"
        "WWW-Authenticate: Basic realm=\"SHE Secure Area\", charset=\"UTF-8\"\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "Content-Length: %d\r\n",
        date_buf,
        srv->config.server_tag,
        body_len);
    if (srv->security) {
        she_security_append_headers(srv->security, con);
    }
    she_buffer_append_printf(con->response_headers,
        "Connection: %s\r\n\r\n",
        con->keep_alive ? "keep-alive" : "close");
        
    she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
    if (con->request.method != SHE_HTTP_METHOD_HEAD) {
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
    }
    
    con->state = SHE_CON_STATE_RESPONSE_START;
}

int mod_auth_verify_request(she_server_t *srv, she_connection_t *con) {
    if (!srv || !con) return 0;
    const char *user = srv->config.auth_user;
    const char *pass = srv->config.auth_pass;
    if (!user || !*user || !pass || !*pass) {
        return 0;
    }
    
    const char *auth_hdr = she_buffer_cstr(con->request.authorization);
    if (!auth_hdr || !*auth_hdr) {
        auth_hdr = she_http_request_get_header(&con->request, "Authorization");
    }
    
    if (!auth_hdr || strncasecmp(auth_hdr, "Basic ", 6) != 0) {
        return 0;
    }
    
    const char *b64 = auth_hdr + 6;
    while (*b64 == ' ') b64++;
    
    char creds[160];
    int creds_len = base64_decode(b64, strlen(b64), creds, sizeof(creds));
    if (creds_len <= 0) {
        return 0;
    }
    
    char expected[160];
    int expected_len = snprintf(expected, sizeof(expected), "%s:%s", user, pass);
    if (expected_len <= 0 || (size_t)expected_len >= sizeof(expected)) {
        OPENSSL_cleanse(creds, sizeof(creds));
        return 0;
    }
    
    int auth_ok = ((size_t)creds_len == (size_t)expected_len &&
                   CRYPTO_memcmp(creds, expected, (size_t)expected_len) == 0);
    OPENSSL_cleanse(creds, sizeof(creds));
    OPENSSL_cleanse(expected, sizeof(expected));
    return auth_ok;
}

static she_handler_t mod_auth_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)p_data;
    const char *uri = she_buffer_cstr(con->request.uri_path);
    if (!uri) return SHE_HANDLER_GO_ON;

    con->auth_verified = 0;

    int is_protected = 0;
    const char *conf_path = (srv->config.auth_enabled && srv->config.auth_path[0] != '\0')
                            ? srv->config.auth_path : NULL;

    /* 1. URI zone protection (/secure, /admin, /private, configured auth.path) */
    if (path_zone_requires_auth(uri, conf_path)) {
        is_protected = 1;
    }

    /* 2. Canonicalized VHost docroot protection (realpath + explicit :auth tag) */
    if (!is_protected && vhost_docroot_is_protected(srv, con, conf_path)) {
        is_protected = 1;
    }

    /* 3. All status/telemetry/action endpoints across modules require auth */
    if (!is_protected && is_protected_module_or_status_endpoint(uri)) {
        is_protected = 1;
    }

    if (mod_auth_verify_request(srv, con)) {
        con->auth_verified = 1;
    } else if (srv->config.auth_mtls_allow && srv->config.ssl_verify_client >= 2 &&
               con->is_tls && con->mtls_verified) {
        con->auth_verified = 1;
    }

    if (!is_protected) {
        return SHE_HANDLER_GO_ON;
    }

    if (!con->auth_verified) {
        mod_auth_send_401(srv, con);
        return SHE_HANDLER_FINISHED;
    }

    /* Credentials valid, proceed */
    return SHE_HANDLER_GO_ON;
}

she_plugin_t *mod_auth_plugin_init(void) {
    static she_plugin_t p;
    memset(&p, 0, sizeof(p));
    p.version = 1;
    p.name = "mod_auth";
    p.description = "SHE HTTP Basic Authentication subsystem (RFC 7617) for protected directories & admin actions";
    p.handle_subrequest_start = mod_auth_subrequest_start;
    return &p;
}
