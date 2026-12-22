#include "modules/mod_fastcgi.h"
#include "modules/mod_http2.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "net/she_net.h"
#include "security/she_security.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define SHE_FCGI_MAX_RESP_BYTES     (4 * 1024 * 1024)
#define SHE_FCGI_READ_BUF_SIZE      8192
#define SHE_FCGI_DEFAULT_COOLDOWN_S 10

typedef enum {
    SHE_FCGI_STATE_CONNECTING = 0,
    SHE_FCGI_STATE_SENDING,
    SHE_FCGI_STATE_READING
} she_fcgi_state_t;

typedef struct {
    char host[128];
    char port[16];
    char addr[152];
    uint64_t requests;
    uint64_t errors;
    time_t unhealthy_until;
} she_fcgi_backend_t;

typedef struct {
    int upstream_fd;
    int backend_idx;
    uint32_t tried_mask;
    char target_addr[152];
    she_fcgi_state_t state;
    she_server_t *srv;
    she_connection_t *con;
    she_buffer_t *send_buf;
    size_t send_offset;
    she_buffer_t *recv_buf;
    she_buffer_t *stdout_buf;
    she_buffer_t *stderr_buf;
    int end_received;
    uint32_t app_status;
    uint8_t protocol_status;
    time_t last_activity;
} she_fcgi_ctx_t;

static she_fcgi_backend_t g_fcgi_backends[SHE_FCGI_MAX_BACKENDS];
static int g_fcgi_backend_count = 0;
static char g_fcgi_backends_raw[512];
static uint32_t g_fcgi_rr_idx = 0;
static uint64_t g_fcgi_failovers = 0;
static uint64_t g_fcgi_circuit_opens = 0;
static uint32_t g_fcgi_active_sessions = 0;

static void append_fcgi_record(she_buffer_t *out, uint8_t type, uint16_t request_id,
                               const void *payload, uint16_t payload_len) {
    fcgi_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.version = FCGI_VERSION_1;
    hdr.type = type;
    hdr.requestId = htons(request_id);
    hdr.contentLength = htons(payload_len);
    hdr.paddingLength = (uint8_t)((8U - (payload_len & 7U)) & 7U);
    she_buffer_append_string_len(out, (const char *)&hdr, sizeof(hdr));
    if (payload_len > 0 && payload) {
        she_buffer_append_string_len(out, (const char *)payload, payload_len);
    }
    if (hdr.paddingLength > 0) {
        static const char pad_zeros[8] = {0};
        she_buffer_append_string_len(out, pad_zeros, hdr.paddingLength);
    }
}

static void append_fcgi_chunked_records(she_buffer_t *out, uint8_t type, uint16_t request_id,
                                        const char *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        size_t chunk = len - off;
        if (chunk > 65535U) chunk = 65535U;
        append_fcgi_record(out, type, request_id, data + off, (uint16_t)chunk);
        off += chunk;
    }
    /* Always emit empty terminating record per FastCGI 1.0 stream rules */
    append_fcgi_record(out, type, request_id, NULL, 0);
}

int she_fastcgi_encode_param(she_buffer_t *b, const char *name, const char *value) {
    if (!b || !name) return -1;
    const char *val = value ? value : "";
    size_t nlen = strlen(name);
    size_t vlen = strlen(val);

    if (nlen < 128) {
        she_buffer_append_char(b, (char)nlen);
    } else {
        she_buffer_append_char(b, (char)((nlen >> 24) | 0x80));
        she_buffer_append_char(b, (char)(nlen >> 16));
        she_buffer_append_char(b, (char)(nlen >> 8));
        she_buffer_append_char(b, (char)nlen);
    }

    if (vlen < 128) {
        she_buffer_append_char(b, (char)vlen);
    } else {
        she_buffer_append_char(b, (char)((vlen >> 24) | 0x80));
        she_buffer_append_char(b, (char)(vlen >> 16));
        she_buffer_append_char(b, (char)(vlen >> 8));
        she_buffer_append_char(b, (char)vlen);
    }

    if (nlen > 0) she_buffer_append_string_len(b, name, nlen);
    if (vlen > 0) she_buffer_append_string_len(b, val, vlen);
    return 0;
}

int she_fastcgi_build_request_stream(const she_server_t *srv, const she_connection_t *con,
                                     uint16_t request_id, she_buffer_t *out_stream) {
    if (!srv || !con || !out_stream) return -1;
    she_buffer_reset(out_stream);

    fcgi_begin_request_body_t begin;
    memset(&begin, 0, sizeof(begin));
    begin.role = htons(FCGI_RESPONDER);
    begin.flags = 0; /* Close upstream after single FastCGI transaction */
    append_fcgi_record(out_stream, FCGI_BEGIN_REQUEST, request_id, &begin, sizeof(begin));

    she_buffer_t *params = she_buffer_init_size(1024);
    if (!params) return -1;

    const char *method = she_http_method_to_str(con->request.method);
    const char *uri_raw = she_buffer_cstr(con->request.uri_raw);
    const char *uri_path = she_buffer_cstr(con->request.uri_path);
    const char *query = she_buffer_cstr(con->request.uri_query);
    const char *docroot = (con->request.vhost_docroot && !she_buffer_is_empty(con->request.vhost_docroot))
                          ? she_buffer_cstr(con->request.vhost_docroot)
                          : (srv->config.document_root[0] ? srv->config.document_root : "./www");

    char script_filename[768];
    snprintf(script_filename, sizeof(script_filename), "%s%s", docroot, uri_path ? uri_path : "/fastcgi");

    const char *prefix = srv->config.fastcgi_path[0] ? srv->config.fastcgi_path : "/fastcgi";
    size_t plen = strlen(prefix);
    const char *path_info = "";
    if (uri_path && strncmp(uri_path, prefix, plen) == 0 && uri_path[plen] == '/') {
        path_info = uri_path + plen;
    }

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", srv->config.port > 0 ? srv->config.port : 8899);

    size_t body_len = con->request_body ? she_buffer_len(con->request_body) : 0;
    char cl_str[32];
    snprintf(cl_str, sizeof(cl_str), "%zu", body_len);

    const char *ctype = she_http_request_get_header(&con->request, "Content-Type");
    const char *host = she_buffer_cstr(con->request.host);

    she_fastcgi_encode_param(params, "GATEWAY_INTERFACE", "CGI/1.1");
    she_fastcgi_encode_param(params, "REQUEST_METHOD", method ? method : "GET");
    she_fastcgi_encode_param(params, "SCRIPT_NAME", prefix);
    she_fastcgi_encode_param(params, "PATH_INFO", path_info);
    she_fastcgi_encode_param(params, "SCRIPT_FILENAME", script_filename);
    she_fastcgi_encode_param(params, "DOCUMENT_ROOT", docroot);
    she_fastcgi_encode_param(params, "REQUEST_URI", uri_raw ? uri_raw : "/fastcgi");
    she_fastcgi_encode_param(params, "DOCUMENT_URI", uri_path ? uri_path : "/fastcgi");
    she_fastcgi_encode_param(params, "QUERY_STRING", query ? query : "");
    she_fastcgi_encode_param(params, "CONTENT_TYPE", ctype ? ctype : "");
    she_fastcgi_encode_param(params, "CONTENT_LENGTH", body_len > 0 ? cl_str : "");
    she_fastcgi_encode_param(params, "SERVER_PROTOCOL", con->is_http2 ? "HTTP/2.0" : "HTTP/1.1");
    she_fastcgi_encode_param(params, "SERVER_SOFTWARE", srv->config.server_tag);
    she_fastcgi_encode_param(params, "SERVER_NAME", (host && *host) ? host : "localhost");
    she_fastcgi_encode_param(params, "SERVER_PORT", port_str);
    she_fastcgi_encode_param(params, "REMOTE_ADDR", con->client_ip[0] ? con->client_ip : "127.0.0.1");
    if (con->is_tls) {
        she_fastcgi_encode_param(params, "HTTPS", "on");
        she_fastcgi_encode_param(params, "SSL_CLIENT_VERIFY", con->mtls_verified ? "SUCCESS" : "NONE");
        if (con->mtls_verified) {
            if (con->mtls_subject[0]) she_fastcgi_encode_param(params, "SSL_CLIENT_S_DN", con->mtls_subject);
            if (con->mtls_spiffe_id[0]) she_fastcgi_encode_param(params, "SSL_CLIENT_SAN_URI", con->mtls_spiffe_id);
            if (con->mtls_fingerprint[0]) she_fastcgi_encode_param(params, "SSL_CLIENT_FINGERPRINT", con->mtls_fingerprint);
        }
    }

    for (size_t i = 0; i < con->request.header_count; i++) {
        const char *k = she_buffer_cstr(con->request.headers[i].key);
        const char *v = she_buffer_cstr(con->request.headers[i].value);
        if (!k || !v) continue;
        if (strcasecmp(k, "Authorization") == 0 ||
            strcasecmp(k, "Content-Type") == 0 ||
            strcasecmp(k, "Content-Length") == 0 ||
            strcasecmp(k, "Connection") == 0) {
            continue;
        }
        char env_key[128];
        size_t pos = 0;
        memcpy(env_key, "HTTP_", 5);
        pos = 5;
        for (size_t j = 0; k[j] != '\0' && pos + 1 < sizeof(env_key); j++) {
            unsigned char ch = (unsigned char)k[j];
            if (ch == '-') env_key[pos++] = '_';
            else if (isalnum(ch)) env_key[pos++] = (char)toupper(ch);
            else env_key[pos++] = '_';
        }
        env_key[pos] = '\0';
        she_fastcgi_encode_param(params, env_key, v);
    }

    append_fcgi_chunked_records(out_stream, FCGI_PARAMS, request_id,
                                she_buffer_cstr(params), she_buffer_len(params));
    she_buffer_free(params);

    if (body_len > 0 && con->request_body) {
        append_fcgi_chunked_records(out_stream, FCGI_STDIN, request_id,
                                    she_buffer_cstr(con->request_body), body_len);
    } else {
        append_fcgi_record(out_stream, FCGI_STDIN, request_id, NULL, 0);
    }

    return 0;
}

static int is_hop_by_hop_cgi_header(const char *k, size_t klen) {
    if (!k || klen == 0) return 1;
    if (klen == 6 && strncasecmp(k, "Status", 6) == 0) return 1;
    if (klen == 10 && strncasecmp(k, "Connection", 10) == 0) return 1;
    if (klen == 14 && strncasecmp(k, "Content-Length", 14) == 0) return 1;
    if (klen == 17 && strncasecmp(k, "Transfer-Encoding", 17) == 0) return 1;
    if (klen == 10 && strncasecmp(k, "Keep-Alive", 10) == 0) return 1;
    if (klen == 7 && strncasecmp(k, "Upgrade", 7) == 0) return 1;
    return 0;
}

int she_fastcgi_parse_cgi_response(const char *raw, size_t len,
                                   int *status_out, char *reason_out, size_t reason_max,
                                   char *hdrs_out, size_t hdrs_max,
                                   const char **body_out, size_t *body_len_out) {
    if (!raw || !status_out || !body_out || !body_len_out) return -1;

    *status_out = 200;
    if (reason_out && reason_max > 0) snprintf(reason_out, reason_max, "OK");
    if (hdrs_out && hdrs_max > 0) hdrs_out[0] = '\0';

    size_t hdr_end_idx = 0;
    size_t sep_len = 0;
    for (size_t i = 0; i < len; i++) {
        if (i + 3 < len && raw[i] == '\r' && raw[i + 1] == '\n' &&
            raw[i + 2] == '\r' && raw[i + 3] == '\n') {
            hdr_end_idx = i;
            sep_len = 4;
            break;
        }
        if (i + 1 < len && raw[i] == '\n' && raw[i + 1] == '\n') {
            hdr_end_idx = i;
            sep_len = 2;
            break;
        }
    }

    if (sep_len == 0) {
        /* Tolerate raw non-CGI stdout only if upstream didn't emit a header block */
        return -1;
    }

    *body_out = raw + hdr_end_idx + sep_len;
    *body_len_out = len - (hdr_end_idx + sep_len);

    size_t out_off = 0;
    int has_content_type = 0;
    size_t pos = 0;
    while (pos < hdr_end_idx) {
        size_t line_end = pos;
        while (line_end < hdr_end_idx && raw[line_end] != '\n') {
            line_end++;
        }
        size_t eff_end = line_end;
        if (eff_end > pos && raw[eff_end - 1] == '\r') eff_end--;

        const char *line = raw + pos;
        size_t llen = eff_end - pos;
        const char *colon = (llen > 0) ? (const char *)memchr(line, ':', llen) : NULL;
        if (colon) {
            size_t klen = (size_t)(colon - line);
            const char *val = colon + 1;
            const char *l_end_ptr = line + llen;
            while (val < l_end_ptr && (*val == ' ' || *val == '\t')) val++;
            size_t vlen = (size_t)(l_end_ptr - val);
            while (vlen > 0 && (val[vlen - 1] == ' ' || val[vlen - 1] == '\t')) vlen--;

            if (klen == 6 && strncasecmp(line, "Status", 6) == 0 && vlen >= 3) {
                char code_buf[4] = { val[0], val[1], val[2], '\0' };
                if (isdigit((unsigned char)code_buf[0]) &&
                    isdigit((unsigned char)code_buf[1]) &&
                    isdigit((unsigned char)code_buf[2])) {
                    int parsed = atoi(code_buf);
                    if (parsed >= 100 && parsed <= 599) {
                        *status_out = parsed;
                        if (reason_out && reason_max > 0) {
                            const char *rstart = val + 3;
                            while (rstart < val + vlen && *rstart == ' ') rstart++;
                            size_t rlen = (size_t)((val + vlen) - rstart);
                            if (rlen > 0) {
                                size_t copy_len = rlen < reason_max - 1 ? rlen : reason_max - 1;
                                memcpy(reason_out, rstart, copy_len);
                                reason_out[copy_len] = '\0';
                            } else {
                                snprintf(reason_out, reason_max, "OK");
                            }
                        }
                    }
                }
            } else if (!is_hop_by_hop_cgi_header(line, klen)) {
                if (klen == 12 && strncasecmp(line, "Content-Type", 12) == 0) {
                    has_content_type = 1;
                }
                if (hdrs_out && hdrs_max > 0) {
                    int written = snprintf(hdrs_out + out_off, hdrs_max - out_off,
                                           "%.*s: %.*s\r\n",
                                           (int)klen, line, (int)vlen, val);
                    if (written > 0 && out_off + (size_t)written < hdrs_max) {
                        out_off += (size_t)written;
                    }
                }
            }
        }
        pos = line_end + 1;
    }

    if (!has_content_type && hdrs_out && hdrs_max > out_off) {
        snprintf(hdrs_out + out_off, hdrs_max - out_off, "Content-Type: text/html; charset=utf-8\r\n");
    }
    return 0;
}

static int parse_fcgi_backend_host_port(const char *backend,
                                       char *host_out, size_t host_sz,
                                       char *port_out, size_t port_sz) {
    if (!backend || !*backend || !host_out || !port_out) return -1;

    if (strncasecmp(backend, "unix:", 5) == 0) {
        const char *path = backend + 5;
        while (path[0] == '/' && path[1] == '/') path++;
        if (path[0] != '/') return -1;
        struct sockaddr_un sun_chk;
        size_t plen = strlen(path);
        if (plen < 2 || plen >= sizeof(sun_chk.sun_path)) return -1;
        if (5 + plen >= host_sz || port_sz < 5) return -1;
        memcpy(host_out, "unix:", 5);
        memcpy(host_out + 5, path, plen + 1);
        memcpy(port_out, "unix", 5);
        return 0;
    }

    const char *p = backend;
    if (strncasecmp(p, "fastcgi://", 10) == 0) p += 10;
    else if (strncasecmp(p, "tcp://", 6) == 0) p += 6;

    char clean[256];
    const char *slash = strchr(p, '/');
    size_t raw_len = slash ? (size_t)(slash - p) : strlen(p);
    if (raw_len == 0 || raw_len >= sizeof(clean)) return -1;
    memcpy(clean, p, raw_len);
    clean[raw_len] = '\0';
    p = clean;

    if (p[0] == '[') {
        const char *cb = strchr(p + 1, ']');
        if (!cb || cb == p + 1) return -1;
        size_t hlen = (size_t)(cb - (p + 1));
        if (hlen >= host_sz) return -1;
        memcpy(host_out, p + 1, hlen);
        host_out[hlen] = '\0';
        if (cb[1] == ':') snprintf(port_out, port_sz, "%s", cb + 2);
        else if (cb[1] == '\0') snprintf(port_out, port_sz, "9000");
        else return -1;
    } else {
        const char *colon = strrchr(p, ':');
        if (colon) {
            size_t hlen = (size_t)(colon - p);
            if (hlen == 0 || hlen >= host_sz) return -1;
            memcpy(host_out, p, hlen);
            host_out[hlen] = '\0';
            snprintf(port_out, port_sz, "%s", colon + 1);
        } else {
            size_t plen = strlen(p);
            if (plen == 0 || plen >= host_sz) return -1;
            memcpy(host_out, p, plen + 1);
            snprintf(port_out, port_sz, "9000");
        }
    }

    char *endp = NULL;
    long port_val = strtol(port_out, &endp, 10);
    if (!port_out[0] || !endp || *endp != '\0' || port_val <= 0 || port_val > 65535) {
        return -1;
    }
    return 0;
}

static void fcgi_format_addr(const char *host, const char *port, char *out, size_t out_sz) {
    if (!out || out_sz == 0) return;
    if (strcmp(port, "unix") == 0 && strncmp(host, "unix:", 5) == 0) {
        snprintf(out, out_sz, "%s", host);
    } else if (strchr(host, ':') != NULL) {
        snprintf(out, out_sz, "[%s]:%s", host, port);
    } else {
        snprintf(out, out_sz, "%s:%s", host, port);
    }
}

int she_fastcgi_parse_backend_list(const char *raw_list,
                                   she_fcgi_backend_spec_t *out, int max_out) {
    if (!raw_list || !out || max_out <= 0) return 0;
    int count = 0;
    const char *p = raw_list;
    while (*p != '\0' && count < max_out) {
        while (*p == ' ' || *p == '\t' || *p == ',') p++;
        if (*p == '\0') break;
        const char *start = p;
        while (*p != '\0' && *p != ',') p++;
        const char *end = p;
        while (end > start && (end[-1] == ' ' || end[-1] == '\t')) end--;
        size_t len = (size_t)(end - start);
        if (len == 0 || len >= 256) continue;
        char token[256];
        memcpy(token, start, len);
        token[len] = '\0';

        char host[128] = {0};
        char port[16] = {0};
        if (parse_fcgi_backend_host_port(token, host, sizeof(host), port, sizeof(port)) == 0) {
            snprintf(out[count].host, sizeof(out[count].host), "%s", host);
            snprintf(out[count].port, sizeof(out[count].port), "%s", port);
            fcgi_format_addr(host, port, out[count].addr, sizeof(out[count].addr));
            count++;
        }
    }
    return count;
}

static void fcgi_sync_backends(const char *raw_list) {
    const char *src = raw_list ? raw_list : "";
    if (strcmp(g_fcgi_backends_raw, src) == 0 && (src[0] == '\0' || g_fcgi_backend_count > 0)) {
        return;
    }
    snprintf(g_fcgi_backends_raw, sizeof(g_fcgi_backends_raw), "%s", src);
    memset(g_fcgi_backends, 0, sizeof(g_fcgi_backends));
    g_fcgi_backend_count = 0;
    g_fcgi_rr_idx = 0;
    if (src[0] == '\0') return;

    she_fcgi_backend_spec_t specs[SHE_FCGI_MAX_BACKENDS];
    int n = she_fastcgi_parse_backend_list(src, specs, SHE_FCGI_MAX_BACKENDS);
    for (int i = 0; i < n; i++) {
        snprintf(g_fcgi_backends[i].host, sizeof(g_fcgi_backends[i].host), "%s", specs[i].host);
        snprintf(g_fcgi_backends[i].port, sizeof(g_fcgi_backends[i].port), "%s", specs[i].port);
        snprintf(g_fcgi_backends[i].addr, sizeof(g_fcgi_backends[i].addr), "%s", specs[i].addr);
    }
    g_fcgi_backend_count = n;
}

static int fcgi_fail_cooldown(const she_server_t *srv) {
    if (srv && srv->config.fastcgi_fail_cooldown_sec > 0) {
        return srv->config.fastcgi_fail_cooldown_sec;
    }
    return SHE_FCGI_DEFAULT_COOLDOWN_S;
}

static void fcgi_mark_backend_failed(const she_server_t *srv, int idx) {
    if (idx < 0 || idx >= g_fcgi_backend_count) return;
    time_t now = time(NULL);
    int cooldown = fcgi_fail_cooldown(srv);
    if (g_fcgi_backends[idx].unhealthy_until <= now) {
        g_fcgi_circuit_opens++;
    }
    g_fcgi_backends[idx].errors++;
    g_fcgi_backends[idx].unhealthy_until = now + cooldown;
}

static void fcgi_mark_backend_healthy(int idx) {
    if (idx < 0 || idx >= g_fcgi_backend_count) return;
    g_fcgi_backends[idx].unhealthy_until = 0;
}

static int fcgi_pick_next_backend(uint32_t tried_mask) {
    if (g_fcgi_backend_count <= 0) return -1;
    time_t now = time(NULL);

    uint32_t start = g_fcgi_rr_idx % (uint32_t)g_fcgi_backend_count;
    for (int off = 0; off < g_fcgi_backend_count; off++) {
        int idx = (int)((start + (uint32_t)off) % (uint32_t)g_fcgi_backend_count);
        if (tried_mask & (1U << (unsigned)idx)) continue;
        if (g_fcgi_backends[idx].unhealthy_until <= now) {
            g_fcgi_rr_idx = (uint32_t)((idx + 1) % g_fcgi_backend_count);
            return idx;
        }
    }

    int best = -1;
    time_t best_until = 0;
    for (int i = 0; i < g_fcgi_backend_count; i++) {
        if (tried_mask & (1U << (unsigned)i)) continue;
        if (best < 0 || g_fcgi_backends[i].unhealthy_until < best_until) {
            best = i;
            best_until = g_fcgi_backends[i].unhealthy_until;
        }
    }
    if (best >= 0) {
        g_fcgi_rr_idx = (uint32_t)((best + 1) % g_fcgi_backend_count);
    }
    return best;
}

static int fcgi_dial_backend(she_server_t *srv, const char *host, const char *port, int *connected_imm_out) {
    if (connected_imm_out) *connected_imm_out = 0;

    if (host && port && strcmp(port, "unix") == 0 && strncmp(host, "unix:", 5) == 0) {
        const char *sock_path = host + 5;
        struct sockaddr_un sun;
        size_t plen = strlen(sock_path);
        if (plen == 0 || sock_path[0] != '/' || plen >= sizeof(sun.sun_path)) {
            return -1;
        }
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) return -1;
        if (srv && fd >= srv->max_con_fds) {
            close(fd);
            return -1;
        }
        memset(&sun, 0, sizeof(sun));
        sun.sun_family = AF_UNIX;
        memcpy(sun.sun_path, sock_path, plen + 1);
        int rc = connect(fd, (struct sockaddr *)&sun, (socklen_t)sizeof(sun));
        if (rc == 0) {
            if (connected_imm_out) *connected_imm_out = 1;
            return fd;
        } else if (errno == EINPROGRESS) {
            if (connected_imm_out) *connected_imm_out = 0;
            return fd;
        }
        close(fd);
        return -1;
    }

    struct addrinfo hints;
    struct addrinfo *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) {
        return -1;
    }

    int ufd = -1;
    for (struct addrinfo *rp = res; rp != NULL; rp = rp->ai_next) {
        int fd = socket(rp->ai_family, rp->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, rp->ai_protocol);
        if (fd < 0) continue;
        if (srv && fd >= srv->max_con_fds) {
            close(fd);
            continue;
        }
        she_net_set_tcp_nodelay(fd);
        int rc = connect(fd, rp->ai_addr, rp->ai_addrlen);
        if (rc == 0) {
            ufd = fd;
            if (connected_imm_out) *connected_imm_out = 1;
            break;
        } else if (errno == EINPROGRESS) {
            ufd = fd;
            if (connected_imm_out) *connected_imm_out = 0;
            break;
        }
        close(fd);
    }
    freeaddrinfo(res);
    return ufd;
}

static int fcgi_select_and_dial(she_server_t *srv, uint32_t *tried_mask_io,
                                int count_failover_on_retry, int *idx_out,
                                int *fd_out, int *connected_imm_out) {
    int attempts = 0;
    uint32_t mask = tried_mask_io ? *tried_mask_io : 0;
    while (1) {
        int idx = fcgi_pick_next_backend(mask);
        if (idx < 0) break;
        mask |= (1U << (unsigned)idx);

        int conn_imm = 0;
        int ufd = fcgi_dial_backend(srv, g_fcgi_backends[idx].host, g_fcgi_backends[idx].port, &conn_imm);
        if (ufd >= 0) {
            if (attempts > 0 || count_failover_on_retry) {
                g_fcgi_failovers++;
            }
            g_fcgi_backends[idx].requests++;
            if (tried_mask_io) *tried_mask_io = mask;
            if (idx_out) *idx_out = idx;
            if (fd_out) *fd_out = ufd;
            if (connected_imm_out) *connected_imm_out = conn_imm;
            return 0;
        }
        fcgi_mark_backend_failed(srv, idx);
        attempts++;
    }
    if (tried_mask_io) *tried_mask_io = mask;
    return -1;
}

static void fcgi_free_ctx(she_fcgi_ctx_t *ctx) {
    if (!ctx) return;
    if (ctx->upstream_fd >= 0) {
        if (ctx->srv && ctx->srv->ev) {
            she_fdevent_unregister(ctx->srv->ev, ctx->upstream_fd);
        }
        close(ctx->upstream_fd);
        ctx->upstream_fd = -1;
    }
    if (ctx->send_buf) {
        she_buffer_free(ctx->send_buf);
        ctx->send_buf = NULL;
    }
    if (ctx->recv_buf) {
        she_buffer_free(ctx->recv_buf);
        ctx->recv_buf = NULL;
    }
    if (ctx->stdout_buf) {
        she_buffer_free(ctx->stdout_buf);
        ctx->stdout_buf = NULL;
    }
    if (ctx->stderr_buf) {
        she_buffer_free(ctx->stderr_buf);
        ctx->stderr_buf = NULL;
    }
    if (g_fcgi_active_sessions > 0) g_fcgi_active_sessions--;
    free(ctx);
}

void she_fastcgi_cleanup_connection(she_server_t *srv, she_connection_t *con) {
    (void)srv;
    if (!con || !con->fcgi_ctx) return;
    she_fcgi_ctx_t *ctx = (she_fcgi_ctx_t *)con->fcgi_ctx;
    con->fcgi_ctx = NULL;
    fcgi_free_ctx(ctx);
}

static void fcgi_finish_with_error(she_fcgi_ctx_t *ctx, int status) {
    if (!ctx || !ctx->srv || !ctx->con) return;
    she_server_t *srv = ctx->srv;
    she_connection_t *con = ctx->con;

    if (status == 502 || status == 504) {
        fcgi_mark_backend_failed(srv, ctx->backend_idx);
    }
    she_stats_inc_fcgi_err(srv);
    con->fcgi_ctx = NULL;
    fcgi_free_ctx(ctx);

    if (!con->is_http2) con->keep_alive = 0;
    she_generate_error_response(srv, con, status);
    she_stats_inc_status(srv, status);
    if (con->is_http2) {
        she_http2_complete_async_stream(srv, con);
    }
    con->state = SHE_CON_STATE_RESPONSE_START;
    she_connection_state_machine(srv, con);
}

int she_fastcgi_check_timeout(she_server_t *srv, she_connection_t *con, time_t now, int timeout_sec) {
    if (!srv || !con || !con->fcgi_ctx) return 0;
    she_fcgi_ctx_t *ctx = (she_fcgi_ctx_t *)con->fcgi_ctx;
    int limit = timeout_sec > 0 ? timeout_sec : 10;
    if ((now - ctx->last_activity) >= limit) {
        fcgi_finish_with_error(ctx, 504);
        return 1;
    }
    return 0;
}

static void fcgi_finish_with_response(she_fcgi_ctx_t *ctx) {
    if (!ctx || !ctx->srv || !ctx->con) return;
    she_server_t *srv = ctx->srv;
    she_connection_t *con = ctx->con;

    const char *raw = she_buffer_cstr(ctx->stdout_buf);
    size_t raw_len = she_buffer_len(ctx->stdout_buf);

    int status = 200;
    char reason[64] = "OK";
    char cgi_hdrs[4096] = {0};
    const char *body = NULL;
    size_t body_len = 0;

    if (she_fastcgi_parse_cgi_response(raw, raw_len, &status, reason, sizeof(reason),
                                       cgi_hdrs, sizeof(cgi_hdrs), &body, &body_len) != 0) {
        fcgi_finish_with_error(ctx, 502);
        return;
    }

    con->http_status = status;
    she_stats_inc_status(srv, status);

    she_buffer_reset(con->response_headers);
    she_chunkqueue_reset(con->write_queue);

    time_t now = time(NULL);
    struct tm tm;
    gmtime_r(&now, &tm);
    char date_buf[64];
    strftime(date_buf, sizeof(date_buf), "%a, %d %b %Y %H:%M:%S GMT", &tm);

    fcgi_mark_backend_healthy(ctx->backend_idx);

    she_buffer_append_printf(con->response_headers,
        "HTTP/1.1 %d %s\r\n"
        "Date: %s\r\n"
        "Server: %s\r\n"
        "X-FastCGI-Gateway: SHE-FCGI/1.0\r\n"
        "X-FastCGI-Backend: %s\r\n"
        "%s"
        "Content-Length: %zu\r\n",
        status, reason[0] ? reason : "OK",
        date_buf,
        srv->config.server_tag,
        ctx->target_addr[0] ? ctx->target_addr : srv->config.fastcgi_backend,
        cgi_hdrs,
        body_len);

    if (srv->security) {
        she_security_append_headers(srv->security, con);
    }

    she_buffer_append_printf(con->response_headers,
        "Connection: %s\r\n\r\n",
        con->keep_alive ? "keep-alive" : "close");

    she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
    if (con->request.method != SHE_HTTP_METHOD_HEAD && body_len > 0 && body) {
        she_chunkqueue_append_mem(con->write_queue, body, body_len);
    }

    con->fcgi_ctx = NULL;
    fcgi_free_ctx(ctx);

    if (con->is_http2) {
        she_http2_complete_async_stream(srv, con);
    }
    con->state = SHE_CON_STATE_RESPONSE_START;
    she_connection_state_machine(srv, con);
}

static int fcgi_consume_records(she_fcgi_ctx_t *ctx) {
    while (she_buffer_len(ctx->recv_buf) >= sizeof(fcgi_header_t)) {
        const uint8_t *buf = (const uint8_t *)she_buffer_cstr(ctx->recv_buf);
        size_t avail = she_buffer_len(ctx->recv_buf);

        fcgi_header_t hdr;
        memcpy(&hdr, buf, sizeof(hdr));
        if (hdr.version != FCGI_VERSION_1) {
            return -1;
        }
        uint16_t clen = ntohs(hdr.contentLength);
        size_t rec_len = sizeof(fcgi_header_t) + (size_t)clen + (size_t)hdr.paddingLength;
        if (avail < rec_len) {
            break;
        }

        const char *payload = (const char *)(buf + sizeof(fcgi_header_t));
        if (hdr.type == FCGI_STDOUT) {
            if (clen > 0) {
                if (she_buffer_len(ctx->stdout_buf) + clen > SHE_FCGI_MAX_RESP_BYTES) {
                    return -1;
                }
                she_buffer_append_string_len(ctx->stdout_buf, payload, clen);
            }
        } else if (hdr.type == FCGI_STDERR) {
            if (clen > 0 && she_buffer_len(ctx->stderr_buf) + clen <= 65536) {
                she_buffer_append_string_len(ctx->stderr_buf, payload, clen);
            }
        } else if (hdr.type == FCGI_END_REQUEST) {
            if (clen >= sizeof(fcgi_end_request_body_t)) {
                fcgi_end_request_body_t end_body;
                memcpy(&end_body, payload, sizeof(end_body));
                ctx->app_status = ntohl(end_body.appStatus);
                ctx->protocol_status = end_body.protocolStatus;
            }
            ctx->end_received = 1;
            she_buffer_consume(ctx->recv_buf, rec_len);
            return 1;
        }

        she_buffer_consume(ctx->recv_buf, rec_len);
    }
    return 0;
}

static void fcgi_fdevent_handler(void *context, int revents);

static int fcgi_try_failover(she_fcgi_ctx_t *ctx) {
    if (!ctx || !ctx->srv || !ctx->con) return 0;
    fcgi_mark_backend_failed(ctx->srv, ctx->backend_idx);

    if (ctx->con->request.method != SHE_HTTP_METHOD_GET &&
        ctx->con->request.method != SHE_HTTP_METHOD_HEAD) {
        return 0;
    }

    int new_idx = -1;
    int new_fd = -1;
    int conn_imm = 0;
    if (fcgi_select_and_dial(ctx->srv, &ctx->tried_mask, 1, &new_idx, &new_fd, &conn_imm) != 0) {
        return 0;
    }

    if (ctx->upstream_fd >= 0) {
        she_fdevent_unregister(ctx->srv->ev, ctx->upstream_fd);
        close(ctx->upstream_fd);
    }
    ctx->upstream_fd = new_fd;
    ctx->backend_idx = new_idx;
    snprintf(ctx->target_addr, sizeof(ctx->target_addr), "%s", g_fcgi_backends[new_idx].addr);
    ctx->send_offset = 0;
    ctx->end_received = 0;
    ctx->app_status = 0;
    ctx->protocol_status = 0;
    she_buffer_reset(ctx->recv_buf);
    she_buffer_reset(ctx->stdout_buf);
    she_buffer_reset(ctx->stderr_buf);
    ctx->state = conn_imm ? SHE_FCGI_STATE_SENDING : SHE_FCGI_STATE_CONNECTING;
    ctx->last_activity = time(NULL);

    if (she_fdevent_register(ctx->srv->ev, new_fd, fcgi_fdevent_handler, ctx) != 0) {
        close(new_fd);
        ctx->upstream_fd = -1;
        return 0;
    }
    she_fdevent_event_set(ctx->srv->ev, new_fd, SHE_FDEVENT_OUT);
    return 1;
}

static void fcgi_fdevent_handler(void *context, int revents) {
    she_fcgi_ctx_t *ctx = (she_fcgi_ctx_t *)context;
    if (!ctx || !ctx->srv || !ctx->con) return;

    if (ctx->state == SHE_FCGI_STATE_CONNECTING) {
        if (revents & (SHE_FDEVENT_ERR | SHE_FDEVENT_HUP | SHE_FDEVENT_OUT)) {
            int so_err = 0;
            socklen_t len = sizeof(so_err);
            if (getsockopt(ctx->upstream_fd, SOL_SOCKET, SO_ERROR, &so_err, &len) != 0 || so_err != 0) {
                if (fcgi_try_failover(ctx)) return;
                fcgi_finish_with_error(ctx, 502);
                return;
            }
            ctx->state = SHE_FCGI_STATE_SENDING;
            ctx->last_activity = time(NULL);
            ctx->con->state_timestamp = ctx->last_activity;
        }
    }

    if (ctx->state == SHE_FCGI_STATE_SENDING) {
        const char *buf = she_buffer_cstr(ctx->send_buf);
        size_t total = she_buffer_len(ctx->send_buf);
        while (ctx->send_offset < total) {
            ssize_t sent = send(ctx->upstream_fd, buf + ctx->send_offset,
                                total - ctx->send_offset, MSG_DONTWAIT | MSG_NOSIGNAL);
            if (sent > 0) {
                ctx->send_offset += (size_t)sent;
                ctx->last_activity = time(NULL);
                ctx->con->state_timestamp = ctx->last_activity;
            } else if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                she_fdevent_event_set(ctx->srv->ev, ctx->upstream_fd, SHE_FDEVENT_OUT);
                return;
            } else {
                if (fcgi_try_failover(ctx)) return;
                fcgi_finish_with_error(ctx, 502);
                return;
            }
        }
        ctx->state = SHE_FCGI_STATE_READING;
        she_fdevent_event_set(ctx->srv->ev, ctx->upstream_fd, SHE_FDEVENT_IN);
    }

    if (ctx->state == SHE_FCGI_STATE_READING) {
        char tmp[SHE_FCGI_READ_BUF_SIZE];
        while (1) {
            ssize_t n = recv(ctx->upstream_fd, tmp, sizeof(tmp), 0);
            if (n > 0) {
                if (she_buffer_len(ctx->recv_buf) + (size_t)n > SHE_FCGI_MAX_RESP_BYTES) {
                    fcgi_finish_with_error(ctx, 502);
                    return;
                }
                she_buffer_append_string_len(ctx->recv_buf, tmp, (size_t)n);
                ctx->last_activity = time(NULL);
                ctx->con->state_timestamp = ctx->last_activity;

                int rc = fcgi_consume_records(ctx);
                if (rc < 0) {
                    fcgi_finish_with_error(ctx, 502);
                    return;
                } else if (rc > 0) {
                    fcgi_finish_with_response(ctx);
                    return;
                }
            } else if (n == 0) {
                int rc = fcgi_consume_records(ctx);
                if (rc < 0 || !ctx->end_received) {
                    if (she_buffer_len(ctx->recv_buf) == 0 && she_buffer_len(ctx->stdout_buf) == 0 &&
                        fcgi_try_failover(ctx)) {
                        return;
                    }
                    fcgi_finish_with_error(ctx, 502);
                    return;
                }
                fcgi_finish_with_response(ctx);
                return;
            } else {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break;
                }
                if (she_buffer_len(ctx->recv_buf) == 0 && she_buffer_len(ctx->stdout_buf) == 0 &&
                    fcgi_try_failover(ctx)) {
                    return;
                }
                fcgi_finish_with_error(ctx, 502);
                return;
            }
        }
    }
}

static she_handler_t mod_fastcgi_serve_status_or_diag(she_server_t *srv, she_connection_t *con, int is_status_ep) {
    she_buffer_t *stream = she_buffer_init_size(1024);
    if (!stream) return SHE_HANDLER_ERROR;
    she_fastcgi_build_request_stream(srv, con, 1, stream);

    const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
    int is_json = (query && strstr(query, "json") != NULL);

    she_server_stats_t snap;
    she_stats_snapshot(srv, &snap);

    const char *fpath = srv->config.fastcgi_path[0] ? srv->config.fastcgi_path : "/fastcgi";
    const char *backend = srv->config.fastcgi_backend[0] ? srv->config.fastcgi_backend : "";
    const char *mode = (srv->config.fastcgi_enabled && backend[0] != '\0')
                       ? "nonblocking-epoll-fastcgi-tcp"
                       : "framing-diagnostic-no-backend";

    she_buffer_t *body = she_buffer_init_size(2048);
    if (!body) {
        she_buffer_free(stream);
        return SHE_HANDLER_ERROR;
    }

    if (is_json || is_status_ep) {
        fcgi_sync_backends(backend);
        int cooldown = fcgi_fail_cooldown(srv);
        time_t now_ts = time(NULL);
        if (is_json) {
            she_buffer_append_printf(body,
                "{\n"
                "  \"module\": \"mod_fastcgi\",\n"
                "  \"protocol\": \"FastCGI/1.0\",\n"
                "  \"mode\": \"%s\",\n"
                "  \"load_balancer\": \"round-robin\",\n"
                "  \"status\": \"%s\",\n"
                "  \"fastcgi_enabled\": %s,\n"
                "  \"fastcgi_path\": \"%s\",\n"
                "  \"fastcgi_backend\": \"%s\",\n"
                "  \"active_sessions\": %u,\n"
                "  \"fail_cooldown_sec\": %d,\n"
                "  \"failovers_total\": %llu,\n"
                "  \"circuit_opens_total\": %llu,\n"
                "  \"total_requests\": %llu,\n"
                "  \"upstream_errors\": %llu,\n"
                "  \"role\": \"FCGI_RESPONDER\",\n"
                "  \"backends\": [",
                mode,
                srv->config.fastcgi_enabled ? "READY" : "DISABLED",
                srv->config.fastcgi_enabled ? "true" : "false",
                fpath,
                backend[0] ? backend : "unconfigured",
                g_fcgi_active_sessions,
                cooldown,
                (unsigned long long)g_fcgi_failovers,
                (unsigned long long)g_fcgi_circuit_opens,
                (unsigned long long)snap.fcgi_requests,
                (unsigned long long)snap.fcgi_errors);
            for (int i = 0; i < g_fcgi_backend_count; i++) {
                time_t rem = (g_fcgi_backends[i].unhealthy_until > now_ts)
                             ? (g_fcgi_backends[i].unhealthy_until - now_ts) : 0;
                she_buffer_append_printf(body,
                    "%s\n    {\"address\": \"%s\", \"healthy\": %s, \"requests\": %llu, \"errors\": %llu, \"cooldown_remaining_sec\": %lld}",
                    (i == 0) ? "" : ",",
                    g_fcgi_backends[i].addr,
                    (rem == 0) ? "true" : "false",
                    (unsigned long long)g_fcgi_backends[i].requests,
                    (unsigned long long)g_fcgi_backends[i].errors,
                    (long long)rem);
            }
            she_buffer_append_printf(body,
                "\n  ],\n"
                "  \"upstream_framing\": {\n"
                "    \"record_type\": 1,\n"
                "    \"record_name\": \"FCGI_BEGIN_REQUEST\",\n"
                "    \"request_id\": 1,\n"
                "    \"encoded_stream_bytes\": %zu\n"
                "  },\n"
                "  \"cgi_environment\": {\n"
                "    \"REQUEST_METHOD\": \"%s\",\n"
                "    \"REQUEST_URI\": \"%s\",\n"
                "    \"SERVER_SOFTWARE\": \"%s\",\n"
                "    \"REMOTE_ADDR\": \"%s\"\n"
                "  }\n"
                "}\n",
                she_buffer_len(stream),
                she_http_method_to_str(con->request.method),
                she_buffer_cstr(con->request.uri_raw),
                srv->config.server_tag,
                con->client_ip
            );
        } else {
            she_buffer_append_printf(body,
                "<!DOCTYPE html><html><head><title>SHE FastCGI 1.0 Gateway</title>\n"
                "<style>body{font-family:sans-serif;background:#0b0f19;color:#f1f5f9;padding:40px;margin:0;}"
                ".box{max-width:720px;margin:0 auto;background:#111827;border:1px solid #1f2937;border-radius:12px;padding:24px;}"
                "pre{background:#030712;padding:14px;border-radius:8px;border:1px solid #334155;color:#38bdf8;font-family:monospace;}</style></head>\n"
                "<body><div class=\"box\">\n"
                "<h2 style=\"color:#38bdf8;margin-top:0;\">SHE FastCGI 1.0 Gateway (mod_fastcgi)</h2>\n"
                "<pre>Mode:             %s\n"
                "FastCGI Path:     %s\n"
                "Backend Target:   %s\n"
                "Active Sessions:  %u\n"
                "Total Requests:   %llu\n"
                "Upstream Errors:  %llu\n"
                "Encoded Stream:   %zu bytes</pre>\n"
                "<p><a href=\"%s?json=1\" style=\"color:#38bdf8;\">View JSON Telemetry</a></p>\n"
                "</div></body></html>\n",
                mode, fpath, backend[0] ? backend : "unconfigured (local diagnostic mode)",
                g_fcgi_active_sessions,
                (unsigned long long)snap.fcgi_requests,
                (unsigned long long)snap.fcgi_errors,
                she_buffer_len(stream),
                is_status_ep ? "/fastcgi-status" : "/fastcgi"
            );
        }
    } else {
        she_buffer_append_printf(body,
            "<!DOCTYPE html>\n"
            "<html><head><title>SHE FastCGI Subsystem</title>\n"
            "<style>body{font-family:sans-serif;background:#0b0f19;color:#f1f5f9;padding:40px;margin:0;}"
            ".box{max-width:700px;margin:0 auto;background:#111827;border:1px solid #1f2937;border-radius:12px;padding:24px;}"
            "pre{background:#030712;padding:14px;border-radius:8px;border:1px solid #334155;color:#38bdf8;font-family:monospace;}</style></head>\n"
            "<body><div class=\"box\">\n"
            "<h2 style=\"color:#38bdf8;margin-top:0;\">SHE FastCGI 1.0 Gateway Protocol (mod_fastcgi)</h2>\n"
            "<p>Binary upstream framing engine ready (set <code>fastcgi.backend = \"127.0.0.1:9000\"</code> in she.conf for live upstream dispatch):</p>\n"
            "<pre>"
            "FCGI_Header {\n"
            "  version:        FCGI_VERSION_1 (1)\n"
            "  type:           FCGI_BEGIN_REQUEST (1)\n"
            "  requestId:      1\n"
            "  role:           FCGI_RESPONDER\n"
            "  stream_bytes:   %zu bytes\n"
            "  REQUEST_METHOD: %s\n"
            "  SERVER_SOFTWARE:%s\n"
            "  REMOTE_ADDR:    %s\n"
            "}</pre>\n"
            "<p><a href=\"/fastcgi?json=1\" style=\"color:#38bdf8;\">View JSON Response</a></p>\n"
            "</div></body></html>\n",
            she_buffer_len(stream),
            she_http_method_to_str(con->request.method),
            srv->config.server_tag,
            con->client_ip
        );
    }

    con->http_status = 200;
    she_stats_inc_status(srv, 200);
    she_buffer_reset(con->response_headers);
    she_chunkqueue_reset(con->write_queue);

    time_t now = time(NULL);
    struct tm tm;
    gmtime_r(&now, &tm);
    char date_buf[64];
    strftime(date_buf, sizeof(date_buf), "%a, %d %b %Y %H:%M:%S GMT", &tm);

    she_buffer_append_printf(con->response_headers,
        "HTTP/1.1 200 OK\r\n"
        "Date: %s\r\n"
        "Server: %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n",
        date_buf,
        srv->config.server_tag,
        is_json ? "application/json; charset=utf-8" : "text/html; charset=utf-8",
        she_buffer_len(body));

    if (srv->security) {
        she_security_append_headers(srv->security, con);
    }
    she_buffer_append_printf(con->response_headers,
        "Connection: %s\r\n\r\n",
        con->keep_alive ? "keep-alive" : "close");

    she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
    if (con->request.method != SHE_HTTP_METHOD_HEAD) {
        she_chunkqueue_append_buffer(con->write_queue, body);
    }

    she_buffer_free(stream);
    she_buffer_free(body);

    con->state = SHE_CON_STATE_RESPONSE_START;
    return SHE_HANDLER_FINISHED;
}

static she_handler_t mod_fastcgi_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)p_data;
    const char *uri = she_buffer_cstr(con->request.uri_path);
    if (!uri) return SHE_HANDLER_GO_ON;

    if (strcmp(uri, "/fastcgi-status") == 0) {
        return mod_fastcgi_serve_status_or_diag(srv, con, 1);
    }

    const char *fpath = srv->config.fastcgi_path[0] ? srv->config.fastcgi_path : "/fastcgi";
    size_t flen = strlen(fpath);
    int matches = (strcmp(uri, fpath) == 0 ||
                   (strncmp(uri, fpath, flen) == 0 && uri[flen] == '/'));
    if (!matches) {
        return SHE_HANDLER_GO_ON;
    }

    if (!srv->config.fastcgi_enabled || srv->config.fastcgi_backend[0] == '\0') {
        if (strcmp(uri, "/fastcgi") == 0 || strcmp(uri, fpath) == 0) {
            return mod_fastcgi_serve_status_or_diag(srv, con, 0);
        }
        return SHE_HANDLER_GO_ON;
    }

    fcgi_sync_backends(srv->config.fastcgi_backend);
    if (g_fcgi_backend_count <= 0) {
        she_stats_inc_fcgi_err(srv);
        if (!con->is_http2) con->keep_alive = 0;
        she_generate_error_response(srv, con, 502);
        she_stats_inc_status(srv, 502);
        con->state = SHE_CON_STATE_RESPONSE_START;
        return SHE_HANDLER_FINISHED;
    }

    uint32_t tried_mask = 0;
    int backend_idx = -1;
    int ufd = -1;
    int connected_immediately = 0;

    if (fcgi_select_and_dial(srv, &tried_mask, 0, &backend_idx, &ufd, &connected_immediately) != 0) {
        she_stats_inc_fcgi_err(srv);
        if (!con->is_http2) con->keep_alive = 0;
        she_generate_error_response(srv, con, 502);
        she_stats_inc_status(srv, 502);
        con->state = SHE_CON_STATE_RESPONSE_START;
        return SHE_HANDLER_FINISHED;
    }

    she_fcgi_ctx_t *ctx = (she_fcgi_ctx_t *)calloc(1, sizeof(she_fcgi_ctx_t));
    if (!ctx) {
        close(ufd);
        return SHE_HANDLER_ERROR;
    }
    ctx->upstream_fd = ufd;
    ctx->backend_idx = backend_idx;
    ctx->tried_mask = tried_mask;
    snprintf(ctx->target_addr, sizeof(ctx->target_addr), "%s", g_fcgi_backends[backend_idx].addr);
    ctx->state = connected_immediately ? SHE_FCGI_STATE_SENDING : SHE_FCGI_STATE_CONNECTING;
    ctx->srv = srv;
    ctx->con = con;
    ctx->send_buf = she_buffer_init_size(2048);
    ctx->recv_buf = she_buffer_init_size(4096);
    ctx->stdout_buf = she_buffer_init_size(4096);
    ctx->stderr_buf = she_buffer_init_size(512);
    ctx->last_activity = time(NULL);
    g_fcgi_active_sessions++;

    if (!ctx->send_buf || !ctx->recv_buf || !ctx->stdout_buf || !ctx->stderr_buf ||
        she_fastcgi_build_request_stream(srv, con, 1, ctx->send_buf) != 0) {
        fcgi_free_ctx(ctx);
        return SHE_HANDLER_ERROR;
    }

    if (she_fdevent_register(srv->ev, ufd, fcgi_fdevent_handler, ctx) != 0) {
        fcgi_free_ctx(ctx);
        she_stats_inc_fcgi_err(srv);
        if (!con->is_http2) con->keep_alive = 0;
        she_generate_error_response(srv, con, 502);
        she_stats_inc_status(srv, 502);
        con->state = SHE_CON_STATE_RESPONSE_START;
        return SHE_HANDLER_FINISHED;
    }

    she_stats_inc_fcgi_req(srv);
    con->fcgi_ctx = ctx;

    she_fdevent_event_set(srv->ev, con->fd, 0);
    she_fdevent_event_set(srv->ev, ufd, SHE_FDEVENT_OUT);

    return SHE_HANDLER_FINISHED;
}

she_plugin_t *mod_fastcgi_plugin_init(void) {
    static she_plugin_t p;
    memset(&p, 0, sizeof(p));
    p.version = 1;
    p.name = "mod_fastcgi";
    p.description = "SHE Real Non-Blocking FastCGI 1.0 TCP Upstream Gateway";
    p.handle_subrequest_start = mod_fastcgi_subrequest_start;
    return &p;
}
