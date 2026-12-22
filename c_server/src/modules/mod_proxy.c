#include "modules/mod_proxy.h"
#include "modules/mod_http2.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "net/she_net.h"
#include "security/she_security.h"
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define SHE_PROXY_MAX_RESP_BYTES (4 * 1024 * 1024)
#define SHE_PROXY_READ_BUF_SIZE  8192

typedef enum {
    SHE_PROXY_STATE_CONNECTING = 0,
    SHE_PROXY_STATE_SENDING_REQ,
    SHE_PROXY_STATE_READING_RESP
} she_proxy_state_t;

typedef struct {
    int upstream_fd;
    she_proxy_state_t state;
    she_server_t *srv;
    she_connection_t *con;
    she_buffer_t *send_buf;
    size_t send_offset;
    she_buffer_t *recv_buf;
    size_t hdr_len;
    int upstream_headers_parsed;
    int upstream_status;
    off_t upstream_content_length;
    int upstream_chunked;
    time_t last_activity;
} she_proxy_ctx_t;

static uint64_t g_proxy_upstream_errors = 0;
static uint32_t g_proxy_active_sessions = 0;

static void proxy_free_ctx(she_proxy_ctx_t *ctx) {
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
    if (g_proxy_active_sessions > 0) {
        g_proxy_active_sessions--;
    }
    free(ctx);
}

void she_proxy_cleanup_connection(she_server_t *srv, she_connection_t *con) {
    (void)srv;
    if (!con || !con->proxy_ctx) return;
    she_proxy_ctx_t *ctx = (she_proxy_ctx_t *)con->proxy_ctx;
    con->proxy_ctx = NULL;
    proxy_free_ctx(ctx);
}

static void proxy_finish_with_error(she_proxy_ctx_t *ctx, int status) {
    if (!ctx || !ctx->srv || !ctx->con) return;
    she_server_t *srv = ctx->srv;
    she_connection_t *con = ctx->con;

    g_proxy_upstream_errors++;
    con->proxy_ctx = NULL;
    proxy_free_ctx(ctx);

    con->keep_alive = 0;
    she_generate_error_response(srv, con, status);
    she_stats_inc_status(srv, status);
    if (con->is_http2) {
        she_http2_complete_async_stream(srv, con);
    }
    con->state = SHE_CON_STATE_RESPONSE_START;
    she_connection_state_machine(srv, con);
}

int she_proxy_check_timeout(she_server_t *srv, she_connection_t *con, time_t now, int timeout_sec) {
    if (!srv || !con || !con->proxy_ctx) return 0;
    she_proxy_ctx_t *ctx = (she_proxy_ctx_t *)con->proxy_ctx;
    int limit = timeout_sec > 0 ? timeout_sec : 10;
    if ((now - ctx->last_activity) >= limit) {
        proxy_finish_with_error(ctx, 504);
        return 1;
    }
    return 0;
}

static int parse_backend_host_port(const char *backend, char *host_out, size_t host_sz, char *port_out, size_t port_sz) {
    if (!backend || !*backend || !host_out || !port_out) return -1;

    /* Strip optional scheme prefix (e.g. http://) if user supplied one */
    const char *p = backend;
    if (strncasecmp(p, "http://", 7) == 0) {
        p += 7;
    }

    if (p[0] == '[') {
        const char *close_b = strchr(p + 1, ']');
        if (!close_b || close_b == p + 1) return -1;
        size_t hlen = (size_t)(close_b - (p + 1));
        if (hlen >= host_sz) return -1;
        memcpy(host_out, p + 1, hlen);
        host_out[hlen] = '\0';

        if (close_b[1] == ':') {
            snprintf(port_out, port_sz, "%s", close_b + 2);
        } else if (close_b[1] == '\0') {
            snprintf(port_out, port_sz, "80");
        } else {
            return -1;
        }
    } else {
        const char *colon = strrchr(p, ':');
        if (colon) {
            size_t hlen = (size_t)(colon - p);
            if (hlen == 0 || hlen >= host_sz) return -1;
            memcpy(host_out, p, hlen);
            host_out[hlen] = '\0';
            snprintf(port_out, port_sz, "%s", colon + 1);
        } else {
            snprintf(host_out, host_sz, "%s", p);
            snprintf(port_out, port_sz, "80");
        }
    }

    char *slash = strchr(port_out, '/');
    if (slash) *slash = '\0';

    char *endp = NULL;
    long port_val = strtol(port_out, &endp, 10);
    if (!port_out[0] || !endp || *endp != '\0' || port_val <= 0 || port_val > 65535) {
        return -1;
    }
    return 0;
}

static const char *find_header_block_end(const char *data, size_t len, size_t *hdr_len_out) {
    if (!data || len < 4) return NULL;
    for (size_t i = 0; i + 3 < len; i++) {
        if (data[i] == '\r' && data[i + 1] == '\n' && data[i + 2] == '\r' && data[i + 3] == '\n') {
            if (hdr_len_out) *hdr_len_out = i + 4;
            return data + i + 4;
        }
    }
    return NULL;
}

static int is_hop_by_hop_request_header(const char *name) {
    if (!name) return 1;
    return strcasecmp(name, "Connection") == 0 ||
           strcasecmp(name, "Keep-Alive") == 0 ||
           strcasecmp(name, "Proxy-Connection") == 0 ||
           strcasecmp(name, "TE") == 0 ||
           strcasecmp(name, "Trailer") == 0 ||
           strcasecmp(name, "Transfer-Encoding") == 0 ||
           strcasecmp(name, "Upgrade") == 0 ||
           strcasecmp(name, "Host") == 0 ||
           strcasecmp(name, "Content-Length") == 0 ||
           strcasecmp(name, "Authorization") == 0 ||
           strcasecmp(name, "Proxy-Authorization") == 0 ||
           strcasecmp(name, "X-Forwarded-For") == 0 ||
           strcasecmp(name, "X-Forwarded-Host") == 0 ||
           strcasecmp(name, "X-Forwarded-Proto") == 0 ||
           strcasecmp(name, "X-SSL-Client-Verify") == 0 ||
           strcasecmp(name, "X-SSL-Client-DN") == 0 ||
           strcasecmp(name, "X-SSL-Client-SPIFFE") == 0 ||
           strcasecmp(name, "X-SSL-Client-SHA256") == 0;
}

static int is_hop_by_hop_response_header(const char *key_start, size_t key_len) {
    if (!key_start || key_len == 0) return 1;
    if (key_len == 10 && strncasecmp(key_start, "Connection", 10) == 0) return 1;
    if (key_len == 10 && strncasecmp(key_start, "Keep-Alive", 10) == 0) return 1;
    if (key_len == 16 && strncasecmp(key_start, "Proxy-Connection", 16) == 0) return 1;
    if (key_len == 7 && strncasecmp(key_start, "Upgrade", 7) == 0) return 1;
    if (key_len == 2 && strncasecmp(key_start, "TE", 2) == 0) return 1;
    if (key_len == 7 && strncasecmp(key_start, "Trailer", 7) == 0) return 1;
    return 0;
}

static int parse_upstream_response_headers(she_proxy_ctx_t *ctx) {
    const char *raw = she_buffer_cstr(ctx->recv_buf);
    size_t len = she_buffer_len(ctx->recv_buf);
    size_t hdr_len = 0;

    if (!find_header_block_end(raw, len, &hdr_len)) {
        return 0;
    }

    const char *line_end = strstr(raw, "\r\n");
    if (!line_end || (size_t)(line_end - raw) >= hdr_len) {
        return -1;
    }
    if (strncasecmp(raw, "HTTP/1.", 7) != 0) {
        return -1;
    }
    const char *sp = memchr(raw, ' ', (size_t)(line_end - raw));
    if (!sp) return -1;
    while (sp < line_end && *sp == ' ') sp++;
    if (sp + 3 > line_end) return -1;

    char code_buf[4] = { sp[0], sp[1], sp[2], '\0' };
    for (int i = 0; i < 3; i++) {
        if (code_buf[i] < '0' || code_buf[i] > '9') return -1;
    }
    int status = atoi(code_buf);
    if (status < 100 || status > 599) return -1;

    ctx->hdr_len = hdr_len;
    ctx->upstream_status = status;
    ctx->upstream_content_length = -1;
    ctx->upstream_chunked = 0;

    const char *cur = line_end + 2;
    const char *hdr_end = raw + hdr_len - 2;
    while (cur < hdr_end) {
        const char *next = strstr(cur, "\r\n");
        if (!next || next > hdr_end) break;
        if (next == cur) break;

        const char *colon = memchr(cur, ':', (size_t)(next - cur));
        if (colon) {
            size_t klen = (size_t)(colon - cur);
            const char *val = colon + 1;
            while (val < next && (*val == ' ' || *val == '\t')) val++;
            size_t vlen = (size_t)(next - val);
            while (vlen > 0 && (val[vlen - 1] == ' ' || val[vlen - 1] == '\t')) vlen--;

            if (klen == 14 && strncasecmp(cur, "Content-Length", 14) == 0) {
                char cl_buf[32];
                if (vlen == 0 || vlen >= sizeof(cl_buf)) return -1;
                memcpy(cl_buf, val, vlen);
                cl_buf[vlen] = '\0';
                char *endp = NULL;
                long long parsed_cl = strtoll(cl_buf, &endp, 10);
                if (!endp || *endp != '\0' || parsed_cl < 0) return -1;
                ctx->upstream_content_length = (off_t)parsed_cl;
            } else if (klen == 17 && strncasecmp(cur, "Transfer-Encoding", 17) == 0) {
                if (vlen >= 7 && strncasecmp(val, "chunked", 7) == 0) {
                    ctx->upstream_chunked = 1;
                }
            }
        }
        cur = next + 2;
    }

    ctx->upstream_headers_parsed = 1;
    return 1;
}

static int upstream_body_complete(const she_proxy_ctx_t *ctx) {
    if (!ctx || !ctx->upstream_headers_parsed) return 0;

    if (ctx->con && ctx->con->request.method == SHE_HTTP_METHOD_HEAD) {
        return 1;
    }
    if ((ctx->upstream_status >= 100 && ctx->upstream_status < 200) ||
        ctx->upstream_status == 204 ||
        ctx->upstream_status == 304) {
        return 1;
    }

    size_t total = she_buffer_len(ctx->recv_buf);
    size_t body_len = (total >= ctx->hdr_len) ? (total - ctx->hdr_len) : 0;

    if (!ctx->upstream_chunked && ctx->upstream_content_length >= 0) {
        return ((off_t)body_len >= ctx->upstream_content_length);
    }
    if (ctx->upstream_chunked) {
        const char *body = she_buffer_cstr(ctx->recv_buf) + ctx->hdr_len;
        if (body_len == 5 && memcmp(body, "0\r\n\r\n", 5) == 0) return 1;
        if (body_len >= 7 && memcmp(body + body_len - 7, "\r\n0\r\n\r\n", 7) == 0) return 1;
    }
    return 0;
}

static void proxy_finish_with_response(she_proxy_ctx_t *ctx) {
    if (!ctx || !ctx->srv || !ctx->con) return;
    she_server_t *srv = ctx->srv;
    she_connection_t *con = ctx->con;

    const char *raw = she_buffer_cstr(ctx->recv_buf);
    size_t total = she_buffer_len(ctx->recv_buf);
    size_t hdr_len = ctx->hdr_len;
    size_t body_len = (total > hdr_len) ? (total - hdr_len) : 0;
    if (!ctx->upstream_chunked && ctx->upstream_content_length >= 0 &&
        (off_t)body_len > ctx->upstream_content_length) {
        body_len = (size_t)ctx->upstream_content_length;
    }

    con->http_status = ctx->upstream_status;
    she_stats_inc_status(srv, con->http_status);

    she_buffer_reset(con->response_headers);
    she_chunkqueue_reset(con->write_queue);

    /* Preserve status line (normalized to HTTP/1.1) */
    const char *line_end = strstr(raw, "\r\n");
    const char *sp = line_end ? memchr(raw, ' ', (size_t)(line_end - raw)) : NULL;
    if (sp && line_end) {
        while (sp < line_end && *sp == ' ') sp++;
        she_buffer_append_string(con->response_headers, "HTTP/1.1 ");
        she_buffer_append_string_len(con->response_headers, sp, (size_t)(line_end - sp));
        she_buffer_append_string(con->response_headers, "\r\n");
    } else {
        she_buffer_append_printf(con->response_headers, "HTTP/1.1 %d OK\r\n", ctx->upstream_status);
    }

    int has_explicit_length = (ctx->upstream_content_length >= 0 || ctx->upstream_chunked);
    const char *cur = line_end ? (line_end + 2) : raw;
    const char *hdr_end = raw + hdr_len - 2;
    while (cur < hdr_end) {
        const char *next = strstr(cur, "\r\n");
        if (!next || next > hdr_end || next == cur) break;
        const char *colon = memchr(cur, ':', (size_t)(next - cur));
        if (colon) {
            size_t klen = (size_t)(colon - cur);
            if (!is_hop_by_hop_response_header(cur, klen)) {
                she_buffer_append_string_len(con->response_headers, cur, (size_t)(next - cur));
                she_buffer_append_string(con->response_headers, "\r\n");
            }
        }
        cur = next + 2;
    }

    if (!has_explicit_length &&
        con->request.method != SHE_HTTP_METHOD_HEAD &&
        ctx->upstream_status != 204 &&
        ctx->upstream_status != 304) {
        she_buffer_append_printf(con->response_headers, "Content-Length: %zu\r\n", body_len);
    }

    const char *backend = srv->config.proxy_backend[0] ? srv->config.proxy_backend : "127.0.0.1:3000";
    she_buffer_append_printf(con->response_headers,
        "X-Proxy-Engine: %s\r\n"
        "X-Proxy-Backend: %s\r\n",
        srv->config.server_tag,
        backend);

    if (srv->security) {
        she_security_append_headers(srv->security, con);
    }

    she_buffer_append_printf(con->response_headers,
        "Connection: %s\r\n\r\n",
        con->keep_alive ? "keep-alive" : "close");

    she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
    if (con->request.method != SHE_HTTP_METHOD_HEAD && body_len > 0) {
        she_chunkqueue_append_mem(con->write_queue, raw + hdr_len, body_len);
    }

    con->proxy_ctx = NULL;
    proxy_free_ctx(ctx);

    if (con->is_http2) {
        she_http2_complete_async_stream(srv, con);
    }
    con->state = SHE_CON_STATE_RESPONSE_START;
    she_connection_state_machine(srv, con);
}

static void proxy_fdevent_handler(void *context, int revents) {
    she_proxy_ctx_t *ctx = (she_proxy_ctx_t *)context;
    if (!ctx || !ctx->srv || !ctx->con) return;

    if (ctx->state == SHE_PROXY_STATE_CONNECTING) {
        if (revents & (SHE_FDEVENT_ERR | SHE_FDEVENT_HUP | SHE_FDEVENT_OUT)) {
            int so_err = 0;
            socklen_t len = sizeof(so_err);
            if (getsockopt(ctx->upstream_fd, SOL_SOCKET, SO_ERROR, &so_err, &len) != 0 || so_err != 0) {
                proxy_finish_with_error(ctx, 502);
                return;
            }
            ctx->state = SHE_PROXY_STATE_SENDING_REQ;
            ctx->last_activity = time(NULL);
            ctx->con->state_timestamp = ctx->last_activity;
        }
    }

    if (ctx->state == SHE_PROXY_STATE_SENDING_REQ) {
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
                proxy_finish_with_error(ctx, 502);
                return;
            }
        }
        ctx->state = SHE_PROXY_STATE_READING_RESP;
        she_fdevent_event_set(ctx->srv->ev, ctx->upstream_fd, SHE_FDEVENT_IN);
    }

    if (ctx->state == SHE_PROXY_STATE_READING_RESP) {
        char tmp[SHE_PROXY_READ_BUF_SIZE];
        while (1) {
            ssize_t n = recv(ctx->upstream_fd, tmp, sizeof(tmp), 0);
            if (n > 0) {
                if (she_buffer_len(ctx->recv_buf) + (size_t)n > SHE_PROXY_MAX_RESP_BYTES) {
                    proxy_finish_with_error(ctx, 502);
                    return;
                }
                she_buffer_append_string_len(ctx->recv_buf, tmp, (size_t)n);
                ctx->last_activity = time(NULL);
                ctx->con->state_timestamp = ctx->last_activity;

                if (!ctx->upstream_headers_parsed) {
                    int parsed = parse_upstream_response_headers(ctx);
                    if (parsed < 0) {
                        proxy_finish_with_error(ctx, 502);
                        return;
                    }
                }
                if (upstream_body_complete(ctx)) {
                    proxy_finish_with_response(ctx);
                    return;
                }
            } else if (n == 0) {
                if (!ctx->upstream_headers_parsed) {
                    int parsed = parse_upstream_response_headers(ctx);
                    if (parsed <= 0) {
                        proxy_finish_with_error(ctx, 502);
                        return;
                    }
                }
                proxy_finish_with_response(ctx);
                return;
            } else {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break;
                }
                proxy_finish_with_error(ctx, 502);
                return;
            }
        }
    }
}

static she_handler_t mod_proxy_serve_status(she_server_t *srv, she_connection_t *con) {
    con->http_status = 200;
    she_stats_inc_status(srv, 200);
    she_server_stats_t snap;
    she_stats_snapshot(srv, &snap);

    she_buffer_reset(con->response_headers);
    she_chunkqueue_reset(con->write_queue);

    time_t now = time(NULL);
    struct tm tm;
    gmtime_r(&now, &tm);
    char date_buf[64];
    strftime(date_buf, sizeof(date_buf), "%a, %d %b %Y %H:%M:%S GMT", &tm);

    const char *backend = srv->config.proxy_backend[0] ? srv->config.proxy_backend : "127.0.0.1:3000";
    const char *prefix = srv->config.proxy_path[0] ? srv->config.proxy_path : "/proxy";
    int is_json = (con->request.uri_query && strstr(she_buffer_cstr(con->request.uri_query), "json"));

    char body[2048];
    int body_len;
    if (is_json) {
        body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"module\": \"mod_proxy\",\n"
            "  \"mode\": \"nonblocking-epoll-reverse-proxy\",\n"
            "  \"status\": \"%s\",\n"
            "  \"proxy_path\": \"%s\",\n"
            "  \"upstream_backend\": \"%s\",\n"
            "  \"active_upstream_sessions\": %u,\n"
            "  \"total_proxied_requests\": %llu,\n"
            "  \"upstream_errors\": %llu\n"
            "}\n",
            srv->config.proxy_enabled ? "online" : "disabled",
            prefix,
            backend,
            g_proxy_active_sessions,
            (unsigned long long)snap.requests_proxied,
            (unsigned long long)g_proxy_upstream_errors);
    } else {
        body_len = snprintf(body, sizeof(body),
            "<!DOCTYPE html><html><head><title>SHE Reverse Proxy Diagnostics</title>\n"
            "<style>body{font-family:sans-serif;background:#0b0f19;color:#f1f5f9;padding:40px;}"
            ".card{max-width:720px;margin:0 auto;background:#111827;border:1px solid #3b82f6;border-radius:12px;padding:28px;}"
            "pre{background:#030712;padding:14px;border-radius:8px;border:1px solid #1e3a8a;color:#93c5fd;font-family:monospace;}</style>"
            "</head><body><div class=\"card\">\n"
            "<h2 style=\"color:#60a5fa;margin-top:0;\">SHE Non-Blocking Reverse Proxy (mod_proxy)</h2>\n"
            "<pre>Proxy Prefix:     %s\nUpstream Target:  %s\nActive Sessions:  %u\nProxied Requests: %llu\nUpstream Errors:  %llu</pre>\n"
            "<p><a href=\"/proxy-status?json=1\" style=\"color:#60a5fa;\">View JSON Telemetry</a></p>\n"
            "</div></body></html>\n",
            prefix, backend, g_proxy_active_sessions,
            (unsigned long long)snap.requests_proxied,
            (unsigned long long)g_proxy_upstream_errors);
    }

    she_buffer_append_printf(con->response_headers,
        "HTTP/1.1 200 OK\r\n"
        "Date: %s\r\n"
        "Server: %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %d\r\n",
        date_buf,
        srv->config.server_tag,
        is_json ? "application/json; charset=utf-8" : "text/html; charset=utf-8",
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
    return SHE_HANDLER_FINISHED;
}

static she_handler_t mod_proxy_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)p_data;
    const char *uri = she_buffer_cstr(con->request.uri_path);
    if (!uri) return SHE_HANDLER_GO_ON;

    if (strcmp(uri, "/proxy-status") == 0) {
        return mod_proxy_serve_status(srv, con);
    }

    const char *prefix = (srv->config.proxy_enabled && srv->config.proxy_path[0] != '\0')
                         ? srv->config.proxy_path : "/proxy";
    size_t plen = strlen(prefix);
    size_t matched_len = 0;

    if (strncmp(uri, prefix, plen) == 0 && (uri[plen] == '\0' || uri[plen] == '/')) {
        matched_len = plen;
    } else if (strncmp(uri, "/upstream", 9) == 0 && (uri[9] == '\0' || uri[9] == '/')) {
        matched_len = 9;
    } else {
        return SHE_HANDLER_GO_ON;
    }

    if (!srv->config.proxy_enabled) {
        return SHE_HANDLER_GO_ON;
    }

    const char *backend = srv->config.proxy_backend[0] ? srv->config.proxy_backend : "127.0.0.1:3000";
    char target_host[128] = {0};
    char target_port[16] = {0};
    if (parse_backend_host_port(backend, target_host, sizeof(target_host), target_port, sizeof(target_port)) != 0) {
        g_proxy_upstream_errors++;
        if (!con->is_http2) con->keep_alive = 0;
        she_generate_error_response(srv, con, 502);
        she_stats_inc_status(srv, 502);
        con->state = SHE_CON_STATE_RESPONSE_START;
        return SHE_HANDLER_FINISHED;
    }

    struct addrinfo hints;
    struct addrinfo *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(target_host, target_port, &hints, &res) != 0 || !res) {
        g_proxy_upstream_errors++;
        if (!con->is_http2) con->keep_alive = 0;
        she_generate_error_response(srv, con, 502);
        she_stats_inc_status(srv, 502);
        con->state = SHE_CON_STATE_RESPONSE_START;
        return SHE_HANDLER_FINISHED;
    }

    int ufd = -1;
    int connected_immediately = 0;
    for (struct addrinfo *rp = res; rp != NULL; rp = rp->ai_next) {
        int fd = socket(rp->ai_family, rp->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, rp->ai_protocol);
        if (fd < 0) continue;
        if (fd >= srv->max_con_fds) {
            close(fd);
            continue;
        }
        she_net_set_tcp_nodelay(fd);
        int rc = connect(fd, rp->ai_addr, rp->ai_addrlen);
        if (rc == 0) {
            ufd = fd;
            connected_immediately = 1;
            break;
        } else if (errno == EINPROGRESS) {
            ufd = fd;
            connected_immediately = 0;
            break;
        }
        close(fd);
    }
    freeaddrinfo(res);

    if (ufd < 0) {
        g_proxy_upstream_errors++;
        if (!con->is_http2) con->keep_alive = 0;
        she_generate_error_response(srv, con, 502);
        she_stats_inc_status(srv, 502);
        con->state = SHE_CON_STATE_RESPONSE_START;
        return SHE_HANDLER_FINISHED;
    }

    she_proxy_ctx_t *ctx = (she_proxy_ctx_t *)calloc(1, sizeof(she_proxy_ctx_t));
    if (!ctx) {
        close(ufd);
        return SHE_HANDLER_ERROR;
    }
    ctx->upstream_fd = ufd;
    ctx->state = connected_immediately ? SHE_PROXY_STATE_SENDING_REQ : SHE_PROXY_STATE_CONNECTING;
    ctx->srv = srv;
    ctx->con = con;
    ctx->send_buf = she_buffer_init_size(2048);
    ctx->recv_buf = she_buffer_init_size(4096);
    ctx->upstream_content_length = -1;
    ctx->last_activity = time(NULL);
    g_proxy_active_sessions++;

    if (!ctx->send_buf || !ctx->recv_buf) {
        proxy_free_ctx(ctx);
        return SHE_HANDLER_ERROR;
    }

    /* Build upstream HTTP/1.1 request */
    const char *suffix = uri + matched_len;
    const char *upstream_path = (suffix[0] != '\0') ? suffix : "/";
    const char *query = she_buffer_cstr(con->request.uri_query);
    const char *method_str = she_http_method_to_str(con->request.method);
    const char *client_host = she_buffer_cstr(con->request.host);
    if (!client_host || !*client_host) client_host = backend;

    she_buffer_append_printf(ctx->send_buf, "%s %s", method_str, upstream_path);
    if (query && *query) {
        she_buffer_append_printf(ctx->send_buf, "?%s", query);
    }
    she_buffer_append_printf(ctx->send_buf,
        " HTTP/1.1\r\n"
        "Host: %s\r\n"
        "X-Forwarded-For: %s\r\n"
        "X-Forwarded-Host: %s\r\n"
        "X-Forwarded-Proto: %s\r\n"
        "X-Proxy-Engine: %s\r\n"
        "Connection: close\r\n",
        client_host,
        con->client_ip[0] ? con->client_ip : "127.0.0.1",
        client_host,
        con->is_tls ? "https" : "http",
        srv->config.server_tag);
    if (con->is_tls) {
        she_buffer_append_printf(ctx->send_buf, "X-SSL-Client-Verify: %s\r\n",
                                 con->mtls_verified ? "SUCCESS" : "NONE");
        if (con->mtls_verified) {
            if (con->mtls_subject[0]) {
                she_buffer_append_printf(ctx->send_buf, "X-SSL-Client-DN: %s\r\n", con->mtls_subject);
            }
            if (con->mtls_spiffe_id[0]) {
                she_buffer_append_printf(ctx->send_buf, "X-SSL-Client-SPIFFE: %s\r\n", con->mtls_spiffe_id);
            }
            if (con->mtls_fingerprint[0]) {
                she_buffer_append_printf(ctx->send_buf, "X-SSL-Client-SHA256: %s\r\n", con->mtls_fingerprint);
            }
        }
    }

    for (size_t i = 0; i < con->request.header_count; i++) {
        const char *k = she_buffer_cstr(con->request.headers[i].key);
        const char *v = she_buffer_cstr(con->request.headers[i].value);
        if (!k || !v || is_hop_by_hop_request_header(k)) continue;
        she_buffer_append_printf(ctx->send_buf, "%s: %s\r\n", k, v);
    }

    size_t body_len = con->request_body ? she_buffer_len(con->request_body) : 0;
    if (body_len > 0) {
        she_buffer_append_printf(ctx->send_buf, "Content-Length: %zu\r\n\r\n", body_len);
        she_buffer_append_string_len(ctx->send_buf, she_buffer_cstr(con->request_body), body_len);
    } else {
        she_buffer_append_string(ctx->send_buf, "\r\n");
    }

    if (she_fdevent_register(srv->ev, ufd, proxy_fdevent_handler, ctx) != 0) {
        proxy_free_ctx(ctx);
        g_proxy_upstream_errors++;
        con->keep_alive = 0;
        she_generate_error_response(srv, con, 502);
        she_stats_inc_status(srv, 502);
        con->state = SHE_CON_STATE_RESPONSE_START;
        return SHE_HANDLER_FINISHED;
    }

    she_stats_inc_proxied(srv);
    con->proxy_ctx = ctx;

    /* Park client fd (errors/hangups still wake connection handler) while waiting on upstream */
    she_fdevent_event_set(srv->ev, con->fd, 0);
    she_fdevent_event_set(srv->ev, ufd, SHE_FDEVENT_OUT);

    return SHE_HANDLER_FINISHED;
}

she_plugin_t *mod_proxy_plugin_init(void) {
    static she_plugin_t p;
    memset(&p, 0, sizeof(p));
    p.version = 1;
    p.name = "mod_proxy";
    p.description = "SHE Real Non-Blocking Reverse Proxy & Upstream Gateway";
    p.handle_subrequest_start = mod_proxy_subrequest_start;
    return &p;
}
