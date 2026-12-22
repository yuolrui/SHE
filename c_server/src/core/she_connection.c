#include "core/she_connection.h"
#include "core/she_server.h"
#include "http/she_mime.h"
#include "net/she_net.h"
#include "modules/she_plugin.h"
#include "modules/mod_deflate.h"
#include "modules/mod_proxy.h"
#include "modules/mod_fastcgi.h"
#include "modules/mod_websocket.h"
#include "modules/mod_http2.h"
#include "modules/mod_ssl.h"
#include "security/she_security.h"
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <arpa/inet.h>
#include <inttypes.h>
#include <limits.h>
#include <strings.h>

#define SHE_READ_CHUNK_SIZE 4096
#define SHE_MAX_REQUEST_BODY_BYTES (4 * 1024 * 1024)

she_connection_t *she_connection_init(int client_fd, const struct sockaddr_storage *client_addr) {
    she_connection_t *con = (she_connection_t *)malloc(sizeof(she_connection_t));
    if (!con) return NULL;
    
    con->fd = client_fd;
    if (client_addr) {
        con->client_addr = *client_addr;
        if (client_addr->ss_family == AF_INET6) {
            const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)client_addr;
            if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
                inet_ntop(AF_INET, &sin6->sin6_addr.s6_addr[12], con->client_ip, sizeof(con->client_ip));
            } else {
                inet_ntop(AF_INET6, &sin6->sin6_addr, con->client_ip, sizeof(con->client_ip));
            }
            con->client_port = ntohs(sin6->sin6_port);
        } else if (client_addr->ss_family == AF_INET) {
            const struct sockaddr_in *sin = (const struct sockaddr_in *)client_addr;
            inet_ntop(AF_INET, &sin->sin_addr, con->client_ip, sizeof(con->client_ip));
            con->client_port = ntohs(sin->sin_port);
        } else {
            strcpy(con->client_ip, "unknown");
            con->client_port = 0;
        }
    } else {
        memset(&con->client_addr, 0, sizeof(con->client_addr));
        strcpy(con->client_ip, "127.0.0.1");
        con->client_port = 0;
    }
    
    con->state = SHE_CON_STATE_CONNECT;
    con->state_timestamp = time(NULL);
    con->request_start_time = con->state_timestamp;
    con->read_buf = she_buffer_init_size(4096);
    con->request_body = she_buffer_init_size(256);
    con->headers_parsed = 0;
    con->body_bytes_remaining = 0;
    she_http_request_init(&con->request);
    
    con->http_status = 0;
    con->response_headers = she_buffer_init_size(1024);
    con->write_queue = she_chunkqueue_init();
    
    con->keep_alive = 1;
    con->keep_alive_max_requests = 100;
    con->request_count = 0;
    con->auth_verified = 0;
    con->ssl = NULL;
    con->is_tls = 0;
    con->tls_handshake_done = 0;
    con->mtls_verified = 0;
    con->mtls_subject[0] = '\0';
    con->mtls_spiffe_id[0] = '\0';
    con->mtls_fingerprint[0] = '\0';
    con->proxy_ctx = NULL;
    con->fcgi_ctx = NULL;
    con->is_websocket = 0;
    con->ws_handshake_logged = 0;
    con->is_http2 = 0;
    con->h2_ctx = NULL;
    con->bytes_sent = 0;
    
    con->next = NULL;
    con->prev = NULL;
    
    return con;
}

void she_connection_reset(she_connection_t *con) {
    if (!con) return;
    if (con->fcgi_ctx) she_fastcgi_cleanup_connection(NULL, con);
    if (con->h2_ctx) she_http2_cleanup_connection(NULL, con);
    she_buffer_reset(con->read_buf);
    if (con->request_body) she_buffer_reset(con->request_body);
    con->headers_parsed = 0;
    con->body_bytes_remaining = 0;
    con->mtls_verified = 0;
    con->mtls_subject[0] = '\0';
    con->mtls_spiffe_id[0] = '\0';
    con->mtls_fingerprint[0] = '\0';
    con->is_websocket = 0;
    con->ws_handshake_logged = 0;
    con->is_http2 = 0;
    she_http_request_reset(&con->request);
    con->http_status = 0;
    she_buffer_reset(con->response_headers);
    she_chunkqueue_reset(con->write_queue);
    con->bytes_sent = 0;
}

static void she_connection_prepare_next_request(she_connection_t *con) {
    if (!con) return;
    if (con->request_body) she_buffer_reset(con->request_body);
    con->headers_parsed = 0;
    con->body_bytes_remaining = 0;
    con->is_websocket = 0;
    con->ws_handshake_logged = 0;
    she_http_request_reset(&con->request);
    con->http_status = 0;
    con->auth_verified = 0;
    she_buffer_reset(con->response_headers);
    she_chunkqueue_reset(con->write_queue);
    con->bytes_sent = 0;
    con->request_start_time = time(NULL);
}

void she_connection_free(she_connection_t *con) {
    if (!con) return;
    if (con->proxy_ctx) {
        she_proxy_cleanup_connection(NULL, con);
    }
    if (con->fcgi_ctx) {
        she_fastcgi_cleanup_connection(NULL, con);
    }
    if (con->h2_ctx) {
        she_http2_cleanup_connection(NULL, con);
    }
    if (con->ssl) {
        SSL_shutdown(con->ssl);
        SSL_free(con->ssl);
        con->ssl = NULL;
    }
    if (con->read_buf) she_buffer_free(con->read_buf);
    if (con->request_body) she_buffer_free(con->request_body);
    she_http_request_free(&con->request);
    if (con->response_headers) she_buffer_free(con->response_headers);
    if (con->write_queue) she_chunkqueue_free(con->write_queue);
    free(con);
}

const char *she_connection_state_to_str(she_con_state_t state) {
    switch (state) {
        case SHE_CON_STATE_CONNECT:         return "CONNECT";
        case SHE_CON_STATE_REQUEST_START:   return "REQUEST_START";
        case SHE_CON_STATE_READ:            return "READ";
        case SHE_CON_STATE_REQUEST_END:     return "REQUEST_END";
        case SHE_CON_STATE_HANDLE_REQUEST:  return "HANDLE_REQUEST";
        case SHE_CON_STATE_RESPONSE_START:  return "RESPONSE_START";
        case SHE_CON_STATE_WRITE:           return "WRITE";
        case SHE_CON_STATE_RESPONSE_END:    return "RESPONSE_END";
        case SHE_CON_STATE_ERROR:           return "ERROR";
        case SHE_CON_STATE_CLOSE:           return "CLOSE";
        default:                            return "UNKNOWN";
    }
}

static const char *she_http_status_reason(int status) {
    switch (status) {
        case 200: return "OK";
        case 206: return "Partial Content";
        case 301: return "Moved Permanently";
        case 304: return "Not Modified";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 408: return "Request Timeout";
        case 412: return "Precondition Failed";
        case 413: return "Payload Too Large";
        case 414: return "URI Too Long";
        case 416: return "Range Not Satisfiable";
        case 429: return "Too Many Requests";
        case 431: return "Request Header Fields Too Large";
        case 500: return "Internal Server Error";
        case 501: return "Not Implemented";
        case 502: return "Bad Gateway";
        case 504: return "Gateway Timeout";
        case 505: return "HTTP Version Not Supported";
        default:  return "Unknown";
    }
}

static void she_update_stats_status(she_server_t *srv, int status) {
    she_stats_inc_status(srv, status);
}

static void she_get_http_date(time_t t, char *buf, size_t max) {
    struct tm tm;
    gmtime_r(&t, &tm);
    strftime(buf, max, "%a, %d %b %Y %H:%M:%S GMT", &tm);
}

void she_generate_error_response(she_server_t *srv, she_connection_t *con, int status) {
    con->http_status = status;
    she_buffer_reset(con->response_headers);
    she_chunkqueue_reset(con->write_queue);
    
    char date_buf[64];
    she_get_http_date(time(NULL), date_buf, sizeof(date_buf));
    const char *reason = she_http_status_reason(status);
    
    char body[1024];
    int body_len = snprintf(body, sizeof(body),
        "<!DOCTYPE html>\n"
        "<html><head><title>%d %s</title></head>\n"
        "<body style=\"font-family:sans-serif;text-align:center;padding:50px;background:#0b0f19;color:#f1f5f9;\">\n"
        "<h1 style=\"color:#f43f5e;\">%d %s</h1>\n"
        "<hr style=\"border-color:#334155;max-width:500px;\">\n"
        "<p style=\"color:#94a3b8;\">%s</p>\n"
        "</body></html>\n",
        status, reason, status, reason, srv->config.server_tag);
    
    she_buffer_append_printf(con->response_headers,
        "HTTP/1.1 %d %s\r\n"
        "Date: %s\r\n"
        "Server: %s\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "Content-Length: %d\r\n",
        status, reason,
        date_buf,
        srv->config.server_tag,
        body_len);
        
    if (status == 429) {
        she_buffer_append_string(con->response_headers, "Retry-After: 1\r\n");
    } else if (status == 405) {
        she_buffer_append_string(con->response_headers, "Allow: GET, HEAD, OPTIONS\r\n");
    }
    
    /* Inject SHE security headers */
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
}

void she_format_etag(uint64_t inode, uint64_t size, time_t mtime, char *out, size_t out_sz) {
    if (!out || out_sz == 0) return;
    snprintf(out, out_sz, "\"%" PRIx64 "-%" PRIx64 "-%" PRIx64 "\"",
             inode, size, (uint64_t)mtime);
}

static void strip_weak_prefix(const char **p, size_t *len) {
    if (*len >= 2 && (*p)[0] == 'W' && (*p)[1] == '/') {
        *p += 2;
        *len -= 2;
    }
}

int she_etag_matches(const char *if_none_match, const char *etag) {
    if (!if_none_match || !etag || etag[0] == '\0') return 0;

    const char *tgt = etag;
    size_t tgt_len = strlen(etag);
    while (tgt_len > 0 && (*tgt == ' ' || *tgt == '\t')) { tgt++; tgt_len--; }
    while (tgt_len > 0 && (tgt[tgt_len - 1] == ' ' || tgt[tgt_len - 1] == '\t')) { tgt_len--; }
    strip_weak_prefix(&tgt, &tgt_len);
    if (tgt_len == 0) return 0;

    const char *p = if_none_match;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t' || *p == ',') p++;
        if (*p == '\0') break;

        const char *start = p;
        int in_quotes = 0;
        while (*p != '\0') {
            if (*p == '"') {
                in_quotes = !in_quotes;
            } else if (*p == ',' && !in_quotes) {
                break;
            }
            p++;
        }
        const char *end = p;
        while (end > start && (end[-1] == ' ' || end[-1] == '\t')) end--;
        size_t len = (size_t)(end - start);
        if (len == 1 && start[0] == '*') {
            return 1;
        }
        const char *tok = start;
        strip_weak_prefix(&tok, &len);
        if (len == tgt_len && memcmp(tok, tgt, tgt_len) == 0) {
            return 1;
        }
        if (*p == ',') p++;
    }
    return 0;
}

int she_etag_matches_strong(const char *if_match, const char *etag) {
    if (!if_match || !etag || etag[0] == '\0') return 0;

    const char *tgt = etag;
    size_t tgt_len = strlen(etag);
    while (tgt_len > 0 && (*tgt == ' ' || *tgt == '\t')) { tgt++; tgt_len--; }
    while (tgt_len > 0 && (tgt[tgt_len - 1] == ' ' || tgt[tgt_len - 1] == '\t')) { tgt_len--; }
    /* RFC 9110 §8.8.3.2: strong comparison fails if target ETag is weak */
    if (tgt_len == 0 || (tgt_len >= 2 && tgt[0] == 'W' && tgt[1] == '/')) return 0;

    const char *p = if_match;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t' || *p == ',') p++;
        if (*p == '\0') break;

        const char *start = p;
        int in_quotes = 0;
        while (*p != '\0') {
            if (*p == '"') {
                in_quotes = !in_quotes;
            } else if (*p == ',' && !in_quotes) {
                break;
            }
            p++;
        }
        const char *end = p;
        while (end > start && (end[-1] == ' ' || end[-1] == '\t')) end--;
        size_t len = (size_t)(end - start);
        if (len == 1 && start[0] == '*') {
            return 1;
        }
        if (len >= 2 && start[0] == 'W' && start[1] == '/') {
            if (*p == ',') p++;
            continue;
        }
        if (len == tgt_len && memcmp(start, tgt, tgt_len) == 0) {
            return 1;
        }
        if (*p == ',') p++;
    }
    return 0;
}

static int parse_http_month(const char *m) {
    static const char *const months[12] = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun",
        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
    };
    for (int i = 0; i < 12; i++) {
        if (strncmp(m, months[i], 3) == 0) return i;
    }
    return -1;
}

static int parse_fixed_digits(const char *s, int n) {
    int val = 0;
    for (int i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') return -1;
        val = val * 10 + (s[i] - '0');
    }
    return val;
}

static int parse_imf_fixdate(const char *hdr, time_t *out_time) {
    if (!hdr || !out_time) return -1;
    const char *p = hdr;
    while (*p == ' ' || *p == '\t') p++;

    /* Strictly parse RFC 9110 IMF-fixdate: "Sun, 06 Nov 1994 08:49:37 GMT" (29 chars) */
    const char *comma = strchr(p, ',');
    if (!comma || (size_t)(comma - p) != 3) return -1;
    p = comma + 1;
    if (*p != ' ') return -1;
    p++;
    if (strlen(p) < 24) return -1;

    int day = parse_fixed_digits(p, 2);
    if (day < 1 || day > 31 || p[2] != ' ') return -1;
    int mon = parse_http_month(p + 3);
    if (mon < 0 || p[6] != ' ') return -1;
    int year = parse_fixed_digits(p + 7, 4);
    if (year < 1970 || p[11] != ' ') return -1;
    int hour = parse_fixed_digits(p + 12, 2);
    if (hour < 0 || hour > 23 || p[14] != ':') return -1;
    int min = parse_fixed_digits(p + 15, 2);
    if (min < 0 || min > 59 || p[17] != ':') return -1;
    int sec = parse_fixed_digits(p + 18, 2);
    if (sec < 0 || sec > 60 || strncmp(p + 20, " GMT", 4) != 0) return -1;

    const char *tail = p + 24;
    while (*tail == ' ' || *tail == '\t') tail++;
    if (*tail != '\0') return -1;

    struct tm tm;
    memset(&tm, 0, sizeof(tm));
    tm.tm_mday = day;
    tm.tm_mon = mon;
    tm.tm_year = year - 1900;
    tm.tm_hour = hour;
    tm.tm_min = min;
    tm.tm_sec = sec;

    time_t t = timegm(&tm);
    if (t == (time_t)-1) return -1;
    *out_time = t;
    return 0;
}

int she_ims_not_modified(const char *ims_hdr, time_t file_mtime) {
    time_t ims_time = 0;
    if (parse_imf_fixdate(ims_hdr, &ims_time) != 0) return 0;
    return (file_mtime <= ims_time) ? 1 : 0;
}

int she_ius_precondition_ok(const char *ius_hdr, time_t file_mtime) {
    time_t ius_time = 0;
    /* RFC 9110 §13.1.4: ignore invalid HTTP-date */
    if (parse_imf_fixdate(ius_hdr, &ius_time) != 0) return 1;
    return (file_mtime <= ius_time) ? 1 : 0;
}

int she_if_range_matches(const char *if_range_hdr, const char *etag, time_t file_mtime) {
    if (!if_range_hdr || !etag || etag[0] == '\0') return 0;
    const char *p = if_range_hdr;
    while (*p == ' ' || *p == '\t') p++;
    size_t len = strlen(p);
    while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t')) len--;
    if (len == 0) return 0;

    /* RFC 9110 §13.1.5: weak entity-tags MUST NOT match If-Range */
    if (len >= 2 && p[0] == 'W' && p[1] == '/') {
        return 0;
    }
    if (p[0] == '"') {
        size_t elen = strlen(etag);
        return (len == elen && memcmp(p, etag, elen) == 0) ? 1 : 0;
    }

    time_t ir_time = 0;
    if (parse_imf_fixdate(if_range_hdr, &ir_time) != 0) {
        return 0;
    }
    return (file_mtime == ir_time) ? 1 : 0;
}

int she_connection_run_security_checks(she_server_t *srv, she_connection_t *con) {
    if (!srv || !con) return -1;

    /* 1. Security Check: Token-bucket IP Rate Limiting */
    if (srv->security && !she_security_check_rate_limit(srv->security, con->client_ip)) {
        she_generate_error_response(srv, con, 429);
        she_update_stats_status(srv, 429);
        she_stats_inc_rate_block(srv);
        con->keep_alive = 0;
        return -1;
    }

    /* 2. Security Check: Host Header Validation */
    if (srv->security && !she_security_validate_host(srv->security, she_buffer_cstr(con->request.host))) {
        she_generate_error_response(srv, con, 400);
        she_update_stats_status(srv, 400);
        she_stats_inc_host_rejection(srv);
        con->keep_alive = 0;
        return -1;
    }

    /* 3. Security Check: Request Smuggling Check */
    if (srv->security && she_security_check_smuggling(con) < 0) {
        she_generate_error_response(srv, con, 400);
        she_update_stats_status(srv, 400);
        con->keep_alive = 0;
        return -1;
    }

    /* 4. Security Check: Path Traversal / Illegal characters */
    if (!she_security_validate_uri(she_buffer_cstr(con->request.uri_raw))) {
        she_generate_error_response(srv, con, 403);
        she_update_stats_status(srv, 403);
        con->keep_alive = 0;
        return -1;
    }

    if (con->request.content_length > SHE_MAX_REQUEST_BODY_BYTES) {
        she_generate_error_response(srv, con, 413);
        con->keep_alive = 0;
        return -1;
    }

    return 0;
}

int she_connection_serve_static_response(she_server_t *srv, she_connection_t *con) {
    if (!srv || !con) return -1;

    if (con->request.method == SHE_HTTP_METHOD_OPTIONS) {
        char opt_date[64];
        she_get_http_date(time(NULL), opt_date, sizeof(opt_date));
        con->http_status = 204;
        she_update_stats_status(srv, 204);
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_printf(con->response_headers,
            "HTTP/1.1 204 No Content\r\n"
            "Date: %s\r\n"
            "Server: %s\r\n"
            "Allow: GET, HEAD, OPTIONS\r\n"
            "Accept-Ranges: bytes\r\n"
            "Content-Length: 0\r\n",
            opt_date,
            srv->config.server_tag);
        if (srv->security) {
            she_security_append_headers(srv->security, con);
        }
        she_buffer_append_printf(con->response_headers,
            "Connection: %s\r\n\r\n",
            con->keep_alive ? "keep-alive" : "close");
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        con->state = SHE_CON_STATE_RESPONSE_START;
        return 0;
    }

    if (con->request.method != SHE_HTTP_METHOD_GET &&
        con->request.method != SHE_HTTP_METHOD_HEAD) {
        con->keep_alive = 0;
        she_generate_error_response(srv, con, 405);
        she_update_stats_status(srv, 405);
        con->state = SHE_CON_STATE_RESPONSE_START;
        return 0;
    }

    /* Determine effective document root (vhost override or global) */
    const char *docroot = srv->config.document_root;
    if (!she_buffer_is_empty(con->request.vhost_docroot)) {
        docroot = she_buffer_cstr(con->request.vhost_docroot);
    }

    const char *uri_path = she_buffer_cstr(con->request.uri_path);
    char full_path[2048];
    snprintf(full_path, sizeof(full_path), "%s%s", docroot, uri_path ? uri_path : "/");

    struct stat st;
    if (stat(full_path, &st) != 0) {
        she_generate_error_response(srv, con, 404);
        she_update_stats_status(srv, 404);
        con->state = SHE_CON_STATE_RESPONSE_START;
        return 0;
    }

    /* Directory index resolution */
    if (S_ISDIR(st.st_mode)) {
        char index_path[2048];
        size_t path_len = strlen(full_path);
        if (path_len + 16 >= sizeof(index_path)) {
            she_generate_error_response(srv, con, 414);
            con->state = SHE_CON_STATE_RESPONSE_START;
            return 0;
        }
        memcpy(index_path, full_path, path_len);
        if (path_len > 0 && index_path[path_len - 1] == '/') {
            memcpy(index_path + path_len, "index.html", 11);
        } else {
            memcpy(index_path + path_len, "/index.html", 12);
        }

        if (stat(index_path, &st) == 0 && S_ISREG(st.st_mode)) {
            snprintf(full_path, sizeof(full_path), "%s", index_path);
        } else {
            she_generate_error_response(srv, con, 403);
            she_update_stats_status(srv, 403);
            con->state = SHE_CON_STATE_RESPONSE_START;
            return 0;
        }
    }

    if (!S_ISREG(st.st_mode)) {
        she_generate_error_response(srv, con, 403);
        she_update_stats_status(srv, 403);
        con->state = SHE_CON_STATE_RESPONSE_START;
        return 0;
    }

    /* Prevent symlink escapes outside the effective document root */
    {
        char real_root[PATH_MAX];
        char real_target[PATH_MAX];
        if (!realpath(docroot, real_root) || !realpath(full_path, real_target)) {
            she_generate_error_response(srv, con, 403);
            she_update_stats_status(srv, 403);
            con->state = SHE_CON_STATE_RESPONSE_START;
            return 0;
        }
        size_t rlen = strlen(real_root);
        while (rlen > 1 && real_root[rlen - 1] == '/') rlen--;
        int inside = (strncmp(real_target, real_root, rlen) == 0 &&
                      (real_target[rlen] == '\0' || real_target[rlen] == '/' ||
                       (rlen == 1 && real_root[0] == '/')));
        if (!inside) {
            she_generate_error_response(srv, con, 403);
            she_update_stats_status(srv, 403);
            con->state = SHE_CON_STATE_RESPONSE_START;
            return 0;
        }
    }

    int file_fd = open(full_path, O_RDONLY);
    if (file_fd < 0) {
        she_generate_error_response(srv, con, 403);
        she_update_stats_status(srv, 403);
        con->state = SHE_CON_STATE_RESPONSE_START;
        return 0;
    }

    /* HTTP Range request handling */
    off_t file_size = st.st_size;
    off_t range_start = 0;
    off_t range_len = file_size;
    int is_range = 0;

    char cur_date[64], mod_date[64], etag[96];
    she_get_http_date(time(NULL), cur_date, sizeof(cur_date));
    she_get_http_date(st.st_mtime, mod_date, sizeof(mod_date));
    she_format_etag((uint64_t)st.st_ino, (uint64_t)file_size, st.st_mtime, etag, sizeof(etag));
    const char *mime = she_mime_type_get(full_path);
    int is_compressible = (srv->config.deflate_enabled && she_deflate_is_compressible_mime(mime));

    /* RFC 9110 §13.2.2 Step 1 & 2: If-Match / If-Unmodified-Since -> 412 */
    {
        const char *im = she_http_request_get_header(&con->request, "If-Match");
        const char *ius = she_http_request_get_header(&con->request, "If-Unmodified-Since");
        int precondition_failed = 0;
        if (im && im[0] != '\0') {
            if (!she_etag_matches_strong(im, etag)) {
                precondition_failed = 1;
            }
        } else if (ius && ius[0] != '\0') {
            if (!she_ius_precondition_ok(ius, st.st_mtime)) {
                precondition_failed = 1;
            }
        }
        if (precondition_failed) {
            close(file_fd);
            con->http_status = 412;
            she_update_stats_status(srv, 412);
            she_buffer_reset(con->response_headers);
            she_chunkqueue_reset(con->write_queue);
            she_buffer_append_printf(con->response_headers,
                "HTTP/1.1 412 Precondition Failed\r\n"
                "Date: %s\r\n"
                "Server: %s\r\n"
                "ETag: %s\r\n"
                "Last-Modified: %s\r\n"
                "Content-Length: 0\r\n",
                cur_date,
                srv->config.server_tag,
                etag,
                mod_date);
            if (srv->security) {
                she_security_append_headers(srv->security, con);
            }
            she_buffer_append_printf(con->response_headers,
                "Connection: %s\r\n\r\n",
                con->keep_alive ? "keep-alive" : "close");
            she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
            con->state = SHE_CON_STATE_RESPONSE_START;
            return 0;
        }
    }

    if (con->request.has_range) {
        const char *if_range = she_http_request_get_header(&con->request, "If-Range");
        int allow_range = 1;
        if (if_range && if_range[0] != '\0') {
            allow_range = she_if_range_matches(if_range, etag, st.st_mtime);
        }
        if (allow_range) {
            int range_bad = con->request.invalid_range || file_size <= 0;
            if (!range_bad && con->request.range_start >= 0) {
                range_start = con->request.range_start;
                if (range_start >= file_size) {
                    range_bad = 1;
                } else if (con->request.range_end >= 0) {
                    if (con->request.range_end < range_start) {
                        range_bad = 1;
                    } else {
                        off_t eff_end = (con->request.range_end < file_size)
                                        ? con->request.range_end
                                        : (file_size - 1);
                        range_len = eff_end - range_start + 1;
                    }
                } else {
                    range_len = file_size - range_start;
                }
            } else if (!range_bad) {
                if (con->request.range_end <= 0) {
                    range_bad = 1;
                } else {
                    range_len = con->request.range_end;
                    if (range_len > file_size) range_len = file_size;
                    range_start = file_size - range_len;
                }
            }

            if (range_bad || range_len <= 0) {
                close(file_fd);
                con->http_status = 416;
                she_update_stats_status(srv, 416);
                she_buffer_reset(con->response_headers);
                she_chunkqueue_reset(con->write_queue);
                she_buffer_append_printf(con->response_headers,
                    "HTTP/1.1 416 Range Not Satisfiable\r\n"
                    "Date: %s\r\n"
                    "Server: %s\r\n"
                    "Content-Range: bytes */%lld\r\n"
                    "Accept-Ranges: bytes\r\n"
                    "Content-Length: 0\r\n",
                    cur_date,
                    srv->config.server_tag,
                    (long long)file_size);
                if (srv->security) {
                    she_security_append_headers(srv->security, con);
                }
                she_buffer_append_printf(con->response_headers,
                    "Connection: %s\r\n\r\n",
                    con->keep_alive ? "keep-alive" : "close");
                she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
                con->state = SHE_CON_STATE_RESPONSE_START;
                return 0;
            }
            is_range = 1;
        }
    }

    /* RFC 9110 conditional request evaluation (before disk read / gzip) */
    if (!is_range && (con->request.method == SHE_HTTP_METHOD_GET ||
                      con->request.method == SHE_HTTP_METHOD_HEAD)) {
        const char *inm = she_http_request_get_header(&con->request, "If-None-Match");
        const char *ims = she_http_request_get_header(&con->request, "If-Modified-Since");
        int not_modified = 0;
        if (inm && inm[0] != '\0') {
            not_modified = she_etag_matches(inm, etag);
        } else if (ims && ims[0] != '\0') {
            not_modified = she_ims_not_modified(ims, st.st_mtime);
        }
        if (not_modified) {
            close(file_fd);
            con->http_status = 304;
            she_update_stats_status(srv, 304);
            she_buffer_reset(con->response_headers);
            she_chunkqueue_reset(con->write_queue);
            she_buffer_append_printf(con->response_headers,
                "HTTP/1.1 304 Not Modified\r\n"
                "Date: %s\r\n"
                "Server: %s\r\n"
                "ETag: %s\r\n"
                "Last-Modified: %s\r\n"
                "%s",
                cur_date,
                srv->config.server_tag,
                etag,
                mod_date,
                is_compressible ? "Vary: Accept-Encoding\r\n" : "");
            if (srv->security) {
                she_security_append_headers(srv->security, con);
            }
            she_buffer_append_printf(con->response_headers,
                "Connection: %s\r\n\r\n",
                con->keep_alive ? "keep-alive" : "close");
            she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
            con->state = SHE_CON_STATE_RESPONSE_START;
            return 0;
        }
    }

    int status_code = is_range ? 206 : 200;
    con->http_status = status_code;
    she_update_stats_status(srv, status_code);

    she_buffer_reset(con->response_headers);
    she_chunkqueue_reset(con->write_queue);

    /* Dynamic Gzip Compression (mod_deflate) with RFC 9110 q-value negotiation */
    const char *accept_encoding = she_http_request_get_header(&con->request, "Accept-Encoding");
    int client_supports_gzip = she_deflate_accepts_gzip(accept_encoding);
    int min_size = srv->config.deflate_min_size > 0 ? srv->config.deflate_min_size : 128;
    int should_compress = (!is_range && client_supports_gzip && is_compressible &&
                           file_size >= min_size && file_size <= 8 * 1024 * 1024);

    if (should_compress) {
        char *raw_buf = (char *)malloc((size_t)file_size);
        if (raw_buf) {
            ssize_t rd = pread(file_fd, raw_buf, (size_t)file_size, 0);
            close(file_fd);
            file_fd = -1;
            if (rd == file_size) {
                char *gz_data = NULL;
                size_t gz_len = 0;
                if (she_deflate_compress_gzip(raw_buf, (size_t)file_size, &gz_data, &gz_len) == 0 && gz_len < (size_t)file_size) {
                    free(raw_buf);
                    she_stats_inc_compressed(srv, (uint64_t)(file_size - (off_t)gz_len));

                    she_buffer_append_printf(con->response_headers,
                        "HTTP/1.1 200 OK\r\n"
                        "Date: %s\r\n"
                        "Server: %s\r\n"
                        "Content-Type: %s\r\n"
                        "Content-Encoding: gzip\r\n"
                        "Vary: Accept-Encoding\r\n"
                        "Content-Length: %zu\r\n"
                        "ETag: %s\r\n"
                        "Last-Modified: %s\r\n"
                        "Accept-Ranges: bytes\r\n",
                        cur_date,
                        srv->config.server_tag,
                        mime,
                        gz_len,
                        etag,
                        mod_date);

                    if (srv->security) {
                        she_security_append_headers(srv->security, con);
                    }

                    she_buffer_append_printf(con->response_headers,
                        "Connection: %s\r\n\r\n",
                        con->keep_alive ? "keep-alive" : "close");

                    she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
                    if (con->request.method != SHE_HTTP_METHOD_HEAD) {
                        she_chunkqueue_append_mem(con->write_queue, gz_data, gz_len);
                    }
                    free(gz_data);
                    con->state = SHE_CON_STATE_RESPONSE_START;
                    return 0;
                }
                if (gz_data) free(gz_data);
            }
            free(raw_buf);
            file_fd = open(full_path, O_RDONLY);
            if (file_fd < 0) {
                she_generate_error_response(srv, con, 403);
                she_update_stats_status(srv, 403);
                con->state = SHE_CON_STATE_RESPONSE_START;
                return 0;
            }
        }
    }

    if (is_range) {
        she_buffer_append_printf(con->response_headers,
            "HTTP/1.1 206 Partial Content\r\n"
            "Date: %s\r\n"
            "Server: %s\r\n"
            "Content-Type: %s\r\n"
            "Content-Length: %lld\r\n"
            "Content-Range: bytes %lld-%lld/%lld\r\n"
            "ETag: %s\r\n"
            "Last-Modified: %s\r\n"
            "Accept-Ranges: bytes\r\n",
            cur_date,
            srv->config.server_tag,
            mime,
            (long long)range_len,
            (long long)range_start,
            (long long)(range_start + range_len - 1),
            (long long)file_size,
            etag,
            mod_date);
    } else {
        she_buffer_append_printf(con->response_headers,
            "HTTP/1.1 200 OK\r\n"
            "Date: %s\r\n"
            "Server: %s\r\n"
            "Content-Type: %s\r\n"
            "%s"
            "Content-Length: %lld\r\n"
            "ETag: %s\r\n"
            "Last-Modified: %s\r\n"
            "Accept-Ranges: bytes\r\n",
            cur_date,
            srv->config.server_tag,
            mime,
            is_compressible ? "Vary: Accept-Encoding\r\n" : "",
            (long long)file_size,
            etag,
            mod_date);
    }

    if (srv->security) {
        she_security_append_headers(srv->security, con);
    }

    she_buffer_append_printf(con->response_headers,
        "Connection: %s\r\n\r\n",
        con->keep_alive ? "keep-alive" : "close");

    she_chunkqueue_append_buffer(con->write_queue, con->response_headers);

    if (con->request.method != SHE_HTTP_METHOD_HEAD) {
        she_chunkqueue_append_file(con->write_queue, file_fd, range_start, range_len);
    } else {
        close(file_fd);
    }

    con->state = SHE_CON_STATE_RESPONSE_START;
    return 0;
}

int she_connection_state_machine(she_server_t *srv, she_connection_t *con) {
    int done = 0;
    
    while (!done) {
        con->state_timestamp = time(NULL);
        
        switch (con->state) {
            case SHE_CON_STATE_CONNECT: {
                if (con->is_tls && con->ssl && !con->tls_handshake_done) {
                    int rc = SSL_accept(con->ssl);
                    if (rc == 1) {
                        con->tls_handshake_done = 1;
                        if (she_ssl_inspect_peer_certificate(srv, con) != 0) {
                            con->state = SHE_CON_STATE_ERROR;
                            break;
                        }
                        const unsigned char *alpn = NULL;
                        unsigned int alpn_len = 0;
                        SSL_get0_alpn_selected(con->ssl, &alpn, &alpn_len);
                        if (srv->config.http2_enabled && alpn && alpn_len == 2 && memcmp(alpn, "h2", 2) == 0) {
                            if (she_http2_upgrade_connection(srv, con) == 0) {
                                con->state = SHE_CON_STATE_READ;
                                if (she_buffer_is_empty(con->read_buf) && SSL_pending(con->ssl) == 0) {
                                    she_fdevent_event_set(srv->ev, con->fd, SHE_FDEVENT_IN);
                                    done = 1;
                                }
                                break;
                            }
                        }
                        con->state = SHE_CON_STATE_REQUEST_START;
                    } else {
                        int err = SSL_get_error(con->ssl, rc);
                        if (err == SSL_ERROR_WANT_READ) {
                            she_fdevent_event_set(srv->ev, con->fd, SHE_FDEVENT_IN);
                            done = 1;
                        } else if (err == SSL_ERROR_WANT_WRITE) {
                            she_fdevent_event_set(srv->ev, con->fd, SHE_FDEVENT_OUT);
                            done = 1;
                        } else {
                            con->state = SHE_CON_STATE_ERROR;
                        }
                    }
                    break;
                }
                con->state = SHE_CON_STATE_REQUEST_START;
                break;
            }
            
            case SHE_CON_STATE_REQUEST_START: {
                she_connection_prepare_next_request(con);
                con->state = SHE_CON_STATE_READ;
                /* If pipelined bytes are already in read_buf, parse without blocking on epoll */
                if (!she_buffer_is_empty(con->read_buf) || (con->ssl && SSL_pending(con->ssl) > 0)) {
                    break;
                }
                she_fdevent_event_set(srv->ev, con->fd, SHE_FDEVENT_IN);
                done = 1;
                break;
            }
            
            case SHE_CON_STATE_READ: {
                int want_write_on_read = 0;
                int eof_on_read = 0;
                int was_empty = she_buffer_is_empty(con->read_buf);
                int need_socket_read = con->is_websocket || con->is_http2 || was_empty ||
                                       !con->headers_parsed ||
                                       (con->headers_parsed && (off_t)she_buffer_len(con->read_buf) < con->body_bytes_remaining);
                if (need_socket_read) {
                    char buf[SHE_READ_CHUNK_SIZE];
                    ssize_t bytes = 0;
                    if (con->ssl) {
                        int r = SSL_read(con->ssl, buf, (int)sizeof(buf));
                        if (r > 0) {
                            bytes = r;
                        } else {
                            int err = SSL_get_error(con->ssl, r);
                            if (err == SSL_ERROR_ZERO_RETURN) {
                                bytes = 0;
                            } else if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                                bytes = -1;
                                errno = EAGAIN;
                                if (err == SSL_ERROR_WANT_WRITE) want_write_on_read = 1;
                            } else {
                                bytes = -1;
                                errno = EIO;
                            }
                        }
                    } else {
                        bytes = recv(con->fd, buf, sizeof(buf), 0);
                    }

                    if (bytes > 0) {
                        she_stats_add_bytes_read(srv, (uint64_t)bytes);
                        if (was_empty && !con->headers_parsed) {
                            con->request_start_time = time(NULL);
                        }
                        she_buffer_append_string_len(con->read_buf, buf, (size_t)bytes);
                    } else if (bytes == 0) {
                        if (con->is_websocket || con->is_http2) {
                            if (she_buffer_is_empty(con->read_buf)) {
                                con->state = SHE_CON_STATE_CLOSE;
                                break;
                            }
                            eof_on_read = 1;
                            con->keep_alive = 0;
                        } else {
                            if (was_empty && !con->headers_parsed) {
                                con->state = SHE_CON_STATE_CLOSE;
                                break;
                            }
                            eof_on_read = 1;
                            con->keep_alive = 0;
                        }
                    } else {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) {
                            if ((con->is_websocket || con->is_http2) && she_buffer_is_empty(con->read_buf)) {
                                she_fdevent_event_set(srv->ev, con->fd,
                                                      want_write_on_read ? SHE_FDEVENT_OUT : SHE_FDEVENT_IN);
                                done = 1;
                                break;
                            } else if (was_empty && (!con->headers_parsed || con->body_bytes_remaining > 0)) {
                                she_fdevent_event_set(srv->ev, con->fd,
                                                      want_write_on_read ? SHE_FDEVENT_OUT : SHE_FDEVENT_IN);
                                done = 1;
                                break;
                            }
                        } else {
                            con->state = SHE_CON_STATE_ERROR;
                            break;
                        }
                    }
                }
                while (con->ssl && SSL_pending(con->ssl) > 0 && she_buffer_len(con->read_buf) < 65536) {
                    char extra[SHE_READ_CHUNK_SIZE];
                    int r = SSL_read(con->ssl, extra, (int)sizeof(extra));
                    if (r > 0) {
                        she_stats_add_bytes_read(srv, (uint64_t)r);
                        she_buffer_append_string_len(con->read_buf, extra, (size_t)r);
                    } else {
                        break;
                    }
                }

                if (con->is_websocket) {
                    int ws_rc = she_websocket_process_buffer(srv, con);
                    if (ws_rc > 0) {
                        con->state = SHE_CON_STATE_RESPONSE_START;
                    } else if (ws_rc < 0) {
                        if (!she_chunkqueue_is_empty(con->write_queue)) {
                            con->keep_alive = 0;
                            con->state = SHE_CON_STATE_RESPONSE_START;
                        } else {
                            con->state = SHE_CON_STATE_CLOSE;
                        }
                    } else if (eof_on_read) {
                        con->state = SHE_CON_STATE_CLOSE;
                    } else {
                        she_fdevent_event_set(srv->ev, con->fd,
                                              want_write_on_read ? SHE_FDEVENT_OUT : SHE_FDEVENT_IN);
                        done = 1;
                    }
                    break;
                }

                if (!con->is_http2 && !con->is_websocket && !con->headers_parsed &&
                    con->request_count == 0 && !con->is_tls && srv->config.http2_enabled) {
                    size_t avail = she_buffer_len(con->read_buf);
                    const char *rbuf = she_buffer_cstr(con->read_buf);
                    if (avail > 0 && avail < SHE_H2_PREFACE_LEN &&
                        memcmp(rbuf, SHE_H2_PREFACE, avail) == 0) {
                        if (eof_on_read) {
                            con->state = SHE_CON_STATE_CLOSE;
                        } else {
                            she_fdevent_event_set(srv->ev, con->fd,
                                                  want_write_on_read ? SHE_FDEVENT_OUT : SHE_FDEVENT_IN);
                            done = 1;
                        }
                        break;
                    }
                    if (avail >= SHE_H2_PREFACE_LEN &&
                        memcmp(rbuf, SHE_H2_PREFACE, SHE_H2_PREFACE_LEN) == 0) {
                        if (she_http2_upgrade_connection(srv, con) != 0) {
                            con->state = SHE_CON_STATE_ERROR;
                            break;
                        }
                    }
                }

                if (con->is_http2) {
                    int h2_rc = she_http2_process_buffer(srv, con);
                    if (h2_rc == 2) {
                        done = 1;
                    } else if (h2_rc > 0) {
                        con->state = SHE_CON_STATE_RESPONSE_START;
                    } else if (h2_rc < 0) {
                        if (!she_chunkqueue_is_empty(con->write_queue)) {
                            con->keep_alive = 0;
                            con->state = SHE_CON_STATE_RESPONSE_START;
                        } else {
                            con->state = SHE_CON_STATE_CLOSE;
                        }
                    } else if (eof_on_read) {
                        con->state = SHE_CON_STATE_CLOSE;
                    } else {
                        she_fdevent_event_set(srv->ev, con->fd,
                                              want_write_on_read ? SHE_FDEVENT_OUT : SHE_FDEVENT_IN);
                        done = 1;
                    }
                    break;
                }

                if (!con->headers_parsed) {
                    size_t header_len = 0;
                    int parse_res = she_http_request_parse(&con->request,
                                                           she_buffer_cstr(con->read_buf),
                                                           she_buffer_len(con->read_buf),
                                                           &header_len);
                    if (parse_res == 1) {
                        con->request_count++;
                        she_stats_inc_request(srv);
                        con->keep_alive = con->request.keep_alive &&
                                          (con->request_count < con->keep_alive_max_requests);

                        she_buffer_consume(con->read_buf, header_len);
                        if (she_connection_run_security_checks(srv, con) != 0) {
                            con->state = SHE_CON_STATE_WRITE;
                            she_fdevent_event_set(srv->ev, con->fd, SHE_FDEVENT_OUT);
                            break;
                        }

                        con->headers_parsed = 1;

                        if (con->request.content_length > 0) {
                            const char *uri_path = she_buffer_cstr(con->request.uri_path);
                            const char *p_prefix = (srv->config.proxy_path[0] != '\0') ? srv->config.proxy_path : "/proxy";
                            size_t p_len = strlen(p_prefix);
                            int wants_proxy = srv->config.proxy_enabled && uri_path &&
                                              ((strncmp(uri_path, p_prefix, p_len) == 0 &&
                                                (uri_path[p_len] == '\0' || uri_path[p_len] == '/')) ||
                                               (strncmp(uri_path, "/upstream", 9) == 0 &&
                                                (uri_path[9] == '\0' || uri_path[9] == '/')));
                            const char *f_prefix = (srv->config.fastcgi_path[0] != '\0') ? srv->config.fastcgi_path : "/fastcgi";
                            size_t f_len = strlen(f_prefix);
                            int wants_fcgi = srv->config.fastcgi_enabled && srv->config.fastcgi_backend[0] != '\0' && uri_path &&
                                             strncmp(uri_path, f_prefix, f_len) == 0 &&
                                             (uri_path[f_len] == '\0' || uri_path[f_len] == '/');
                            int wants_body = wants_proxy || wants_fcgi;

                            size_t avail = she_buffer_len(con->read_buf);
                            size_t need = (size_t)con->request.content_length;
                            size_t take = avail < need ? avail : need;
                            if (take > 0 && con->request_body) {
                                she_buffer_append_string_len(con->request_body, she_buffer_cstr(con->read_buf), take);
                                she_buffer_consume(con->read_buf, take);
                            }
                            con->body_bytes_remaining = con->request.content_length - (off_t)take;

                            if (con->body_bytes_remaining == 0) {
                                con->state = SHE_CON_STATE_REQUEST_END;
                            } else if (!wants_body) {
                                /* Non-proxy endpoints reject or handle immediately without stalling on partial bodies */
                                con->keep_alive = 0;
                                con->body_bytes_remaining = 0;
                                con->state = SHE_CON_STATE_REQUEST_END;
                            } else if (eof_on_read) {
                                con->state = SHE_CON_STATE_CLOSE;
                            } else {
                                she_fdevent_event_set(srv->ev, con->fd, SHE_FDEVENT_IN);
                                done = 1;
                            }
                        } else {
                            con->state = SHE_CON_STATE_REQUEST_END;
                        }
                    } else if (parse_res == 0) {
                        if (eof_on_read) {
                            con->state = SHE_CON_STATE_CLOSE;
                        } else {
                            she_fdevent_event_set(srv->ev, con->fd,
                                                  want_write_on_read ? SHE_FDEVENT_OUT : SHE_FDEVENT_IN);
                            done = 1;
                        }
                    } else if (parse_res == -1) {
                        she_generate_error_response(srv, con, 400);
                        she_update_stats_status(srv, 400);
                        con->keep_alive = 0;
                        con->state = SHE_CON_STATE_WRITE;
                        she_fdevent_event_set(srv->ev, con->fd, SHE_FDEVENT_OUT);
                    } else if (parse_res == -2) {
                        she_generate_error_response(srv, con, 414);
                        she_update_stats_status(srv, 414);
                        con->keep_alive = 0;
                        con->state = SHE_CON_STATE_WRITE;
                        she_fdevent_event_set(srv->ev, con->fd, SHE_FDEVENT_OUT);
                    } else if (parse_res == -3) {
                        she_generate_error_response(srv, con, 431);
                        she_update_stats_status(srv, 431);
                        con->keep_alive = 0;
                        con->state = SHE_CON_STATE_WRITE;
                        she_fdevent_event_set(srv->ev, con->fd, SHE_FDEVENT_OUT);
                    }
                } else if (con->body_bytes_remaining > 0) {
                    size_t avail = she_buffer_len(con->read_buf);
                    size_t need = (size_t)con->body_bytes_remaining;
                    size_t take = avail < need ? avail : need;
                    if (take > 0 && con->request_body) {
                        she_buffer_append_string_len(con->request_body, she_buffer_cstr(con->read_buf), take);
                        she_buffer_consume(con->read_buf, take);
                        con->body_bytes_remaining -= (off_t)take;
                    }
                    if (con->body_bytes_remaining == 0) {
                        con->state = SHE_CON_STATE_REQUEST_END;
                    } else if (eof_on_read) {
                        con->state = SHE_CON_STATE_CLOSE;
                    } else {
                        she_fdevent_event_set(srv->ev, con->fd,
                                              want_write_on_read ? SHE_FDEVENT_OUT : SHE_FDEVENT_IN);
                        done = 1;
                    }
                } else {
                    con->state = SHE_CON_STATE_REQUEST_END;
                }
                break;
            }
            
            case SHE_CON_STATE_REQUEST_END: {
                con->state = SHE_CON_STATE_HANDLE_REQUEST;
                break;
            }
            
            case SHE_CON_STATE_HANDLE_REQUEST: {
                /* SHE Plugin Pipeline: URI Clean & Canonicalization (mod_vhost) */
                if (she_plugins_call_handle_uri_clean(srv, con) == SHE_HANDLER_FINISHED) {
                    break;
                }
                
                /* SHE Plugin Pipeline: Subrequest Start (mod_auth, mod_status, mod_proxy, mod_fastcgi, etc.) */
                she_handler_t hook_res = she_plugins_call_handle_subrequest_start(srv, con);
                if (hook_res == SHE_HANDLER_FINISHED) {
                    if (con->proxy_ctx || con->fcgi_ctx) {
                        done = 1;
                    }
                    break;
                } else if (hook_res == SHE_HANDLER_ERROR) {
                    she_generate_error_response(srv, con, 500);
                    she_update_stats_status(srv, 500);
                    con->state = SHE_CON_STATE_RESPONSE_START;
                    break;
                }

                she_connection_serve_static_response(srv, con);
                break;
            }
            
            case SHE_CON_STATE_RESPONSE_START: {
                she_fdevent_event_set(srv->ev, con->fd, SHE_FDEVENT_OUT);
                con->state = SHE_CON_STATE_WRITE;
                break;
            }
            
            case SHE_CON_STATE_WRITE: {
                int want_read = 0;
                ssize_t w = con->ssl
                    ? she_chunkqueue_write_chunk_ssl(con->write_queue, con->ssl, &want_read)
                    : she_chunkqueue_write_chunk_to_socket(con->write_queue, con->fd);
                if (w > 0) {
                    con->bytes_sent += w;
                    she_stats_add_bytes_written(srv, (uint64_t)w);
                }
                
                if (she_chunkqueue_is_empty(con->write_queue)) {
                    con->state = SHE_CON_STATE_RESPONSE_END;
                } else if (w == -1) {
                    if (want_read) {
                        she_fdevent_event_set(srv->ev, con->fd, SHE_FDEVENT_IN);
                    } else {
                        she_fdevent_event_set(srv->ev, con->fd, SHE_FDEVENT_OUT);
                    }
                    done = 1;
                } else if (w == -2) {
                    con->state = SHE_CON_STATE_ERROR;
                }
                break;
            }
            
            case SHE_CON_STATE_RESPONSE_END: {
                if (con->is_http2) {
                    if (con->keep_alive) {
                        con->state = SHE_CON_STATE_READ;
                        if (she_buffer_is_empty(con->read_buf) && (!con->ssl || SSL_pending(con->ssl) == 0)) {
                            she_fdevent_event_set(srv->ev, con->fd, SHE_FDEVENT_IN);
                            done = 1;
                        }
                    } else {
                        con->state = SHE_CON_STATE_CLOSE;
                    }
                    break;
                }

                if (!con->is_websocket || !con->ws_handshake_logged) {
                    she_plugins_call_handle_response_done(srv, con);
                    if (con->is_websocket) {
                        con->ws_handshake_logged = 1;
                    }
                }

                if (con->is_websocket) {
                    if (con->keep_alive) {
                        con->state = SHE_CON_STATE_READ;
                        if (she_buffer_is_empty(con->read_buf) && (!con->ssl || SSL_pending(con->ssl) == 0)) {
                            she_fdevent_event_set(srv->ev, con->fd, SHE_FDEVENT_IN);
                            done = 1;
                        }
                    } else {
                        con->state = SHE_CON_STATE_CLOSE;
                    }
                    break;
                }

                if (con->keep_alive) {
                    con->state = SHE_CON_STATE_REQUEST_START;
                } else {
                    con->state = SHE_CON_STATE_CLOSE;
                }
                break;
            }
            
            case SHE_CON_STATE_ERROR:
            case SHE_CON_STATE_CLOSE: {
                if (!con->is_http2) {
                    she_plugins_call_handle_response_done(srv, con);
                }
                she_server_close_connection(srv, con);
                done = 1;
                return 0;
            }
        }
    }
    
    return 0;
}

void she_connection_handle_fdevent(void *context, int revents) {
    she_connection_t *con = (she_connection_t *)context;
    if (!con || !g_she_server) return;
    
    if (revents & (SHE_FDEVENT_HUP | SHE_FDEVENT_ERR)) {
        con->state = SHE_CON_STATE_CLOSE;
        she_connection_state_machine(g_she_server, con);
        return;
    }
    
    she_connection_state_machine(g_she_server, con);
}
