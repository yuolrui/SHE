#include "modules/mod_deflate.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include <zlib.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

static const char *default_compressible_mimes[] = {
    "text/html",
    "text/plain",
    "text/css",
    "application/javascript",
    "text/javascript",
    "application/json",
    "application/xml",
    "text/xml",
    NULL
};

int she_deflate_is_compressible_mime(const char *mime_type) {
    if (!mime_type || !*mime_type) return 0;
    
    for (int i = 0; default_compressible_mimes[i] != NULL; i++) {
        if (strncasecmp(mime_type, default_compressible_mimes[i], strlen(default_compressible_mimes[i])) == 0) {
            return 1;
        }
    }
    return 0;
}

static int parse_qvalue(const char *s, size_t len, double *out_q) {
    while (len > 0 && (*s == ' ' || *s == '\t')) { s++; len--; }
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t')) len--;
    if (len == 0 || len > 16) return -1;
    char buf[20];
    memcpy(buf, s, len);
    buf[len] = '\0';
    char *endp = NULL;
    double q = strtod(buf, &endp);
    if (!endp || *endp != '\0' || q < 0.0 || q > 1.0) return -1;
    *out_q = q;
    return 0;
}

int she_deflate_accepts_gzip(const char *accept_encoding) {
    if (!accept_encoding || accept_encoding[0] == '\0') return 0;
    int has_gzip = 0;
    double gzip_q = 0.0;
    int has_star = 0;
    double star_q = 0.0;

    const char *p = accept_encoding;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t' || *p == ',') p++;
        if (*p == '\0') break;
        const char *start = p;
        while (*p != '\0' && *p != ',') p++;
        const char *end = p;
        while (end > start && (end[-1] == ' ' || end[-1] == '\t')) end--;
        if (end <= start) {
            if (*p == ',') p++;
            continue;
        }

        size_t seg_len = (size_t)(end - start);
        const char *semi = NULL;
        for (size_t i = 0; i < seg_len; i++) {
            if (start[i] == ';') {
                semi = start + i;
                break;
            }
        }
        const char *name_end = semi ? semi : end;
        while (name_end > start && (name_end[-1] == ' ' || name_end[-1] == '\t')) name_end--;
        size_t nlen = (size_t)(name_end - start);

        double q = 1.0;
        int valid = 1;
        if (semi) {
            const char *param = semi + 1;
            while (param < end) {
                while (param < end && (*param == ' ' || *param == '\t' || *param == ';')) param++;
                if (param >= end) break;
                const char *pend = param;
                while (pend < end && *pend != ';') pend++;
                if ((size_t)(pend - param) >= 2 && (param[0] == 'q' || param[0] == 'Q')) {
                    const char *eq = param + 1;
                    while (eq < pend && (*eq == ' ' || *eq == '\t')) eq++;
                    if (eq < pend && *eq == '=') {
                        if (parse_qvalue(eq + 1, (size_t)(pend - (eq + 1)), &q) != 0) {
                            valid = 0;
                        }
                    } else {
                        valid = 0;
                    }
                }
                param = pend;
            }
        }
        if (valid) {
            if (nlen == 4 && strncasecmp(start, "gzip", 4) == 0) {
                has_gzip = 1;
                gzip_q = q;
            } else if (nlen == 1 && start[0] == '*') {
                has_star = 1;
                star_q = q;
            }
        }
        if (*p == ',') p++;
    }

    if (has_gzip) return (gzip_q > 0.0) ? 1 : 0;
    if (has_star) return (star_q > 0.0) ? 1 : 0;
    return 0;
}

int she_deflate_compress_gzip(const char *in_data, size_t in_len, char **out_data, size_t *out_len) {
    if (!in_data || in_len == 0 || !out_data || !out_len) return -1;
    
    z_stream strm;
    memset(&strm, 0, sizeof(strm));
    
    /* windowBits: 15 + 16 indicates standard gzip wrapper with header and CRC32 */
    int ret = deflateInit2(&strm, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY);
    if (ret != Z_OK) {
        return -1;
    }
    
    /* Upper bound for gzip compressed payload */
    size_t max_out = deflateBound(&strm, (uLong)in_len) + 64;
    char *buf = (char *)malloc(max_out);
    if (!buf) {
        deflateEnd(&strm);
        return -1;
    }
    
    strm.next_in = (Bytef *)in_data;
    strm.avail_in = (uInt)in_len;
    strm.next_out = (Bytef *)buf;
    strm.avail_out = (uInt)max_out;
    
    ret = deflate(&strm, Z_FINISH);
    if (ret != Z_STREAM_END) {
        deflateEnd(&strm);
        free(buf);
        return -1;
    }
    
    *out_len = (size_t)strm.total_out;
    *out_data = buf;
    deflateEnd(&strm);
    return 0;
}

static she_handler_t mod_deflate_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    /* Optional endpoint: /deflate-status */
    const char *uri = she_buffer_cstr(con->request.uri_path);
    if (!uri) return SHE_HANDLER_GO_ON;
    
    if (strcmp(uri, "/deflate-status") == 0) {
        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        
        char date_buf[64];
        time_t now = time(NULL);
        struct tm tm;
        gmtime_r(&now, &tm);
        strftime(date_buf, sizeof(date_buf), "%a, %d %b %Y %H:%M:%S GMT", &tm);
        
        she_server_stats_t snap;
        she_stats_snapshot(srv, &snap);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"module\": \"mod_deflate\",\n"
            "  \"status\": \"active\",\n"
            "  \"encoding\": \"gzip\",\n"
            "  \"rfc\": \"RFC 1952\",\n"
            "  \"zlib_version\": \"%s\",\n"
            "  \"min_compress_size\": %d,\n"
            "  \"requests_compressed\": %llu,\n"
            "  \"bytes_saved\": %llu\n"
            "}\n",
            zlibVersion(),
            srv->config.deflate_min_size > 0 ? srv->config.deflate_min_size : 128,
            (unsigned long long)snap.requests_compressed,
            (unsigned long long)snap.bytes_compressed_saved);
            
        she_buffer_append_printf(con->response_headers,
            "HTTP/1.1 200 OK\r\n"
            "Date: %s\r\n"
            "Server: %s\r\n"
            "Content-Type: application/json; charset=utf-8\r\n"
            "Content-Length: %d\r\n"
            "Connection: %s\r\n"
            "\r\n",
            date_buf,
            srv->config.server_tag,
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

she_plugin_t *mod_deflate_plugin_init(void) {
    static she_plugin_t p;
    memset(&p, 0, sizeof(p));
    p.version = 1;
    p.name = "mod_deflate";
    p.description = "SHE On-the-fly Gzip HTTP Transfer Compression (RFC 1952 via zlib)";
    p.handle_subrequest_start = mod_deflate_subrequest_start;
    return &p;
}
