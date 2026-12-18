#include "modules/mod_accesslog.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include <stdio.h>
#include <time.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

typedef struct {
    int log_fd;
    char log_path[512];
} mod_accesslog_data_t;

static mod_accesslog_data_t g_accesslog_data = { .log_fd = -1 };

static void sanitize_log_field(const char *src, char *dst, size_t dst_sz) {
    if (!dst || dst_sz == 0) return;
    if (!src || !*src) {
        snprintf(dst, dst_sz, "-");
        return;
    }
    size_t i = 0;
    for (; src[i] != '\0' && i + 1 < dst_sz; i++) {
        unsigned char ch = (unsigned char)src[i];
        if (ch < 0x20 || ch == 0x7f || ch == '"') {
            dst[i] = ' ';
        } else {
            dst[i] = (char)ch;
        }
    }
    dst[i] = '\0';
}

static she_handler_t mod_accesslog_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)mkdir("logs", 0755);
    if (g_accesslog_data.log_fd >= 0) {
        close(g_accesslog_data.log_fd);
    }
    g_accesslog_data.log_fd = open("logs/access.log", O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (g_accesslog_data.log_fd >= 0) {
        snprintf(g_accesslog_data.log_path, sizeof(g_accesslog_data.log_path), "logs/access.log");
    } else {
        g_accesslog_data.log_fd = open("access.log", O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
        if (g_accesslog_data.log_fd >= 0) {
            snprintf(g_accesslog_data.log_path, sizeof(g_accesslog_data.log_path), "access.log");
        }
    }
    p->data = &g_accesslog_data;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t mod_accesslog_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    if (g_accesslog_data.log_fd >= 0) {
        close(g_accesslog_data.log_fd);
        g_accesslog_data.log_fd = -1;
    }
    return SHE_HANDLER_GO_ON;
}

static she_handler_t mod_accesslog_response_done(she_server_t *srv, she_connection_t *con, void *p_data) {
    mod_accesslog_data_t *d = (mod_accesslog_data_t *)p_data;
    if (!d || d->log_fd < 0 || con->http_status == 0) return SHE_HANDLER_GO_ON;
    
    time_t now = time(NULL);
    struct tm tm;
    gmtime_r(&now, &tm);
    char time_str[64];
    strftime(time_str, sizeof(time_str), "%d/%b/%Y:%H:%M:%S +0000", &tm);
    
    const char *method_str = she_http_method_to_str(con->request.method);
    const char *uri_raw = she_buffer_cstr(con->request.uri_raw);
    if (!uri_raw || !*uri_raw) uri_raw = "/";
    
    char safe_uri[512];
    char safe_referer[256];
    char safe_ua[256];
    sanitize_log_field(uri_raw, safe_uri, sizeof(safe_uri));
    sanitize_log_field(she_http_request_get_header(&con->request, "Referer"), safe_referer, sizeof(safe_referer));
    sanitize_log_field(she_http_request_get_header(&con->request, "User-Agent"), safe_ua, sizeof(safe_ua));
    
    /* Standard Apache / Lighttpd Combined Log Format via single atomic O_APPEND write:
     * %h %l %u [%t] "%r" %>s %b "%{Referer}i" "%{User-agent}i"
     */
    char line[2048];
    int len = snprintf(line, sizeof(line),
            "%s - - [%s] \"%s %s HTTP/1.1\" %d %lld \"%s\" \"%s\"\n",
            con->client_ip[0] ? con->client_ip : "127.0.0.1",
            time_str,
            method_str,
            safe_uri,
            con->http_status,
            (long long)con->bytes_sent,
            safe_referer,
            safe_ua);
    if (len > 0) {
        size_t wlen = (size_t)len;
        if (wlen >= sizeof(line)) {
            line[sizeof(line) - 2] = '\n';
            wlen = sizeof(line) - 1;
        }
        ssize_t wr = write(d->log_fd, line, wlen);
        (void)wr;
    }
    
    if (srv->config.verbose) {
        printf("[ACCESS] %s - \"%s %s\" %d (%lld bytes)\n",
               con->client_ip, method_str, safe_uri, con->http_status, (long long)con->bytes_sent);
    }
    
    return SHE_HANDLER_GO_ON;
}

she_plugin_t *mod_accesslog_plugin_init(void) {
    static she_plugin_t p;
    memset(&p, 0, sizeof(p));
    p.version = 1;
    p.name = "mod_accesslog";
    p.description = "Combined/Common Log Format access logger to logs/access.log";
    p.init = mod_accesslog_init;
    p.cleanup = mod_accesslog_cleanup;
    p.handle_response_done = mod_accesslog_response_done;
    p.data = &g_accesslog_data;
    return &p;
}
