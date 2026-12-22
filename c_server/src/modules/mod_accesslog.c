#include "modules/mod_accesslog.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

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
    size_t o = 0;
    for (size_t i = 0; src[i] != '\0' && o + 1 < dst_sz; i++) {
        unsigned char ch = (unsigned char)src[i];
        if (ch == '"' || ch == '\\') {
            if (o + 2 >= dst_sz) break;
            dst[o++] = '\\';
            dst[o++] = (char)ch;
        } else if (ch < 0x20 || ch == 0x7f) {
            dst[o++] = ' ';
        } else {
            dst[o++] = (char)ch;
        }
    }
    dst[o] = '\0';
}

int she_accesslog_reopen(void) {
    (void)mkdir("logs", 0755);
    int new_fd = open("logs/access.log", O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    const char *chosen = "logs/access.log";
    if (new_fd < 0) {
        new_fd = open("access.log", O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
        chosen = "access.log";
    }
    if (new_fd < 0) return -1;
    if (g_accesslog_data.log_fd >= 0) {
        close(g_accesslog_data.log_fd);
    }
    g_accesslog_data.log_fd = new_fd;
    snprintf(g_accesslog_data.log_path, sizeof(g_accesslog_data.log_path), "%s", chosen);
    return 0;
}

static she_handler_t mod_accesslog_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)she_accesslog_reopen();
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

    const char *proto_str = "HTTP/1.1";
    if (con->is_http2) {
        proto_str = "HTTP/2.0";
    } else if (con->request.version == SHE_HTTP_VERSION_1_0) {
        proto_str = "HTTP/1.0";
    }

    char safe_uri[512];
    char safe_referer[256];
    char safe_ua[256];
    sanitize_log_field(uri_raw, safe_uri, sizeof(safe_uri));
    sanitize_log_field(she_http_request_get_header(&con->request, "Referer"), safe_referer, sizeof(safe_referer));
    sanitize_log_field(she_http_request_get_header(&con->request, "User-Agent"), safe_ua, sizeof(safe_ua));

    /* Standard Combined Log Format via single atomic O_APPEND write */
    char line[2048];
    int len = snprintf(line, sizeof(line),
            "%s - - [%s] \"%s %s %s\" %d %lld \"%s\" \"%s\"\n",
            con->client_ip[0] ? con->client_ip : "127.0.0.1",
            time_str,
            method_str,
            safe_uri,
            proto_str,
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
        printf("[ACCESS] %s - \"%s %s %s\" %d (%lld bytes)\n",
               con->client_ip, method_str, safe_uri, proto_str, con->http_status, (long long)con->bytes_sent);
    }

    return SHE_HANDLER_GO_ON;
}

she_plugin_t *mod_accesslog_plugin_init(void) {
    static she_plugin_t p;
    memset(&p, 0, sizeof(p));
    p.version = 1;
    p.name = "mod_accesslog";
    p.description = "Combined Log Format access logger with SIGHUP reopen, HTTP/2.0 tags, and quote escaping";
    p.init = mod_accesslog_init;
    p.cleanup = mod_accesslog_cleanup;
    p.handle_response_done = mod_accesslog_response_done;
    p.data = &g_accesslog_data;
    return &p;
}
