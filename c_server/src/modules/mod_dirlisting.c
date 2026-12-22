#include "modules/mod_dirlisting.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "security/she_security.h"
#include <dirent.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>

typedef struct {
    char name[256];
    int is_dir;
    off_t size;
    time_t mtime;
} she_dir_entry_t;

static void get_http_date(time_t t, char *buf, size_t max) {
    struct tm tm;
    gmtime_r(&t, &tm);
    strftime(buf, max, "%a, %d %b %Y %H:%M:%S GMT", &tm);
}

static void format_size(off_t size, char *buf, size_t max) {
    if (size < 1024) {
        snprintf(buf, max, "%lld B", (long long)size);
    } else if (size < 1024 * 1024) {
        snprintf(buf, max, "%.1f KB", (double)size / 1024.0);
    } else {
        snprintf(buf, max, "%.1f MB", (double)size / (1024.0 * 1024.0));
    }
}

static void append_html_escaped(she_buffer_t *b, const char *s) {
    if (!b || !s) return;
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        switch (*p) {
            case '&':  she_buffer_append_string(b, "&amp;"); break;
            case '<':  she_buffer_append_string(b, "&lt;"); break;
            case '>':  she_buffer_append_string(b, "&gt;"); break;
            case '"':  she_buffer_append_string(b, "&quot;"); break;
            case '\'': she_buffer_append_string(b, "&#39;"); break;
            default:
                if (*p >= 0x20 || *p == '\t') {
                    she_buffer_append_char(b, (char)*p);
                }
                break;
        }
    }
}

static int is_unreserved_uri_char(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') ||
           c == '-' || c == '_' || c == '.' || c == '~';
}

static void append_url_encoded_segment(she_buffer_t *b, const char *s) {
    if (!b || !s) return;
    static const char hex[] = "0123456789ABCDEF";
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        if (is_unreserved_uri_char(*p)) {
            she_buffer_append_char(b, (char)*p);
        } else {
            char enc[3] = { '%', hex[(*p >> 4) & 0x0F], hex[*p & 0x0F] };
            she_buffer_append_string_len(b, enc, 3);
        }
    }
}

static void append_url_encoded_path(she_buffer_t *b, const char *path) {
    if (!b || !path) return;
    static const char hex[] = "0123456789ABCDEF";
    for (const unsigned char *p = (const unsigned char *)path; *p != '\0'; p++) {
        if (*p == '/' || is_unreserved_uri_char(*p)) {
            she_buffer_append_char(b, (char)*p);
        } else {
            char enc[3] = { '%', hex[(*p >> 4) & 0x0F], hex[*p & 0x0F] };
            she_buffer_append_string_len(b, enc, 3);
        }
    }
}

static int cmp_dir_entries(const void *a, const void *b) {
    const she_dir_entry_t *ea = (const she_dir_entry_t *)a;
    const she_dir_entry_t *eb = (const she_dir_entry_t *)b;
    if (ea->is_dir != eb->is_dir) {
        return eb->is_dir - ea->is_dir; /* directories first */
    }
    return strcasecmp(ea->name, eb->name);
}

static int path_within_docroot(const char *docroot, const char *target_path) {
    char real_root[PATH_MAX];
    char real_target[PATH_MAX];
    if (!realpath(docroot, real_root) || !realpath(target_path, real_target)) {
        return 0;
    }
    size_t rlen = strlen(real_root);
    while (rlen > 1 && real_root[rlen - 1] == '/') rlen--;
    if (strncmp(real_target, real_root, rlen) != 0) return 0;
    return (real_target[rlen] == '\0' || real_target[rlen] == '/' || (rlen == 1 && real_root[0] == '/'));
}

static she_handler_t mod_dirlisting_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)p_data;
    const char *docroot = srv->config.document_root;
    if (!she_buffer_is_empty(con->request.vhost_docroot)) {
        docroot = she_buffer_cstr(con->request.vhost_docroot);
    }

    const char *uri_path = she_buffer_cstr(con->request.uri_path);
    if (!uri_path || uri_path[0] == '\0') uri_path = "/";
    char full_path[2048];
    int n = snprintf(full_path, sizeof(full_path), "%s%s", docroot, uri_path);
    if (n < 0 || (size_t)n >= sizeof(full_path)) {
        return SHE_HANDLER_GO_ON;
    }

    struct stat st;
    if (stat(full_path, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return SHE_HANDLER_GO_ON;
    }

    if (!path_within_docroot(docroot, full_path)) {
        she_generate_error_response(srv, con, 403);
        she_stats_inc_status(srv, 403);
        con->state = SHE_CON_STATE_RESPONSE_START;
        return SHE_HANDLER_FINISHED;
    }

    DIR *dir = opendir(full_path);
    if (!dir) {
        return SHE_HANDLER_GO_ON;
    }

    she_dir_entry_t *entries = NULL;
    size_t count = 0;
    size_t cap = 0;

    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        /* Hide dotfiles by default to avoid exposing .env / .git / .htaccess */
        if (ent->d_name[0] == '.') {
            continue;
        }

        char item_path[4096];
        int in = snprintf(item_path, sizeof(item_path), "%s/%s", full_path, ent->d_name);
        if (in < 0 || (size_t)in >= sizeof(item_path)) {
            continue;
        }

        struct stat item_st;
        if (stat(item_path, &item_st) != 0) {
            continue;
        }
        if (!path_within_docroot(docroot, item_path)) {
            continue;
        }

        if (count == cap) {
            size_t new_cap = cap ? cap * 2 : 32;
            if (new_cap > 4096) break;
            she_dir_entry_t *tmp = (she_dir_entry_t *)realloc(entries, new_cap * sizeof(she_dir_entry_t));
            if (!tmp) break;
            entries = tmp;
            cap = new_cap;
        }

        she_dir_entry_t *de = &entries[count++];
        snprintf(de->name, sizeof(de->name), "%s", ent->d_name);
        de->is_dir = S_ISDIR(item_st.st_mode);
        de->size = item_st.st_size;
        de->mtime = item_st.st_mtime;
    }
    closedir(dir);

    if (count > 1) {
        qsort(entries, count, sizeof(she_dir_entry_t), cmp_dir_entries);
    }

    she_buffer_t *body = she_buffer_init_size(4096);
    she_buffer_append_string(body,
        "<!DOCTYPE html>\n"
        "<html>\n"
        "<head>\n"
        "  <meta charset=\"utf-8\">\n"
        "  <title>Index of ");
    append_html_escaped(body, uri_path);
    she_buffer_append_string(body,
        "</title>\n"
        "  <style>\n"
        "    body { font-family: system-ui, -apple-system, sans-serif; background: #0b0f19; color: #f1f5f9; padding: 40px; margin: 0; }\n"
        "    .card { max-width: 860px; margin: 0 auto; background: #111827; border: 1px solid #1f2937; border-radius: 12px; padding: 28px; }\n"
        "    h1 { font-size: 20px; color: #38bdf8; margin-top: 0; border-bottom: 1px solid #1f2937; padding-bottom: 12px; }\n"
        "    table { width: 100%; border-collapse: collapse; font-family: monospace; font-size: 13px; margin-top: 15px; }\n"
        "    th, td { padding: 9px 12px; text-align: left; border-bottom: 1px solid #1f2937; }\n"
        "    th { color: #94a3b8; font-size: 11px; text-transform: uppercase; }\n"
        "    tr:hover { background: #1e293b; }\n"
        "    a { color: #38bdf8; text-decoration: none; }\n"
        "    a:hover { text-decoration: underline; }\n"
        "    .dir { color: #fbbf24; font-weight: bold; }\n"
        "    .footer { margin-top: 20px; font-size: 11px; color: #64748b; }\n"
        "  </style>\n"
        "</head>\n"
        "<body>\n"
        "  <div class=\"card\">\n"
        "    <h1>Index of ");
    append_html_escaped(body, uri_path);
    she_buffer_append_string(body,
        "</h1>\n"
        "    <table>\n"
        "      <thead>\n"
        "        <tr><th>Name</th><th>Size</th><th>Last Modified</th></tr>\n"
        "      </thead>\n"
        "      <tbody>\n");

    if (strcmp(uri_path, "/") != 0) {
        she_buffer_append_string(body,
            "        <tr><td><a href=\"../\" class=\"dir\">[Parent Directory] ../</a></td><td>-</td><td>-</td></tr>\n");
    }

    size_t ulen = strlen(uri_path);
    int need_slash = (ulen == 0 || uri_path[ulen - 1] != '/');

    for (size_t i = 0; i < count; i++) {
        const she_dir_entry_t *de = &entries[i];
        char size_buf[32];
        if (de->is_dir) {
            snprintf(size_buf, sizeof(size_buf), "-");
        } else {
            format_size(de->size, size_buf, sizeof(size_buf));
        }

        char date_buf[64];
        struct tm tm;
        gmtime_r(&de->mtime, &tm);
        strftime(date_buf, sizeof(date_buf), "%Y-%m-%d %H:%M UTC", &tm);

        she_buffer_append_string(body, "        <tr><td><a href=\"");
        append_url_encoded_path(body, uri_path);
        if (need_slash) she_buffer_append_string(body, "/");
        append_url_encoded_segment(body, de->name);
        if (de->is_dir) she_buffer_append_string(body, "/");
        she_buffer_append_string(body, de->is_dir ? "\" class=\"dir\">" : "\" class=\"file\">");
        append_html_escaped(body, de->name);
        if (de->is_dir) she_buffer_append_string(body, "/");
        she_buffer_append_printf(body, "</a></td><td>%s</td><td>%s</td></tr>\n", size_buf, date_buf);
    }
    free(entries);

    she_buffer_append_string(body,
        "      </tbody>\n"
        "    </table>\n"
        "    <div class=\"footer\">");
    append_html_escaped(body, srv->config.server_tag);
    she_buffer_append_string(body,
        " mod_dirlisting &middot; Directory Auto-Index</div>\n"
        "  </div>\n"
        "</body>\n"
        "</html>\n");

    char cur_date[64];
    get_http_date(time(NULL), cur_date, sizeof(cur_date));

    con->http_status = 200;
    she_stats_inc_status(srv, 200);

    she_buffer_reset(con->response_headers);
    she_chunkqueue_reset(con->write_queue);

    she_buffer_append_printf(con->response_headers,
        "HTTP/1.1 200 OK\r\n"
        "Date: %s\r\n"
        "Server: %s\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "Content-Length: %zu\r\n",
        cur_date,
        srv->config.server_tag,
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

    she_buffer_free(body);
    con->state = SHE_CON_STATE_RESPONSE_START;
    return SHE_HANDLER_FINISHED;
}

she_plugin_t *mod_dirlisting_plugin_init(void) {
    static she_plugin_t p;
    memset(&p, 0, sizeof(p));
    p.version = 1;
    p.name = "mod_dirlisting";
    p.description = "Automatic HTML directory indexing with XSS escaping, sorting, and docroot confinement";
    p.handle_subrequest_start = mod_dirlisting_subrequest_start;
    return &p;
}
