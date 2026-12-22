#include "modules/mod_vhost.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

typedef struct {
    char hostname[128];
    char docroot[256];
    int requires_auth;
} she_vhost_entry_t;

#define MAX_VHOSTS 16

static she_vhost_entry_t g_vhosts[MAX_VHOSTS];
static size_t g_vhost_count = 0;
static char g_last_vhost_map[512];
static int g_vhost_inited = 0;

static void parse_vhost_map(const char *map_str) {
    g_vhost_count = 0;
    const char *src = map_str ? map_str : "";
    snprintf(g_last_vhost_map, sizeof(g_last_vhost_map), "%s", src);
    g_vhost_inited = 1;

    if (!*src) {
        /* Default virtual hosts */
        snprintf(g_vhosts[0].hostname, sizeof(g_vhosts[0].hostname), "docs.local");
        snprintf(g_vhosts[0].docroot, sizeof(g_vhosts[0].docroot), "./www/docs");
        g_vhosts[0].requires_auth = 0;

        snprintf(g_vhosts[1].hostname, sizeof(g_vhosts[1].hostname), "api.local");
        snprintf(g_vhosts[1].docroot, sizeof(g_vhosts[1].docroot), "./www/api");
        g_vhosts[1].requires_auth = 0;

        snprintf(g_vhosts[2].hostname, sizeof(g_vhosts[2].hostname), "secure.local");
        snprintf(g_vhosts[2].docroot, sizeof(g_vhosts[2].docroot), "./www/secure");
        g_vhosts[2].requires_auth = 1;

        g_vhost_count = 3;
        return;
    }

    char buf[512];
    snprintf(buf, sizeof(buf), "%s", src);

    char *saveptr = NULL;
    char *token = strtok_r(buf, ",", &saveptr);
    while (token && g_vhost_count < MAX_VHOSTS) {
        while (*token == ' ' || *token == '\t') token++;
        char *colon = strchr(token, ':');
        if (colon) {
            *colon = '\0';
            char *root_part = colon + 1;
            int req_auth = 0;

            /* Support optional trailing :auth / :protected / :public flag */
            char *opt_colon = strrchr(root_part, ':');
            if (opt_colon) {
                const char *flag = opt_colon + 1;
                if (strcasecmp(flag, "auth") == 0 || strcasecmp(flag, "protected") == 0) {
                    req_auth = 1;
                    *opt_colon = '\0';
                } else if (strcasecmp(flag, "public") == 0) {
                    req_auth = 0;
                    *opt_colon = '\0';
                }
            }

            memset(&g_vhosts[g_vhost_count], 0, sizeof(g_vhosts[g_vhost_count]));
            snprintf(g_vhosts[g_vhost_count].hostname, sizeof(g_vhosts[0].hostname), "%s", token);
            snprintf(g_vhosts[g_vhost_count].docroot, sizeof(g_vhosts[0].docroot), "%s", root_part);
            g_vhosts[g_vhost_count].requires_auth = req_auth;
            g_vhost_count++;
        }
        token = strtok_r(NULL, ",", &saveptr);
    }
}

static void strip_host_port(const char *host, char *out, size_t out_sz) {
    if (!out || out_sz == 0) return;
    out[0] = '\0';
    if (!host || !*host) return;

    if (host[0] == '[') {
        const char *cb = strchr(host + 1, ']');
        if (cb) {
            size_t hlen = (size_t)(cb - (host + 1));
            if (hlen >= out_sz) hlen = out_sz - 1;
            memcpy(out, host + 1, hlen);
            out[hlen] = '\0';
            return;
        }
    }

    const char *colon = strchr(host, ':');
    size_t hlen = colon ? (size_t)(colon - host) : strlen(host);
    if (hlen >= out_sz) hlen = out_sz - 1;
    memcpy(out, host, hlen);
    out[hlen] = '\0';
}

static she_handler_t mod_vhost_uri_clean(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)p_data;
    if (!srv || !con) return SHE_HANDLER_GO_ON;

    if (!g_vhost_inited || strcmp(g_last_vhost_map, srv->config.vhost_map) != 0) {
        parse_vhost_map(srv->config.vhost_map);
    }

    const char *host = she_buffer_cstr(con->request.host);
    if (!host || !*host) return SHE_HANDLER_GO_ON;

    char host_only[128];
    strip_host_port(host, host_only, sizeof(host_only));
    if (!host_only[0]) return SHE_HANDLER_GO_ON;

    for (size_t i = 0; i < g_vhost_count; i++) {
        if (strcasecmp(host_only, g_vhosts[i].hostname) == 0) {
            she_buffer_copy_string(con->request.vhost_docroot, g_vhosts[i].docroot);
            con->request.vhost_requires_auth = g_vhosts[i].requires_auth;
            break;
        }
    }

    return SHE_HANDLER_GO_ON;
}

static she_handler_t mod_vhost_init(she_server_t *srv, she_plugin_t *p) {
    (void)p;
    parse_vhost_map(srv->config.vhost_map);
    return SHE_HANDLER_GO_ON;
}

she_plugin_t *mod_vhost_plugin_init(void) {
    static she_plugin_t p;
    memset(&p, 0, sizeof(p));
    p.version = 1;
    p.name = "mod_vhost";
    p.description = "SHE Virtual Host router mapping IPv4/IPv6 Host headers to isolated document roots with SIGHUP reload";
    p.init = mod_vhost_init;
    p.handle_uri_clean = mod_vhost_uri_clean;
    return &p;
}
