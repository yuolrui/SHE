#ifndef SHE_SERVER_H
#define SHE_SERVER_H

#include <time.h>
#include <stdint.h>
#include <sys/types.h>
#include "event/she_fdevent.h"
#include "core/she_connection.h"
#include "modules/she_plugin.h"
#include "security/she_security.h"

typedef struct {
    char bind_ip[64];
    int port;
    char document_root[512];
    int max_connections;
    int keepalive_timeout_sec;
    int read_timeout_sec;
    int max_keepalive_requests;
    char server_tag[128];
    int verbose;
    
    char config_file[256];
    she_security_config_t security_cfg;
    
    /* Basic Auth settings */
    int auth_enabled;
    char auth_path[128];     /* e.g. "/secure/" or "/admin/" */
    char auth_user[64];     /* Configured via she.conf or SHE_AUTH_USER env */
    char auth_pass[64];     /* Configured via she.conf or SHE_AUTH_PASS env */
    
    /* Vhost settings */
    int vhost_enabled;
    char vhost_map[512];    /* e.g. "api.local:./www/api,docs.local:./www/docs" */
    
    /* Phase 4: Deflate / Compression settings */
    int deflate_enabled;
    int deflate_min_size;
    
    /* Phase 4: Rewrite & Redirect settings */
    int rewrite_enabled;
    char rewrite_rules[512];    /* e.g. "/old-docs=>/docs/,/api/ping=>/api/index.html" */
    char redirect_rules[512];   /* e.g. "/legacy=>301:/index.html,/guide=>302:/docs/" */
    
    /* Phase 4: Reverse Proxy settings */
    int proxy_enabled;
    char proxy_path[128];       /* e.g. "/proxy" or "/upstream" */
    char proxy_backend[128];    /* e.g. "127.0.0.1:3000" */
    
    /* Phase 4: Multi-Worker Process Model */
    int workers;                /* default: 1 */

    /* Native OpenSSL TLS / HTTPS settings (mod_ssl) */
    int ssl_enabled;
    int ssl_tls_port;           /* 0 = TLS on server.port, >0 = dedicated HTTPS listener port */
    char ssl_cert_file[256];
    char ssl_key_file[256];
} she_server_config_t;

typedef struct {
    uint64_t total_connections;
    uint64_t total_requests;
    uint32_t active_connections;
    uint64_t bytes_read;
    uint64_t bytes_written;
    time_t start_time;
    
    /* HTTP response code counters */
    uint64_t status_200;
    uint64_t status_206;
    uint64_t status_301;
    uint64_t status_302;
    uint64_t status_304;
    uint64_t status_400;
    uint64_t status_401;
    uint64_t status_403;
    uint64_t status_404;
    uint64_t status_405;
    uint64_t status_429;
    uint64_t status_500;
    
    /* Phase 4 metrics */
    uint64_t requests_compressed;
    uint64_t bytes_compressed_saved;
    uint64_t requests_proxied;

    /* Phase 13 self-healing & reload metrics */
    uint64_t config_reloads;
    time_t last_reload_time;
} she_server_stats_t;

struct she_server {
    int srv_socket;
    int tls_socket;
    int tls_active;
    she_fdevent_system_t *ev;
    she_server_config_t config;
    she_server_stats_t stats;
    
    she_connection_t **fd_to_con;
    int max_con_fds;
    
    she_plugin_array_t plugins;
    she_security_t *security;
    
    volatile int is_running;
};

/* Compatibility typedefs */
typedef she_server_config_t server_config_t;
typedef she_server_stats_t server_stats_t;
typedef she_server_t server_t;

extern she_server_t *g_she_server;
#define g_server g_she_server

she_server_t *she_server_init(const she_server_config_t *cfg);
void she_server_free(she_server_t *srv);
int she_server_start(she_server_t *srv);
void she_server_stop(she_server_t *srv);
int she_server_step(she_server_t *srv, int timeout_ms);
int she_server_hot_reload_config(she_server_t *srv, const char *conf_path);
int she_server_drain_connections(she_server_t *srv, int max_wait_ms);

void she_server_close_connection(she_server_t *srv, she_connection_t *con);

/* Compatibility macros */
#define server_init she_server_init
#define server_free she_server_free
#define server_start she_server_start
#define server_stop she_server_stop
#define server_step she_server_step
#define server_close_connection she_server_close_connection

#endif /* SHE_SERVER_H */
