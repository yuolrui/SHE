#ifndef SHE_SERVER_H
#define SHE_SERVER_H

#include <time.h>
#include <stdint.h>
#include <stdatomic.h>
#include <sys/types.h>
#include "event/she_fdevent.h"
#include "core/she_connection.h"
#include "modules/she_plugin.h"
#include "security/she_security.h"

#define SHE_MAX_WORKERS 32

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
    char proxy_backend[512];    /* e.g. "127.0.0.1:3000" or "127.0.0.1:9001,127.0.0.1:9002" */
    int proxy_pool_size;        /* 0 = disabled, default 16 idle upstream connections */
    int proxy_fail_cooldown_sec;/* Passive circuit-breaker cooldown (default 10s) */
    
    /* Phase 4: Multi-Worker Process Model */
    int workers;                /* default: 1 */

    /* Native OpenSSL TLS / HTTPS & mTLS settings (mod_ssl / mod_mtls) */
    int ssl_enabled;
    int ssl_tls_port;           /* 0 = TLS on server.port, >0 = dedicated HTTPS listener port */
    char ssl_cert_file[256];
    char ssl_key_file[256];
    char ssl_client_ca_file[256]; /* Optional CA PEM file for mTLS client verification */
    char ssl_crl_file[256];       /* Optional X.509 CRL PEM file for client cert revocation checks */
    int ssl_verify_client;        /* 0 = off, 1 = optional verify, 2 = require verified client cert */
    char ssl_require_spiffe_prefix[128]; /* Optional SPIFFE URI SAN prefix check */
    int auth_mtls_allow;          /* 0 = Basic Auth required, 1 = verified mTLS satisfies auth */

    /* FastCGI 1.0 TCP upstream gateway settings (mod_fastcgi) */
    int fastcgi_enabled;
    char fastcgi_path[128];     /* e.g. "/fastcgi" */
    char fastcgi_backend[512];  /* e.g. "127.0.0.1:9000" or comma-separated list */
    int fastcgi_fail_cooldown_sec; /* Passive circuit-breaker cooldown (default 10s) */

    /* HTTP/2 binary framing settings (mod_http2) */
    int http2_enabled;          /* 1 = enable h2c prior-knowledge & TLS ALPN h2 */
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

    /* WebSocket & Cluster Supervisor metrics */
    uint64_t ws_handshakes;
    uint64_t ws_frames_rx;
    uint64_t ws_frames_tx;
    uint32_t ws_active_sessions;
    uint64_t rate_blocks;
    uint64_t host_rejections;
    uint64_t worker_restarts;
    uint32_t active_workers;

    /* FastCGI & HTTP/2 dataplane metrics */
    uint64_t fcgi_requests;
    uint64_t fcgi_errors;
    uint64_t h2_connections;
    uint64_t h2_streams;
    uint64_t h2_frames_rx;
    uint64_t h2_frames_tx;
    uint64_t mtls_verified;
    uint64_t mtls_rejected;
} she_server_stats_t;

typedef struct {
    _Atomic uint64_t total_connections;
    _Atomic uint64_t total_requests;
    _Atomic uint32_t worker_active_connections[SHE_MAX_WORKERS];
    _Atomic uint32_t worker_ws_sessions[SHE_MAX_WORKERS];
    _Atomic uint32_t worker_ready[SHE_MAX_WORKERS];
    _Atomic uint64_t bytes_read;
    _Atomic uint64_t bytes_written;
    _Atomic uint64_t status_200;
    _Atomic uint64_t status_206;
    _Atomic uint64_t status_301;
    _Atomic uint64_t status_302;
    _Atomic uint64_t status_304;
    _Atomic uint64_t status_400;
    _Atomic uint64_t status_401;
    _Atomic uint64_t status_403;
    _Atomic uint64_t status_404;
    _Atomic uint64_t status_405;
    _Atomic uint64_t status_429;
    _Atomic uint64_t status_500;
    _Atomic uint64_t requests_compressed;
    _Atomic uint64_t bytes_compressed_saved;
    _Atomic uint64_t requests_proxied;
    _Atomic uint64_t config_reloads;
    _Atomic uint64_t rate_blocks;
    _Atomic uint64_t host_rejections;
    _Atomic uint64_t ws_handshakes;
    _Atomic uint64_t ws_frames_rx;
    _Atomic uint64_t ws_frames_tx;
    _Atomic uint64_t worker_restarts;
    _Atomic uint32_t active_workers;
    _Atomic uint64_t fcgi_requests;
    _Atomic uint64_t fcgi_errors;
    _Atomic uint64_t h2_connections;
    _Atomic uint64_t h2_streams;
    _Atomic uint64_t h2_frames_rx;
    _Atomic uint64_t h2_frames_tx;
    _Atomic uint64_t mtls_verified;
    _Atomic uint64_t mtls_rejected;
    _Atomic time_t start_time;
    _Atomic time_t last_reload_time;
} she_shared_stats_t;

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
extern she_shared_stats_t *g_she_shared_stats;
extern int g_she_worker_slot;
#define g_server g_she_server

she_server_t *she_server_init(const she_server_config_t *cfg);
void she_server_free(she_server_t *srv);
int she_server_start(she_server_t *srv);
void she_server_stop(she_server_t *srv);
int she_server_step(she_server_t *srv, int timeout_ms);
int she_server_hot_reload_config(she_server_t *srv, const char *conf_path);
int she_server_drain_connections(she_server_t *srv, int max_wait_ms);

void she_server_close_connection(she_server_t *srv, she_connection_t *con);

/* Synchronized local + shared-memory telemetry helpers */
void she_stats_inc_connection(she_server_t *srv);
void she_stats_dec_connection(she_server_t *srv);
void she_stats_inc_request(she_server_t *srv);
void she_stats_add_bytes_read(she_server_t *srv, uint64_t bytes);
void she_stats_add_bytes_written(she_server_t *srv, uint64_t bytes);
void she_stats_inc_status(she_server_t *srv, int status);
void she_stats_inc_compressed(she_server_t *srv, uint64_t bytes_saved);
void she_stats_inc_proxied(she_server_t *srv);
void she_stats_inc_reload(she_server_t *srv, time_t reload_ts);
void she_stats_inc_rate_block(she_server_t *srv);
void she_stats_inc_host_rejection(she_server_t *srv);
void she_stats_inc_ws_handshake(she_server_t *srv);
void she_stats_dec_ws_session(she_server_t *srv);
void she_stats_inc_ws_rx(she_server_t *srv);
void she_stats_inc_ws_tx(she_server_t *srv);
void she_stats_inc_fcgi_req(she_server_t *srv);
void she_stats_inc_fcgi_err(she_server_t *srv);
void she_stats_inc_h2_conn(she_server_t *srv);
void she_stats_inc_h2_stream(she_server_t *srv);
void she_stats_inc_h2_rx(she_server_t *srv);
void she_stats_inc_h2_tx(she_server_t *srv);
void she_stats_inc_mtls_verified(she_server_t *srv);
void she_stats_inc_mtls_rejected(she_server_t *srv);
void she_stats_snapshot(const she_server_t *srv, she_server_stats_t *out);

/* Compatibility macros */
#define server_init she_server_init
#define server_free she_server_free
#define server_start she_server_start
#define server_stop she_server_stop
#define server_step she_server_step
#define server_close_connection she_server_close_connection

#endif /* SHE_SERVER_H */
