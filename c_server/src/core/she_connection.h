#ifndef SHE_CONNECTION_H
#define SHE_CONNECTION_H

#include <time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include "core/she_buffer.h"
#include "core/she_chunkqueue.h"
#include "http/she_http_parser.h"
#include <openssl/ssl.h>

/* Forward declaration */
typedef struct she_server she_server_t;

/**
 * SHE (Secure HTTP Engine) Connection 10-State Machine:
 *
 * [CONNECT] -> [REQUEST_START] -> [READ] (read HTTP request)
 *                                  |
 *                                  v
 *                             [REQUEST_END]
 *                                  |
 *                                  v
 *                            [HANDLE_REQUEST] (security checks, plugins, docroot, Range)
 *                                  |
 *                                  v
 *                            [RESPONSE_START] (construct headers + security headers)
 *                                  |
 *                                  v
 *                               [WRITE] (non-blocking chunkqueue + sendfile)
 *                                  |
 *                                  v
 *                            [RESPONSE_END]
 *                            /             \
 *                 (keep-alive)             (close)
 *                      v                      v
 *             [REQUEST_START]              [CLOSE]
 */
typedef enum {
    SHE_CON_STATE_CONNECT = 0,
    SHE_CON_STATE_REQUEST_START,
    SHE_CON_STATE_READ,
    SHE_CON_STATE_REQUEST_END,
    SHE_CON_STATE_HANDLE_REQUEST,
    SHE_CON_STATE_RESPONSE_START,
    SHE_CON_STATE_WRITE,
    SHE_CON_STATE_RESPONSE_END,
    SHE_CON_STATE_ERROR,
    SHE_CON_STATE_CLOSE
} she_con_state_t;

typedef struct she_connection {
    int fd;
    struct sockaddr_storage client_addr;
    char client_ip[64];
    int client_port;
    
    she_con_state_t state;
    time_t state_timestamp;
    time_t request_start_time;
    
    /* Request buffers */
    she_buffer_t *read_buf;
    she_buffer_t *request_body;
    int headers_parsed;
    off_t body_bytes_remaining;
    she_http_request_t request;
    
    /* Response state */
    int http_status;
    she_buffer_t *response_headers;
    she_chunkqueue_t *write_queue;
    
    /* Connection attributes */
    int keep_alive;
    int keep_alive_max_requests;
    int request_count;
    int auth_verified;
    
    /* Native OpenSSL TLS & mTLS state */
    SSL *ssl;
    int is_tls;
    int tls_handshake_done;
    int mtls_verified;
    char mtls_subject[128];
    char mtls_spiffe_id[128];
    char mtls_fingerprint[65];

    /* Non-blocking reverse proxy context (owned by mod_proxy) */
    void *proxy_ctx;

    /* Non-blocking FastCGI 1.0 upstream context (owned by mod_fastcgi) */
    void *fcgi_ctx;

    /* RFC 6455 WebSocket full-duplex upgrade state */
    int is_websocket;
    int ws_handshake_logged;

    /* RFC 9113 HTTP/2 (h2c / ALPN h2) connection state */
    int is_http2;
    void *h2_ctx;
    
    /* Response metrics */
    off_t bytes_sent;
    
    struct she_connection *next;
    struct she_connection *prev;
} she_connection_t;

/* Backward compatibility */
typedef she_con_state_t connection_state_t;
typedef she_connection_t connection_t;

#define CON_STATE_CONNECT         SHE_CON_STATE_CONNECT
#define CON_STATE_REQUEST_START   SHE_CON_STATE_REQUEST_START
#define CON_STATE_READ            SHE_CON_STATE_READ
#define CON_STATE_REQUEST_END     SHE_CON_STATE_REQUEST_END
#define CON_STATE_HANDLE_REQUEST  SHE_CON_STATE_HANDLE_REQUEST
#define CON_STATE_RESPONSE_START  SHE_CON_STATE_RESPONSE_START
#define CON_STATE_WRITE           SHE_CON_STATE_WRITE
#define CON_STATE_RESPONSE_END    SHE_CON_STATE_RESPONSE_END
#define CON_STATE_ERROR           SHE_CON_STATE_ERROR
#define CON_STATE_CLOSE           SHE_CON_STATE_CLOSE

she_connection_t *she_connection_init(int client_fd, const struct sockaddr_storage *client_addr);
void she_connection_free(she_connection_t *con);
void she_connection_reset(she_connection_t *con);

const char *she_connection_state_to_str(she_con_state_t state);
int she_connection_state_machine(she_server_t *srv, she_connection_t *con);
void she_connection_handle_fdevent(void *context, int revents);
void she_generate_error_response(she_server_t *srv, she_connection_t *con, int status);
int she_connection_run_security_checks(she_server_t *srv, she_connection_t *con);
int she_connection_serve_static_response(she_server_t *srv, she_connection_t *con);

/* RFC 9110 conditional caching & precondition helpers */
void she_format_etag(uint64_t inode, uint64_t size, time_t mtime, char *out, size_t out_sz);
int she_etag_matches(const char *if_none_match, const char *etag);
int she_etag_matches_strong(const char *if_match, const char *etag);
int she_ims_not_modified(const char *ims_hdr, time_t file_mtime);
int she_ius_precondition_ok(const char *ius_hdr, time_t file_mtime);
int she_if_range_matches(const char *if_range_hdr, const char *etag, time_t file_mtime);

/* Compatibility macros */
#define connection_init she_connection_init
#define connection_free she_connection_free
#define connection_reset she_connection_reset
#define connection_state_to_str she_connection_state_to_str
#define connection_state_machine she_connection_state_machine
#define connection_handle_fdevent she_connection_handle_fdevent

#endif /* SHE_CONNECTION_H */
