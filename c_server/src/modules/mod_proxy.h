#ifndef MOD_PROXY_H
#define MOD_PROXY_H

#include "modules/she_plugin.h"
#include "core/she_buffer.h"
#include <stddef.h>
#include <time.h>

typedef struct she_server she_server_t;
typedef struct she_connection she_connection_t;

/**
 * mod_proxy: SHE Real Non-Blocking Reverse Proxy and Upstream Gateway Subsystem
 *
 * Implements asynchronous epoll-driven HTTP/1.1 reverse proxying to
 * proxy.backend with X-Forwarded-* headers, request body forwarding,
 * /proxy-status telemetry, and 502/504 upstream error handling.
 */
she_plugin_t *mod_proxy_plugin_init(void);
void she_proxy_cleanup_connection(she_server_t *srv, she_connection_t *con);
int she_proxy_check_timeout(she_server_t *srv, she_connection_t *con, time_t now, int timeout_sec);

#define SHE_PROXY_MAX_BACKENDS 16

typedef struct {
    char host[128];
    char port[16];
    char addr[152];
} she_proxy_backend_spec_t;

/* Parses a comma-separated list of upstream endpoints into out[0..max_out-1].
 * Supports IPv4:port, hostname:port, [IPv6]:port, optional http:// prefix,
 * and Unix Domain Sockets (unix:/path/to.sock or unix:///path/to.sock).
 * Returns the number of valid backends parsed (0 on empty/invalid input). */
int she_proxy_parse_backend_list(const char *raw_list,
                                 she_proxy_backend_spec_t *out, int max_out);

/* RFC 9112 §7.1 chunked body decoder.
 * Returns 1 when complete (writing decoded payload to out_body if non-NULL),
 * 0 when incomplete (more bytes needed), or -1 on malformed/oversized input. */
int she_proxy_decode_chunked(const char *src, size_t src_len,
                             she_buffer_t *out_body, size_t max_bytes);

#endif /* MOD_PROXY_H */
