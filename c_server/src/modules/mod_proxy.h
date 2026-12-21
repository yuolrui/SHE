#ifndef MOD_PROXY_H
#define MOD_PROXY_H

#include "modules/she_plugin.h"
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

#endif /* MOD_PROXY_H */
