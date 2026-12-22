#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <time.h>
#include "modules/mod_metrics.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static uint64_t g_metrics_scrapes = 0;

static she_handler_t she_metrics_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    g_metrics_scrapes = 0;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_metrics_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    free(p);
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_metrics_handle_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/metrics") == 0 || strcmp(path, "/metrics-json") == 0) {
        g_metrics_scrapes++;
        int is_json = (strcmp(path, "/metrics-json") == 0);
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query && strstr(query, "json=1")) {
            is_json = 1;
        }

        she_server_stats_t snap;
        she_stats_snapshot(srv, &snap);

        size_t plugin_cnt = srv ? srv->plugins.count : 0;
        long uptime = (snap.start_time > 0) ? (long)(time(NULL) - snap.start_time) : 0L;
        if (uptime < 0) uptime = 0;

        char body[8192];
        int body_len = 0;

        if (is_json) {
            body_len = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_metrics\",\n"
                "  \"format\": \"OpenMetrics/Prometheus\",\n"
                "  \"shared_memory_cluster\": %s,\n"
                "  \"workers_active\": %u,\n"
                "  \"worker_restarts_total\": %" PRIu64 ",\n"
                "  \"scrapes_total\": %" PRIu64 ",\n"
                "  \"uptime_seconds\": %ld,\n"
                "  \"plugins_loaded\": %zu,\n"
                "  \"connections_total\": %" PRIu64 ",\n"
                "  \"connections_active\": %u,\n"
                "  \"requests_total\": %" PRIu64 ",\n"
                "  \"proxy_requests_total\": %" PRIu64 ",\n"
                "  \"fastcgi_requests_total\": %" PRIu64 ",\n"
                "  \"fastcgi_errors_total\": %" PRIu64 ",\n"
                "  \"http2_connections_total\": %" PRIu64 ",\n"
                "  \"http2_streams_total\": %" PRIu64 ",\n"
                "  \"http2_frames_rx_total\": %" PRIu64 ",\n"
                "  \"http2_frames_tx_total\": %" PRIu64 ",\n"
                "  \"mtls_verified_total\": %" PRIu64 ",\n"
                "  \"mtls_rejected_total\": %" PRIu64 ",\n"
                "  \"websocket_handshakes_total\": %" PRIu64 ",\n"
                "  \"websocket_active_sessions\": %u,\n"
                "  \"websocket_frames_rx_total\": %" PRIu64 ",\n"
                "  \"websocket_frames_tx_total\": %" PRIu64 ",\n"
                "  \"bytes_read_total\": %" PRIu64 ",\n"
                "  \"bytes_written_total\": %" PRIu64 ",\n"
                "  \"config_reloads_total\": %" PRIu64 ",\n"
                "  \"security_rate_blocks_total\": %" PRIu64 ",\n"
                "  \"security_host_rejections_total\": %" PRIu64 ",\n"
                "  \"http_status_200\": %" PRIu64 ",\n"
                "  \"http_status_401\": %" PRIu64 ",\n"
                "  \"http_status_404\": %" PRIu64 ",\n"
                "  \"http_status_429\": %" PRIu64 ",\n"
                "  \"http_status_500\": %" PRIu64 "\n"
                "}\n",
                g_she_shared_stats ? "true" : "false",
                snap.active_workers,
                snap.worker_restarts,
                g_metrics_scrapes, uptime, plugin_cnt,
                snap.total_connections, snap.active_connections,
                snap.total_requests, snap.requests_proxied,
                snap.fcgi_requests, snap.fcgi_errors,
                snap.h2_connections, snap.h2_streams,
                snap.h2_frames_rx, snap.h2_frames_tx,
                snap.mtls_verified, snap.mtls_rejected,
                snap.ws_handshakes, snap.ws_active_sessions,
                snap.ws_frames_rx, snap.ws_frames_tx,
                snap.bytes_read, snap.bytes_written,
                snap.config_reloads, snap.rate_blocks, snap.host_rejections,
                snap.status_200, snap.status_401, snap.status_404, snap.status_429, snap.status_500
            );
        } else {
            body_len = snprintf(body, sizeof(body),
                "# HELP she_uptime_seconds Total uptime of the SHE C11 engine in seconds\n"
                "# TYPE she_uptime_seconds gauge\n"
                "she_uptime_seconds %ld\n"
                "# HELP she_workers_active Number of active SO_REUSEPORT worker processes\n"
                "# TYPE she_workers_active gauge\n"
                "she_workers_active %u\n"
                "# HELP she_worker_restarts_total Unexpected worker crashes respawned by supervisor\n"
                "# TYPE she_worker_restarts_total counter\n"
                "she_worker_restarts_total %" PRIu64 "\n"
                "# HELP she_plugins_loaded Number of active registered SHE plugins\n"
                "# TYPE she_plugins_loaded gauge\n"
                "she_plugins_loaded %zu\n"
                "# HELP she_connections_total Cumulative accepted TCP connections\n"
                "# TYPE she_connections_total counter\n"
                "she_connections_total %" PRIu64 "\n"
                "# HELP she_connections_active Current active open connections\n"
                "# TYPE she_connections_active gauge\n"
                "she_connections_active %u\n"
                "# HELP she_requests_total Cumulative HTTP requests processed\n"
                "# TYPE she_requests_total counter\n"
                "she_requests_total %" PRIu64 "\n"
                "# HELP she_proxy_requests_total Cumulative reverse proxy requests forwarded\n"
                "# TYPE she_proxy_requests_total counter\n"
                "she_proxy_requests_total %" PRIu64 "\n"
                "# HELP she_fastcgi_requests_total Cumulative FastCGI 1.0 upstream requests dispatched\n"
                "# TYPE she_fastcgi_requests_total counter\n"
                "she_fastcgi_requests_total %" PRIu64 "\n"
                "# HELP she_fastcgi_errors_total Cumulative FastCGI 1.0 upstream failures or timeouts\n"
                "# TYPE she_fastcgi_errors_total counter\n"
                "she_fastcgi_errors_total %" PRIu64 "\n"
                "# HELP she_http2_connections_total Cumulative HTTP/2 (h2c / ALPN h2) upgraded connections\n"
                "# TYPE she_http2_connections_total counter\n"
                "she_http2_connections_total %" PRIu64 "\n"
                "# HELP she_http2_streams_total Cumulative HTTP/2 multiplexed streams dispatched\n"
                "# TYPE she_http2_streams_total counter\n"
                "she_http2_streams_total %" PRIu64 "\n"
                "# HELP she_http2_frames_rx_total Cumulative inbound HTTP/2 binary frames decoded\n"
                "# TYPE she_http2_frames_rx_total counter\n"
                "she_http2_frames_rx_total %" PRIu64 "\n"
                "# HELP she_http2_frames_tx_total Cumulative outbound HTTP/2 binary frames transmitted\n"
                "# TYPE she_http2_frames_tx_total counter\n"
                "she_http2_frames_tx_total %" PRIu64 "\n"
                "# HELP she_mtls_verified_total Cumulative verified X.509 mTLS client handshakes\n"
                "# TYPE she_mtls_verified_total counter\n"
                "she_mtls_verified_total %" PRIu64 "\n"
                "# HELP she_mtls_rejected_total Cumulative rejected X.509 mTLS client handshakes\n"
                "# TYPE she_mtls_rejected_total counter\n"
                "she_mtls_rejected_total %" PRIu64 "\n"
                "# HELP she_websocket_handshakes_total Cumulative RFC 6455 WebSocket upgrades\n"
                "# TYPE she_websocket_handshakes_total counter\n"
                "she_websocket_handshakes_total %" PRIu64 "\n"
                "# HELP she_websocket_active_sessions Current open WebSocket streams\n"
                "# TYPE she_websocket_active_sessions gauge\n"
                "she_websocket_active_sessions %u\n"
                "# HELP she_websocket_frames_rx_total Cumulative inbound WebSocket frames decoded\n"
                "# TYPE she_websocket_frames_rx_total counter\n"
                "she_websocket_frames_rx_total %" PRIu64 "\n"
                "# HELP she_websocket_frames_tx_total Cumulative outbound WebSocket frames transmitted\n"
                "# TYPE she_websocket_frames_tx_total counter\n"
                "she_websocket_frames_tx_total %" PRIu64 "\n"
                "# HELP she_bytes_read_total Total bytes read from sockets\n"
                "# TYPE she_bytes_read_total counter\n"
                "she_bytes_read_total %" PRIu64 "\n"
                "# HELP she_bytes_written_total Total bytes written to sockets\n"
                "# TYPE she_bytes_written_total counter\n"
                "she_bytes_written_total %" PRIu64 "\n"
                "# HELP she_config_reloads_total Zero-downtime SIGHUP/API config reloads\n"
                "# TYPE she_config_reloads_total counter\n"
                "she_config_reloads_total %" PRIu64 "\n"
                "# HELP she_security_rate_blocks_total Requests blocked by token-bucket rate limiter\n"
                "# TYPE she_security_rate_blocks_total counter\n"
                "she_security_rate_blocks_total %" PRIu64 "\n"
                "# HELP she_http_responses_total HTTP responses partitioned by status code\n"
                "# TYPE she_http_responses_total counter\n"
                "she_http_responses_total{code=\"200\"} %" PRIu64 "\n"
                "she_http_responses_total{code=\"401\"} %" PRIu64 "\n"
                "she_http_responses_total{code=\"404\"} %" PRIu64 "\n"
                "she_http_responses_total{code=\"429\"} %" PRIu64 "\n"
                "she_http_responses_total{code=\"500\"} %" PRIu64 "\n"
                "# HELP she_metrics_scrapes_total Total Prometheus /metrics scrapes served\n"
                "# TYPE she_metrics_scrapes_total counter\n"
                "she_metrics_scrapes_total %" PRIu64 "\n",
                uptime, snap.active_workers, snap.worker_restarts, plugin_cnt,
                snap.total_connections, snap.active_connections,
                snap.total_requests, snap.requests_proxied,
                snap.fcgi_requests, snap.fcgi_errors,
                snap.h2_connections, snap.h2_streams,
                snap.h2_frames_rx, snap.h2_frames_tx,
                snap.mtls_verified, snap.mtls_rejected,
                snap.ws_handshakes, snap.ws_active_sessions,
                snap.ws_frames_rx, snap.ws_frames_tx,
                snap.bytes_read, snap.bytes_written,
                snap.config_reloads, snap.rate_blocks,
                snap.status_200, snap.status_401, snap.status_404, snap.status_429, snap.status_500,
                g_metrics_scrapes
            );
        }

        con->http_status = 200;
        she_stats_inc_status(srv, 200);
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Prometheus Exporter)\r\n");
        she_buffer_append_string(con->response_headers,
            is_json ? "Content-Type: application/json; charset=utf-8\r\n"
                    : "Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    return SHE_HANDLER_GO_ON;
}

she_plugin_t *mod_metrics_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_metrics";
    p->description = "Real-Time Prometheus OpenMetrics (/metrics) Exporter & Cluster Telemetry Snapshot";
    p->init = she_metrics_init;
    p->cleanup = she_metrics_cleanup;
    p->handle_subrequest_start = she_metrics_handle_subrequest_start;

    return p;
}
