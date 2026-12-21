#include "modules/mod_websocket.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include <openssl/sha.h>
#include <openssl/evp.h>
#include <inttypes.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <stdio.h>
#include <stdlib.h>

#define SHE_WS_MAX_PAYLOAD_BYTES (1024U * 1024U)

static const char WS_GUID[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

int she_websocket_compute_accept(const char *key, char *out_accept, size_t out_max) {
    if (!key || !*key || !out_accept || out_max < 32) return -1;

    char combined[256];
    int clen = snprintf(combined, sizeof(combined), "%s%s", key, WS_GUID);
    if (clen <= 0 || (size_t)clen >= sizeof(combined)) return -1;

    unsigned char sha_res[SHA_DIGEST_LENGTH];
    SHA1((const unsigned char *)combined, (size_t)clen, sha_res);

    int b64_len = EVP_EncodeBlock((unsigned char *)out_accept, sha_res, SHA_DIGEST_LENGTH);
    if (b64_len < 0) return -1;
    out_accept[b64_len] = '\0';
    return 0;
}

static int ws_queue_frame(she_chunkqueue_t *cq, uint8_t fin, uint8_t opcode,
                          const uint8_t *payload, size_t len) {
    if (!cq) return -1;
    uint8_t hdr[10];
    size_t hlen = 0;

    hdr[0] = (uint8_t)(((fin ? 1U : 0U) << 7) | (opcode & 0x0FU));
    if (len <= 125U) {
        hdr[1] = (uint8_t)len;
        hlen = 2;
    } else if (len <= 65535U) {
        hdr[1] = 126U;
        hdr[2] = (uint8_t)((len >> 8) & 0xFFU);
        hdr[3] = (uint8_t)(len & 0xFFU);
        hlen = 4;
    } else {
        hdr[1] = 127U;
        uint64_t l64 = (uint64_t)len;
        for (int i = 0; i < 8; i++) {
            hdr[2 + i] = (uint8_t)((l64 >> ((7 - i) * 8)) & 0xFFU);
        }
        hlen = 10;
    }

    if (she_chunkqueue_append_mem(cq, (const char *)hdr, hlen) != 0) {
        return -1;
    }
    if (len > 0 && payload) {
        if (she_chunkqueue_append_mem(cq, (const char *)payload, len) != 0) {
            return -1;
        }
    }
    return 0;
}

static void ws_queue_close_code(she_server_t *srv, she_connection_t *con, uint16_t code) {
    uint8_t body[2];
    body[0] = (uint8_t)((code >> 8) & 0xFFU);
    body[1] = (uint8_t)(code & 0xFFU);
    if (ws_queue_frame(con->write_queue, 1, 0x8, body, sizeof(body)) == 0) {
        she_stats_inc_ws_tx(srv);
    }
}

void she_websocket_on_close(she_server_t *srv, she_connection_t *con) {
    if (!con || !con->is_websocket) return;
    con->is_websocket = 0;
    she_stats_dec_ws_session(srv);
}

int she_websocket_process_buffer(she_server_t *srv, she_connection_t *con) {
    if (!con || !con->read_buf || !con->write_queue) return 0;

    int queued = 0;

    while (she_buffer_len(con->read_buf) >= 2) {
        const uint8_t *buf = (const uint8_t *)she_buffer_cstr(con->read_buf);
        size_t avail = she_buffer_len(con->read_buf);

        uint8_t fin = (buf[0] >> 7) & 0x01U;
        uint8_t rsv = (buf[0] >> 4) & 0x07U;
        uint8_t opcode = buf[0] & 0x0FU;
        uint8_t masked = (buf[1] >> 7) & 0x01U;
        uint64_t payload_len = buf[1] & 0x7FU;
        size_t hdr_len = 2;

        if (rsv != 0) {
            con->keep_alive = 0;
            ws_queue_close_code(srv, con, 1002);
            return -1;
        }

        if (!(opcode == 0x0 || opcode == 0x1 || opcode == 0x2 ||
              opcode == 0x8 || opcode == 0x9 || opcode == 0xA)) {
            con->keep_alive = 0;
            ws_queue_close_code(srv, con, 1002);
            return -1;
        }

        /* RFC 6455 section 5.1: client-to-server frames must be masked */
        if (!masked) {
            con->keep_alive = 0;
            ws_queue_close_code(srv, con, 1002);
            return -1;
        }

        if (payload_len == 126U) {
            if (avail < 4) {
                return queued ? 1 : 0;
            }
            payload_len = ((uint64_t)buf[2] << 8) | (uint64_t)buf[3];
            hdr_len = 4;
        } else if (payload_len == 127U) {
            if (avail < 10) {
                return queued ? 1 : 0;
            }
            if (buf[2] & 0x80U) {
                con->keep_alive = 0;
                ws_queue_close_code(srv, con, 1002);
                return -1;
            }
            payload_len = 0;
            for (int i = 0; i < 8; i++) {
                payload_len = (payload_len << 8) | (uint64_t)buf[2 + i];
            }
            hdr_len = 10;
        }

        /* RFC 6455 section 5.5: control frames must not be fragmented and length <= 125 */
        if (opcode >= 0x8U && (!fin || payload_len > 125U)) {
            con->keep_alive = 0;
            ws_queue_close_code(srv, con, 1002);
            return -1;
        }

        if (payload_len > SHE_WS_MAX_PAYLOAD_BYTES) {
            con->keep_alive = 0;
            ws_queue_close_code(srv, con, 1009);
            return -1;
        }

        size_t mask_offset = hdr_len;
        hdr_len += 4;
        size_t frame_total = hdr_len + (size_t)payload_len;
        if (avail < frame_total) {
            return queued ? 1 : 0;
        }

        uint8_t stack_buf[4096];
        uint8_t *payload = stack_buf;
        if (payload_len > sizeof(stack_buf)) {
            payload = (uint8_t *)malloc((size_t)payload_len);
            if (!payload) {
                con->keep_alive = 0;
                ws_queue_close_code(srv, con, 1011);
                return -1;
            }
        }

        const uint8_t *mask = buf + mask_offset;
        const uint8_t *enc = buf + hdr_len;
        for (size_t i = 0; i < (size_t)payload_len; i++) {
            payload[i] = enc[i] ^ mask[i & 3U];
        }

        she_stats_inc_ws_rx(srv);

        if (opcode == 0x8U) {
            /* RFC 6455 Close handshake */
            if (payload_len >= 2) {
                if (ws_queue_frame(con->write_queue, 1, 0x8, payload, 2) == 0) {
                    she_stats_inc_ws_tx(srv);
                    queued = 1;
                }
            } else {
                ws_queue_close_code(srv, con, 1000);
                queued = 1;
            }
            con->keep_alive = 0;
            if (payload != stack_buf) free(payload);
            she_buffer_consume(con->read_buf, frame_total);
            return queued ? 1 : 0;
        } else if (opcode == 0x9U) {
            /* Ping -> Pong with identical payload */
            if (ws_queue_frame(con->write_queue, 1, 0xA, payload, (size_t)payload_len) == 0) {
                she_stats_inc_ws_tx(srv);
                queued = 1;
            }
        } else if (opcode == 0xAU) {
            /* Pong heartbeat consumed */
        } else {
            /* Text (0x1), Binary (0x2), or Continuation (0x0): full-duplex unmasked server echo */
            if (ws_queue_frame(con->write_queue, fin, opcode, payload, (size_t)payload_len) == 0) {
                she_stats_inc_ws_tx(srv);
                queued = 1;
            }
        }

        if (payload != stack_buf) {
            free(payload);
        }
        she_buffer_consume(con->read_buf, frame_total);
    }

    return queued ? 1 : 0;
}

static she_handler_t mod_websocket_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)p_data;
    const char *uri = she_buffer_cstr(con->request.uri_path);
    if (!uri) return SHE_HANDLER_GO_ON;

    int is_ws_path = (strcmp(uri, "/ws") == 0 || strcmp(uri, "/ws/") == 0 ||
                      strncmp(uri, "/ws/", 4) == 0 || strcmp(uri, "/websocket") == 0);

    const char *upgrade = she_http_request_get_header(&con->request, "Upgrade");
    const char *connection = she_http_request_get_header(&con->request, "Connection");

    int is_ws_upgrade = (upgrade && strcasecmp(upgrade, "websocket") == 0) &&
                        (connection && strcasestr(connection, "Upgrade") != NULL);

    if (is_ws_upgrade) {
        if (con->is_http2) {
            con->keep_alive = 0;
            she_generate_error_response(srv, con, 400);
            she_stats_inc_status(srv, 400);
            con->state = SHE_CON_STATE_RESPONSE_START;
            return SHE_HANDLER_FINISHED;
        }

        if (con->request.method != SHE_HTTP_METHOD_GET) {
            con->keep_alive = 0;
            she_generate_error_response(srv, con, 405);
            she_stats_inc_status(srv, 405);
            con->state = SHE_CON_STATE_RESPONSE_START;
            return SHE_HANDLER_FINISHED;
        }

        const char *ws_ver = she_http_request_get_header(&con->request, "Sec-WebSocket-Version");
        if (ws_ver && strcmp(ws_ver, "13") != 0) {
            con->keep_alive = 0;
            she_generate_error_response(srv, con, 400);
            she_stats_inc_status(srv, 400);
            con->state = SHE_CON_STATE_RESPONSE_START;
            return SHE_HANDLER_FINISHED;
        }

        const char *ws_key = she_http_request_get_header(&con->request, "Sec-WebSocket-Key");
        if (!ws_key || !*ws_key || strlen(ws_key) > 128) {
            con->keep_alive = 0;
            she_generate_error_response(srv, con, 400);
            she_stats_inc_status(srv, 400);
            con->state = SHE_CON_STATE_RESPONSE_START;
            return SHE_HANDLER_FINISHED;
        }

        char ws_accept[64];
        if (she_websocket_compute_accept(ws_key, ws_accept, sizeof(ws_accept)) != 0) {
            con->keep_alive = 0;
            she_generate_error_response(srv, con, 500);
            she_stats_inc_status(srv, 500);
            con->state = SHE_CON_STATE_RESPONSE_START;
            return SHE_HANDLER_FINISHED;
        }

        con->http_status = 101;
        con->is_websocket = 1;
        con->ws_handshake_logged = 0;
        con->keep_alive = 1;
        she_stats_inc_ws_handshake(srv);

        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);

        she_buffer_append_printf(con->response_headers,
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Accept: %s\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "Server: %s\r\n"
            "\r\n",
            ws_accept,
            srv->config.server_tag);

        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        con->state = SHE_CON_STATE_RESPONSE_START;
        return SHE_HANDLER_FINISHED;
    }

    if (is_ws_path) {
        con->http_status = 200;
        she_stats_inc_status(srv, 200);
        she_server_stats_t snap;
        she_stats_snapshot(srv, &snap);

        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);

        char date_buf[64];
        time_t now = time(NULL);
        struct tm tm;
        gmtime_r(&now, &tm);
        strftime(date_buf, sizeof(date_buf), "%a, %d %b %Y %H:%M:%S GMT", &tm);

        int is_json = (con->request.uri_query && strstr(she_buffer_cstr(con->request.uri_query), "json"));
        char body[2048];
        int body_len;

        if (is_json) {
            body_len = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_websocket\",\n"
                "  \"mode\": \"full-duplex-rfc6455\",\n"
                "  \"protocol\": \"RFC 6455\",\n"
                "  \"status\": \"listening\",\n"
                "  \"endpoint\": \"/ws\",\n"
                "  \"guid\": \"%s\",\n"
                "  \"active_sessions\": %u,\n"
                "  \"handshakes_total\": %" PRIu64 ",\n"
                "  \"frames_rx\": %" PRIu64 ",\n"
                "  \"frames_tx\": %" PRIu64 ",\n"
                "  \"supported_opcodes\": {\n"
                "    \"0x0\": \"continuation\",\n"
                "    \"0x1\": \"text\",\n"
                "    \"0x2\": \"binary\",\n"
                "    \"0x8\": \"close\",\n"
                "    \"0x9\": \"ping\",\n"
                "    \"0xA\": \"pong\"\n"
                "  }\n"
                "}\n",
                WS_GUID,
                snap.ws_active_sessions,
                snap.ws_handshakes,
                snap.ws_frames_rx,
                snap.ws_frames_tx);
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE WebSocket Subsystem</title>\n"
                "<style>\n"
                "  body{font-family:sans-serif;background:#0b0f19;color:#f1f5f9;padding:40px;margin:0;}\n"
                "  .card{max-width:700px;margin:0 auto;background:#111827;border:1px solid #10b981;border-radius:12px;padding:30px;}\n"
                "  h2{color:#34d399;margin-top:0;}\n"
                "  pre{background:#030712;padding:14px;border-radius:8px;border:1px solid #064e3b;color:#6ee7b7;font-family:monospace;}\n"
                "</style></head>\n"
                "<body><div class=\"card\">\n"
                "  <h2>SHE RFC 6455 Full-Duplex WebSocket Engine (mod_websocket)</h2>\n"
                "  <p>Supports HTTP/TLS (ws:// &amp; wss://) upgrade, masked frame decoding, 126/127 extended lengths, Text/Binary echo, Ping/Pong, and Close handshakes.</p>\n"
                "  <pre>"
                "GET /ws HTTP/1.1\r\n"
                "Host: localhost:8899\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                "Sec-WebSocket-Version: 13\r\n"
                "</pre>\n"
                "  <p>Active Sessions: %u | Handshakes: %" PRIu64 " | Frames RX/TX: %" PRIu64 "/%" PRIu64 "</p>\n"
                "  <p><a href=\"/ws?json=1\" style=\"color:#34d399;\">View JSON Protocol Telemetry</a></p>\n"
                "</div></body></html>\n",
                snap.ws_active_sessions,
                snap.ws_handshakes,
                snap.ws_frames_rx,
                snap.ws_frames_tx);
        }

        she_buffer_append_printf(con->response_headers,
            "HTTP/1.1 200 OK\r\n"
            "Date: %s\r\n"
            "Server: %s\r\n"
            "Content-Type: %s\r\n"
            "Content-Length: %d\r\n"
            "Connection: %s\r\n"
            "\r\n",
            date_buf,
            srv->config.server_tag,
            is_json ? "application/json; charset=utf-8" : "text/html; charset=utf-8",
            body_len,
            con->keep_alive ? "keep-alive" : "close");

        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        if (con->request.method != SHE_HTTP_METHOD_HEAD) {
            she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        }

        con->state = SHE_CON_STATE_RESPONSE_START;
        return SHE_HANDLER_FINISHED;
    }

    return SHE_HANDLER_GO_ON;
}

she_plugin_t *mod_websocket_plugin_init(void) {
    static she_plugin_t p;
    memset(&p, 0, sizeof(p));
    p.version = 1;
    p.name = "mod_websocket";
    p.description = "SHE RFC 6455 WebSocket Handshake & Full-Duplex Frame Engine";
    p.handle_subrequest_start = mod_websocket_subrequest_start;
    return &p;
}
