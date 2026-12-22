#ifndef MOD_HTTP2_H
#define MOD_HTTP2_H

#include "modules/she_plugin.h"
#include <stddef.h>
#include <stdint.h>

typedef struct she_server she_server_t;
typedef struct she_connection she_connection_t;

/**
 * mod_http2: SHE HTTP/2 Binary Framing, HPACK & Multiplexed Stream Engine (RFC 9113 / RFC 7541)
 *
 * Implements:
 * 1. HTTP/2 24-byte Client Connection Preface verification (h2c prior-knowledge & TLS ALPN h2)
 * 2. 9-byte Binary Frame Header construction & parsing (Length, Type, Flags, Stream ID)
 * 3. Server SETTINGS handshake + ACK, PING ACK, WINDOW_UPDATE, PRIORITY, RST_STREAM, GOAWAY
 * 4. RFC 7541 HPACK header decoding (static table 1..61, FIFO dynamic table, Appendix B Huffman)
 * 5. Stream dispatch through SHE security pipeline, plugins, and static docroot + HTTP/2 response framing
 * 6. Runtime HTTP/2 telemetry & status monitor (/h2-status)
 */

#define SHE_H2_PREFACE "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
#define SHE_H2_PREFACE_LEN 24

/* HTTP/2 Frame Types */
#define SHE_H2_FRAME_DATA          0x00
#define SHE_H2_FRAME_HEADERS       0x01
#define SHE_H2_FRAME_PRIORITY      0x02
#define SHE_H2_FRAME_RST_STREAM    0x03
#define SHE_H2_FRAME_SETTINGS      0x04
#define SHE_H2_FRAME_PUSH_PROMISE  0x05
#define SHE_H2_FRAME_PING          0x06
#define SHE_H2_FRAME_GOAWAY        0x07
#define SHE_H2_FRAME_WINDOW_UPDATE 0x08
#define SHE_H2_FRAME_CONTINUATION  0x09

/* HTTP/2 Frame Flags */
#define SHE_H2_FLAG_NONE        0x00
#define SHE_H2_FLAG_ACK         0x01
#define SHE_H2_FLAG_END_STREAM  0x01
#define SHE_H2_FLAG_END_HEADERS 0x04
#define SHE_H2_FLAG_PADDED      0x08
#define SHE_H2_FLAG_PRIORITY    0x20

/* HTTP/2 SETTINGS Parameters */
#define SHE_H2_SETTINGS_HEADER_TABLE_SIZE      0x01
#define SHE_H2_SETTINGS_ENABLE_PUSH            0x02
#define SHE_H2_SETTINGS_MAX_CONCURRENT_STREAMS 0x03
#define SHE_H2_SETTINGS_INITIAL_WINDOW_SIZE    0x04
#define SHE_H2_SETTINGS_MAX_FRAME_SIZE         0x05
#define SHE_H2_SETTINGS_MAX_HEADER_LIST_SIZE   0x06

/* HTTP/2 Error Codes */
#define SHE_H2_ERR_NO_ERROR            0x00
#define SHE_H2_ERR_PROTOCOL_ERROR      0x01
#define SHE_H2_ERR_INTERNAL_ERROR      0x02
#define SHE_H2_ERR_FLOW_CONTROL_ERROR  0x03
#define SHE_H2_ERR_FRAME_SIZE_ERROR    0x06
#define SHE_H2_ERR_COMPRESSION_ERROR   0x09

#pragma pack(push, 1)
typedef struct {
    uint8_t length[3];  /* 24-bit big-endian length */
    uint8_t type;       /* 8-bit frame type */
    uint8_t flags;      /* 8-bit flags */
    uint32_t stream_id; /* 31-bit stream id with 1-bit reserved */
} she_h2_frame_header_t;
#pragma pack(pop)

she_plugin_t *mod_http2_plugin_init(void);

void she_http2_cleanup_connection(she_server_t *srv, she_connection_t *con);
int she_http2_upgrade_connection(she_server_t *srv, she_connection_t *con);
int she_http2_process_buffer(she_server_t *srv, she_connection_t *con);
int she_http2_complete_async_stream(she_server_t *srv, she_connection_t *con);
void she_http2_pack_frame_header(uint8_t out[9], uint32_t length, uint8_t type,
                                 uint8_t flags, uint32_t stream_id);
int she_http2_huffman_decode(const uint8_t *src, size_t src_len,
                             char *dst, size_t dst_max, size_t *out_len);
int she_http2_static_name_index(const char *name);

#endif /* MOD_HTTP2_H */
