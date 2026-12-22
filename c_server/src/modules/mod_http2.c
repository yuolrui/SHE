#include "modules/mod_http2.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "modules/she_plugin.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#define SHE_H2_MAX_FRAME_LIMIT       65536U
#define SHE_H2_DEFAULT_FRAME_SIZE    16384U
#define SHE_H2_MAX_DYN_ENTRIES       64
#define SHE_H2_MAX_DYN_TABLE_BYTES   4096U
#define SHE_H2_MAX_PENDING_STREAMS   16
#define SHE_H2_MAX_STREAM_BODY_BYTES (4 * 1024 * 1024)
#define SHE_H2_MAX_HEADERS_OUT       64

/* ---------------- RFC 7541 Appendix A Static Table (1..61) ---------------- */

typedef struct {
    const char *name;
    const char *value;
} hpack_kv_t;

static const hpack_kv_t HPACK_STATIC_TABLE[62] = {
    { NULL, NULL }, /* 0 unused */
    { ":authority", "" },                   /* 1 */
    { ":method", "GET" },                   /* 2 */
    { ":method", "POST" },                  /* 3 */
    { ":path", "/" },                       /* 4 */
    { ":path", "/index.html" },             /* 5 */
    { ":scheme", "http" },                  /* 6 */
    { ":scheme", "https" },                 /* 7 */
    { ":status", "200" },                   /* 8 */
    { ":status", "204" },                   /* 9 */
    { ":status", "206" },                   /* 10 */
    { ":status", "304" },                   /* 11 */
    { ":status", "400" },                   /* 12 */
    { ":status", "404" },                   /* 13 */
    { ":status", "500" },                   /* 14 */
    { "accept-charset", "" },               /* 15 */
    { "accept-encoding", "gzip, deflate" }, /* 16 */
    { "accept-language", "" },              /* 17 */
    { "accept-ranges", "" },                /* 18 */
    { "accept", "" },                       /* 19 */
    { "access-control-allow-origin", "" },  /* 20 */
    { "age", "" },                          /* 21 */
    { "allow", "" },                        /* 22 */
    { "authorization", "" },                /* 23 */
    { "cache-control", "" },                /* 24 */
    { "content-disposition", "" },          /* 25 */
    { "content-encoding", "" },             /* 26 */
    { "content-language", "" },             /* 27 */
    { "content-length", "" },               /* 28 */
    { "content-location", "" },             /* 29 */
    { "content-range", "" },                /* 30 */
    { "content-type", "" },                 /* 31 */
    { "cookie", "" },                       /* 32 */
    { "date", "" },                         /* 33 */
    { "etag", "" },                         /* 34 */
    { "expect", "" },                       /* 35 */
    { "expires", "" },                      /* 36 */
    { "from", "" },                         /* 37 */
    { "host", "" },                         /* 38 */
    { "if-match", "" },                     /* 39 */
    { "if-modified-since", "" },            /* 40 */
    { "if-none-match", "" },                /* 41 */
    { "if-range", "" },                     /* 42 */
    { "if-unmodified-since", "" },          /* 43 */
    { "last-modified", "" },                /* 44 */
    { "link", "" },                         /* 45 */
    { "location", "" },                     /* 46 */
    { "max-forwards", "" },                 /* 47 */
    { "proxy-authenticate", "" },           /* 48 */
    { "proxy-authorization", "" },          /* 49 */
    { "range", "" },                        /* 50 */
    { "referer", "" },                      /* 51 */
    { "refresh", "" },                      /* 52 */
    { "retry-after", "" },                  /* 53 */
    { "server", "" },                       /* 54 */
    { "set-cookie", "" },                   /* 55 */
    { "strict-transport-security", "" },    /* 56 */
    { "transfer-encoding", "" },            /* 57 */
    { "user-agent", "" },                   /* 58 */
    { "vary", "" },                         /* 59 */
    { "via", "" },                          /* 60 */
    { "www-authenticate", "" }              /* 61 */
};

/* ---------------- RFC 7541 Appendix B Huffman Table ---------------- */

typedef struct {
    uint32_t code;
    uint8_t bits;
} hpack_huff_sym_t;

static const hpack_huff_sym_t HPACK_HUFF_TABLE[257] = {
    {0x1ff8U, 13},     /* 0 */
    {0x7fffd8U, 23},   /* 1 */
    {0xfffffe2U, 28},  /* 2 */
    {0xfffffe3U, 28},  /* 3 */
    {0xfffffe4U, 28},  /* 4 */
    {0xfffffe5U, 28},  /* 5 */
    {0xfffffe6U, 28},  /* 6 */
    {0xfffffe7U, 28},  /* 7 */
    {0xfffffe8U, 28},  /* 8 */
    {0xffffeaU, 24},   /* 9 */
    {0x3ffffffcU, 30}, /* 10 */
    {0xfffffe9U, 28},  /* 11 */
    {0xfffffeaU, 28},  /* 12 */
    {0x3ffffffdU, 30}, /* 13 */
    {0xfffffebU, 28},  /* 14 */
    {0xfffffecU, 28},  /* 15 */
    {0xfffffedU, 28},  /* 16 */
    {0xfffffeeU, 28},  /* 17 */
    {0xfffffefU, 28},  /* 18 */
    {0xffffff0U, 28},  /* 19 */
    {0xffffff1U, 28},  /* 20 */
    {0xffffff2U, 28},  /* 21 */
    {0x3ffffffeU, 30}, /* 22 */
    {0xffffff3U, 28},  /* 23 */
    {0xffffff4U, 28},  /* 24 */
    {0xffffff5U, 28},  /* 25 */
    {0xffffff6U, 28},  /* 26 */
    {0xffffff7U, 28},  /* 27 */
    {0xffffff8U, 28},  /* 28 */
    {0xffffff9U, 28},  /* 29 */
    {0xffffffaU, 28},  /* 30 */
    {0xffffffbU, 28},  /* 31 */
    {0x14U, 6},        /* 32 ' ' */
    {0x3f8U, 10},      /* 33 '!' */
    {0x3f9U, 10},      /* 34 '"' */
    {0xffaU, 12},      /* 35 '#' */
    {0x1ff9U, 13},     /* 36 '$' */
    {0x15U, 6},        /* 37 '%' */
    {0xf8U, 8},        /* 38 '&' */
    {0x7faU, 11},      /* 39 '\'' */
    {0x3faU, 10},      /* 40 '(' */
    {0x3fbU, 10},      /* 41 ')' */
    {0xf9U, 8},        /* 42 '*' */
    {0x7fbU, 11},      /* 43 '+' */
    {0xfaU, 8},        /* 44 ',' */
    {0x16U, 6},        /* 45 '-' */
    {0x17U, 6},        /* 46 '.' */
    {0x18U, 6},        /* 47 '/' */
    {0x0U, 5},         /* 48 '0' */
    {0x1U, 5},         /* 49 '1' */
    {0x2U, 5},         /* 50 '2' */
    {0x19U, 6},        /* 51 '3' */
    {0x1aU, 6},        /* 52 '4' */
    {0x1bU, 6},        /* 53 '5' */
    {0x1cU, 6},        /* 54 '6' */
    {0x1dU, 6},        /* 55 '7' */
    {0x1eU, 6},        /* 56 '8' */
    {0x1fU, 6},        /* 57 '9' */
    {0x5cU, 7},        /* 58 ':' */
    {0xfbU, 8},        /* 59 ';' */
    {0x7ffcU, 15},     /* 60 '<' */
    {0x20U, 6},        /* 61 '=' */
    {0xffbU, 12},      /* 62 '>' */
    {0x3fcU, 10},      /* 63 '?' */
    {0x1ffaU, 13},     /* 64 '@' */
    {0x21U, 6},        /* 65 'A' */
    {0x5dU, 7},        /* 66 'B' */
    {0x5eU, 7},        /* 67 'C' */
    {0x5fU, 7},        /* 68 'D' */
    {0x60U, 7},        /* 69 'E' */
    {0x61U, 7},        /* 70 'F' */
    {0x62U, 7},        /* 71 'G' */
    {0x63U, 7},        /* 72 'H' */
    {0x64U, 7},        /* 73 'I' */
    {0x65U, 7},        /* 74 'J' */
    {0x66U, 7},        /* 75 'K' */
    {0x67U, 7},        /* 76 'L' */
    {0x68U, 7},        /* 77 'M' */
    {0x69U, 7},        /* 78 'N' */
    {0x6aU, 7},        /* 79 'O' */
    {0x6bU, 7},        /* 80 'P' */
    {0x6cU, 7},        /* 81 'Q' */
    {0x6dU, 7},        /* 82 'R' */
    {0x6eU, 7},        /* 83 'S' */
    {0x6fU, 7},        /* 84 'T' */
    {0x70U, 7},        /* 85 'U' */
    {0x71U, 7},        /* 86 'V' */
    {0x72U, 7},        /* 87 'W' */
    {0xfcU, 8},        /* 88 'X' */
    {0x73U, 7},        /* 89 'Y' */
    {0xfdU, 8},        /* 90 'Z' */
    {0x1ffbU, 13},     /* 91 '[' */
    {0x7fff0U, 19},    /* 92 '\\' */
    {0x1ffcU, 13},     /* 93 ']' */
    {0x3ffcU, 14},     /* 94 '^' */
    {0x22U, 6},        /* 95 '_' */
    {0x7ffdU, 15},     /* 96 '`' */
    {0x3U, 5},         /* 97 'a' */
    {0x23U, 6},        /* 98 'b' */
    {0x4U, 5},         /* 99 'c' */
    {0x24U, 6},        /* 100 'd' */
    {0x5U, 5},         /* 101 'e' */
    {0x25U, 6},        /* 102 'f' */
    {0x26U, 6},        /* 103 'g' */
    {0x27U, 6},        /* 104 'h' */
    {0x6U, 5},         /* 105 'i' */
    {0x74U, 7},        /* 106 'j' */
    {0x75U, 7},        /* 107 'k' */
    {0x28U, 6},        /* 108 'l' */
    {0x29U, 6},        /* 109 'm' */
    {0x2aU, 6},        /* 110 'n' */
    {0x7U, 5},         /* 111 'o' */
    {0x2bU, 6},        /* 112 'p' */
    {0x76U, 7},        /* 113 'q' */
    {0x2cU, 6},        /* 114 'r' */
    {0x8U, 5},         /* 115 's' */
    {0x9U, 5},         /* 116 't' */
    {0x2dU, 6},        /* 117 'u' */
    {0x77U, 7},        /* 118 'v' */
    {0x78U, 7},        /* 119 'w' */
    {0x79U, 7},        /* 120 'x' */
    {0x7aU, 7},        /* 121 'y' */
    {0x7bU, 7},        /* 122 'z' */
    {0x7ffeU, 15},     /* 123 '{' */
    {0x7fcU, 11},      /* 124 '|' */
    {0x3ffdU, 14},     /* 125 '}' */
    {0x1ffdU, 13},     /* 126 '~' */
    {0xffffffcU, 28},  /* 127 */
    {0xfffe6U, 20},    /* 128 */
    {0x3fffd2U, 22},   /* 129 */
    {0xfffe7U, 20},    /* 130 */
    {0xfffe8U, 20},    /* 131 */
    {0x3fffd3U, 22},   /* 132 */
    {0x3fffd4U, 22},   /* 133 */
    {0x3fffd5U, 22},   /* 134 */
    {0x7fffd9U, 23},   /* 135 */
    {0x3fffd6U, 22},   /* 136 */
    {0x7fffdaU, 23},   /* 137 */
    {0x7fffdbU, 23},   /* 138 */
    {0x7fffdcU, 23},   /* 139 */
    {0x7fffddU, 23},   /* 140 */
    {0x7fffdeU, 23},   /* 141 */
    {0xffffebU, 24},   /* 142 */
    {0x7fffdfU, 23},   /* 143 */
    {0xffffecU, 24},   /* 144 */
    {0xffffedU, 24},   /* 145 */
    {0x3fffd7U, 22},   /* 146 */
    {0x7fffe0U, 23},   /* 147 */
    {0xffffeeU, 24},   /* 148 */
    {0x7fffe1U, 23},   /* 149 */
    {0x7fffe2U, 23},   /* 150 */
    {0x7fffe3U, 23},   /* 151 */
    {0x7fffe4U, 23},   /* 152 */
    {0x1fffdcU, 21},   /* 153 */
    {0x3fffd8U, 22},   /* 154 */
    {0x7fffe5U, 23},   /* 155 */
    {0x3fffd9U, 22},   /* 156 */
    {0x7fffe6U, 23},   /* 157 */
    {0x7fffe7U, 23},   /* 158 */
    {0xffffefU, 24},   /* 159 */
    {0x3fffdaU, 22},   /* 160 */
    {0x1fffddU, 21},   /* 161 */
    {0xfffe9U, 20},    /* 162 */
    {0x3fffdbU, 22},   /* 163 */
    {0x3fffdcU, 22},   /* 164 */
    {0x7fffe8U, 23},   /* 165 */
    {0x7fffe9U, 23},   /* 166 */
    {0x1fffdeU, 21},   /* 167 */
    {0x7fffeaU, 23},   /* 168 */
    {0x3fffddU, 22},   /* 169 */
    {0x3fffdeU, 22},   /* 170 */
    {0xfffff0U, 24},   /* 171 */
    {0x1fffdfU, 21},   /* 172 */
    {0x3fffdfU, 22},   /* 173 */
    {0x7fffebU, 23},   /* 174 */
    {0x7fffecU, 23},   /* 175 */
    {0x1fffe0U, 21},   /* 176 */
    {0x1fffe1U, 21},   /* 177 */
    {0x3fffe0U, 22},   /* 178 */
    {0x1fffe2U, 21},   /* 179 */
    {0x7fffedU, 23},   /* 180 */
    {0x3fffe1U, 22},   /* 181 */
    {0x7fffeeU, 23},   /* 182 */
    {0x7fffefU, 23},   /* 183 */
    {0xfffeaU, 20},    /* 184 */
    {0x3fffe2U, 22},   /* 185 */
    {0x3fffe3U, 22},   /* 186 */
    {0x3fffe4U, 22},   /* 187 */
    {0x7ffff0U, 23},   /* 188 */
    {0x3fffe5U, 22},   /* 189 */
    {0x3fffe6U, 22},   /* 190 */
    {0x7ffff1U, 23},   /* 191 */
    {0x3ffffe0U, 26},  /* 192 */
    {0x3ffffe1U, 26},  /* 193 */
    {0xfffebU, 20},    /* 194 */
    {0x7fff1U, 19},    /* 195 */
    {0x3fffe7U, 22},   /* 196 */
    {0x7ffff2U, 23},   /* 197 */
    {0x3fffe8U, 22},   /* 198 */
    {0x1ffffecU, 25},  /* 199 */
    {0x3ffffe2U, 26},  /* 200 */
    {0x3ffffe3U, 26},  /* 201 */
    {0x3ffffe4U, 26},  /* 202 */
    {0x7ffffdeU, 27},  /* 203 */
    {0x7ffffdfU, 27},  /* 204 */
    {0x3ffffe5U, 26},  /* 205 */
    {0xfffff1U, 24},   /* 206 */
    {0x1ffffedU, 25},  /* 207 */
    {0x7fff2U, 19},    /* 208 */
    {0x1fffe3U, 21},   /* 209 */
    {0x3ffffe6U, 26},  /* 210 */
    {0x7ffffe0U, 27},  /* 211 */
    {0x7ffffe1U, 27},  /* 212 */
    {0x3ffffe7U, 26},  /* 213 */
    {0x7ffffe2U, 27},  /* 214 */
    {0xfffff2U, 24},   /* 215 */
    {0x1fffe4U, 21},   /* 216 */
    {0x1fffe5U, 21},   /* 217 */
    {0x3ffffe8U, 26},  /* 218 */
    {0x3ffffe9U, 26},  /* 219 */
    {0xffffffdU, 28},  /* 220 */
    {0x7ffffe3U, 27},  /* 221 */
    {0x7ffffe4U, 27},  /* 222 */
    {0x7ffffe5U, 27},  /* 223 */
    {0xfffecU, 20},    /* 224 */
    {0xfffff3U, 24},   /* 225 */
    {0xfffedU, 20},    /* 226 */
    {0x1fffe6U, 21},   /* 227 */
    {0x3fffe9U, 22},   /* 228 */
    {0x1fffe7U, 21},   /* 229 */
    {0x1fffe8U, 21},   /* 230 */
    {0x7ffff3U, 23},   /* 231 */
    {0x3fffeaU, 22},   /* 232 */
    {0x3fffebU, 22},   /* 233 */
    {0x1ffffeeU, 25},  /* 234 */
    {0x1ffffefU, 25},  /* 235 */
    {0xfffff4U, 24},   /* 236 */
    {0xfffff5U, 24},   /* 237 */
    {0x3ffffeaU, 26},  /* 238 */
    {0x7ffff4U, 23},   /* 239 */
    {0x3ffffebU, 26},  /* 240 */
    {0x7ffffe6U, 27},  /* 241 */
    {0x3ffffecU, 26},  /* 242 */
    {0x3ffffedU, 26},  /* 243 */
    {0x7ffffe7U, 27},  /* 244 */
    {0x7ffffe8U, 27},  /* 245 */
    {0x7ffffe9U, 27},  /* 246 */
    {0x7ffffeaU, 27},  /* 247 */
    {0x7ffffebU, 27},  /* 248 */
    {0xffffffeU, 28},  /* 249 */
    {0x7ffffecU, 27},  /* 250 */
    {0x7ffffedU, 27},  /* 251 */
    {0x7ffffeeU, 27},  /* 252 */
    {0x7ffffefU, 27},  /* 253 */
    {0x7fffff0U, 27},  /* 254 */
    {0x3ffffeeU, 26},  /* 255 */
    {0x3fffffffU, 30}   /* 256 EOS */
};

typedef struct {
    int16_t left;
    int16_t right;
    int16_t sym;
} hpack_huff_node_t;

#define SHE_HUFF_MAX_NODES 600
static hpack_huff_node_t g_huff_tree[SHE_HUFF_MAX_NODES];
static int g_huff_node_count = 0;

static void hpack_huff_init_tree(void) {
    if (g_huff_node_count > 0) return;

    for (int i = 0; i < SHE_HUFF_MAX_NODES; i++) {
        g_huff_tree[i].left = -1;
        g_huff_tree[i].right = -1;
        g_huff_tree[i].sym = -1;
    }
    g_huff_node_count = 1; /* Root at 0 */

    for (int s = 0; s < 257; s++) {
        uint32_t code = HPACK_HUFF_TABLE[s].code;
        uint8_t bits = HPACK_HUFF_TABLE[s].bits;
        int cur = 0;
        for (int b = (int)bits - 1; b >= 0; b--) {
            int bit = (int)((code >> b) & 1U);
            int16_t next = bit ? g_huff_tree[cur].right : g_huff_tree[cur].left;
            if (next < 0) {
                if (g_huff_node_count >= SHE_HUFF_MAX_NODES) return;
                next = (int16_t)(g_huff_node_count++);
                if (bit) g_huff_tree[cur].right = next;
                else g_huff_tree[cur].left = next;
            }
            cur = next;
        }
        g_huff_tree[cur].sym = (int16_t)s;
    }
}

int she_http2_huffman_decode(const uint8_t *src, size_t src_len,
                             char *dst, size_t dst_max, size_t *out_len) {
    if (!dst || dst_max == 0 || !out_len) return -1;
    hpack_huff_init_tree();

    size_t di = 0;
    int node = 0;
    int bits_in_partial = 0;
    int partial_all_ones = 1;

    for (size_t i = 0; i < src_len; i++) {
        uint8_t byte = src[i];
        for (int bitpos = 7; bitpos >= 0; bitpos--) {
            int bit = (byte >> bitpos) & 1;
            if (!bit) partial_all_ones = 0;
            bits_in_partial++;

            int16_t next = bit ? g_huff_tree[node].right : g_huff_tree[node].left;
            if (next < 0) {
                return -1;
            }
            node = next;
            if (g_huff_tree[node].sym >= 0) {
                if (g_huff_tree[node].sym == 256) {
                    /* Explicit EOS symbol in stream is a compression error per RFC 7541 5.2 */
                    return -1;
                }
                if (di + 1 >= dst_max) return -1;
                dst[di++] = (char)g_huff_tree[node].sym;
                node = 0;
                bits_in_partial = 0;
                partial_all_ones = 1;
            }
        }
    }

    if (node != 0) {
        if (bits_in_partial > 7 || !partial_all_ones) {
            return -1;
        }
    }

    dst[di] = '\0';
    *out_len = di;
    return 0;
}

/* ---------------- Dynamic Table & Context Structures ---------------- */

typedef struct {
    char *name;
    char *value;
    size_t entry_size;
} hpack_dyn_entry_t;

typedef struct {
    uint32_t stream_id;
    int active;
    int headers_complete;
    int end_stream;
    she_buffer_t *header_block;
    she_buffer_t *body;
} she_h2_stream_t;

typedef struct {
    she_server_t *srv;
    she_connection_t *con;
    int preface_received;
    int server_settings_sent;
    int goaway_received;
    uint32_t last_stream_id;
    uint32_t peer_max_frame_size;
    uint32_t peer_initial_window_size;
    int64_t conn_send_window;

    int async_pending;
    uint32_t async_stream_id;
    int async_is_head;
    int async_orig_ka;
    she_con_state_t async_orig_state;
    she_chunkqueue_t *async_orig_wq;
    she_chunkqueue_t *async_resp_cq;

    hpack_dyn_entry_t dyn[SHE_H2_MAX_DYN_ENTRIES];
    size_t dyn_count;
    size_t dyn_bytes;
    size_t dyn_max_bytes;

    she_h2_stream_t streams[SHE_H2_MAX_PENDING_STREAMS];
} she_h2_ctx_t;

static inline void pack_24(uint8_t *dst, uint32_t val) {
    dst[0] = (uint8_t)((val >> 16) & 0xffU);
    dst[1] = (uint8_t)((val >> 8) & 0xffU);
    dst[2] = (uint8_t)(val & 0xffU);
}

static inline uint32_t unpack_24(const uint8_t *src) {
    return ((uint32_t)src[0] << 16) | ((uint32_t)src[1] << 8) | (uint32_t)src[2];
}

void she_http2_pack_frame_header(uint8_t out[9], uint32_t length, uint8_t type,
                                 uint8_t flags, uint32_t stream_id) {
    pack_24(out, length);
    out[3] = type;
    out[4] = flags;
    uint32_t sid_be = htonl(stream_id & 0x7FFFFFFFU);
    memcpy(out + 5, &sid_be, 4);
}

static void h2_queue_frame(she_server_t *srv, she_chunkqueue_t *cq,
                           uint8_t type, uint8_t flags, uint32_t stream_id,
                           const void *payload, uint32_t len) {
    uint8_t hdr[9];
    she_http2_pack_frame_header(hdr, len, type, flags, stream_id);
    she_chunkqueue_append_mem(cq, (const char *)hdr, 9);
    if (len > 0 && payload) {
        she_chunkqueue_append_mem(cq, (const char *)payload, len);
    }
    if (srv) she_stats_inc_h2_tx(srv);
}

static void h2_queue_server_settings(she_h2_ctx_t *ctx) {
    if (!ctx || ctx->server_settings_sent) return;
    uint8_t payload[24];
    uint16_t k;
    uint32_t v;

    /* 1. HEADER_TABLE_SIZE = 4096 */
    k = htons(SHE_H2_SETTINGS_HEADER_TABLE_SIZE);
    v = htonl(4096);
    memcpy(payload, &k, 2);
    memcpy(payload + 2, &v, 4);

    /* 2. ENABLE_PUSH = 0 */
    k = htons(SHE_H2_SETTINGS_ENABLE_PUSH);
    v = htonl(0);
    memcpy(payload + 6, &k, 2);
    memcpy(payload + 8, &v, 4);

    /* 3. MAX_CONCURRENT_STREAMS = 100 */
    k = htons(SHE_H2_SETTINGS_MAX_CONCURRENT_STREAMS);
    v = htonl(100);
    memcpy(payload + 12, &k, 2);
    memcpy(payload + 14, &v, 4);

    /* 4. INITIAL_WINDOW_SIZE = 65535 */
    k = htons(SHE_H2_SETTINGS_INITIAL_WINDOW_SIZE);
    v = htonl(65535);
    memcpy(payload + 18, &k, 2);
    memcpy(payload + 20, &v, 4);

    h2_queue_frame(ctx->srv, ctx->con->write_queue, SHE_H2_FRAME_SETTINGS, SHE_H2_FLAG_NONE, 0,
                   payload, sizeof(payload));
    ctx->server_settings_sent = 1;
}

static void h2_queue_goaway(she_h2_ctx_t *ctx, uint32_t error_code) {
    if (!ctx || !ctx->con || !ctx->con->write_queue) return;
    uint8_t payload[8];
    uint32_t lsid = htonl(ctx->last_stream_id & 0x7FFFFFFFU);
    uint32_t ec = htonl(error_code);
    memcpy(payload, &lsid, 4);
    memcpy(payload + 4, &ec, 4);
    h2_queue_frame(ctx->srv, ctx->con->write_queue, SHE_H2_FRAME_GOAWAY, SHE_H2_FLAG_NONE, 0,
                   payload, sizeof(payload));
}

static void hpack_dyn_evict_to_fit(she_h2_ctx_t *ctx, size_t max_bytes) {
    while (ctx->dyn_count > 0 && ctx->dyn_bytes > max_bytes) {
        size_t idx = ctx->dyn_count - 1;
        ctx->dyn_bytes -= ctx->dyn[idx].entry_size;
        free(ctx->dyn[idx].name);
        free(ctx->dyn[idx].value);
        ctx->dyn_count--;
    }
}

static void hpack_dyn_insert(she_h2_ctx_t *ctx, const char *name, const char *value) {
    if (!ctx || !name || !value) return;
    size_t nlen = strlen(name);
    size_t vlen = strlen(value);
    size_t esize = nlen + vlen + 32;

    if (esize > ctx->dyn_max_bytes) {
        hpack_dyn_evict_to_fit(ctx, 0);
        return;
    }

    hpack_dyn_evict_to_fit(ctx, ctx->dyn_max_bytes - esize);
    if (ctx->dyn_count >= SHE_H2_MAX_DYN_ENTRIES) {
        size_t last = ctx->dyn_count - 1;
        ctx->dyn_bytes -= ctx->dyn[last].entry_size;
        free(ctx->dyn[last].name);
        free(ctx->dyn[last].value);
        ctx->dyn_count--;
    }

    if (ctx->dyn_count > 0) {
        memmove(&ctx->dyn[1], &ctx->dyn[0], ctx->dyn_count * sizeof(hpack_dyn_entry_t));
    }
    ctx->dyn[0].name = strdup(name);
    ctx->dyn[0].value = strdup(value);
    ctx->dyn[0].entry_size = esize;
    if (!ctx->dyn[0].name || !ctx->dyn[0].value) {
        free(ctx->dyn[0].name);
        free(ctx->dyn[0].value);
        if (ctx->dyn_count > 0) {
            memmove(&ctx->dyn[0], &ctx->dyn[1], ctx->dyn_count * sizeof(hpack_dyn_entry_t));
        }
        return;
    }
    ctx->dyn_count++;
    ctx->dyn_bytes += esize;
}

static int hpack_lookup_index(const she_h2_ctx_t *ctx, size_t idx, const char **name_out, const char **val_out) {
    if (idx == 0) return -1;
    if (idx <= 61) {
        *name_out = HPACK_STATIC_TABLE[idx].name;
        *val_out = HPACK_STATIC_TABLE[idx].value;
        return 0;
    }
    size_t didx = idx - 62;
    if (!ctx || didx >= ctx->dyn_count) return -1;
    *name_out = ctx->dyn[didx].name;
    *val_out = ctx->dyn[didx].value;
    return 0;
}

static int hpack_decode_int(const uint8_t *buf, size_t len, size_t *pos, uint8_t prefix_bits, uint64_t *val_out) {
    if (*pos >= len) return -1;
    uint64_t mask = (1ULL << prefix_bits) - 1ULL;
    uint64_t val = buf[*pos] & mask;
    (*pos)++;
    if (val < mask) {
        *val_out = val;
        return 0;
    }
    uint64_t shift = 0;
    while (*pos < len) {
        uint8_t b = buf[*pos];
        (*pos)++;
        if (shift >= 56) return -1;
        val += ((uint64_t)(b & 0x7FU)) << shift;
        if ((b & 0x80U) == 0) {
            *val_out = val;
            return 0;
        }
        shift += 7;
    }
    return -1;
}

static int hpack_decode_string(const uint8_t *buf, size_t len, size_t *pos, char *out, size_t out_max) {
    if (*pos >= len || out_max == 0) return -1;
    int is_huffman = (buf[*pos] & 0x80U) != 0;
    uint64_t slen = 0;
    if (hpack_decode_int(buf, len, pos, 7, &slen) != 0) return -1;
    if (slen > len - *pos || slen > 16384U) return -1;

    const uint8_t *sptr = buf + *pos;
    *pos += (size_t)slen;

    if (is_huffman) {
        size_t decoded_len = 0;
        if (she_http2_huffman_decode(sptr, (size_t)slen, out, out_max, &decoded_len) != 0) {
            return -1;
        }
    } else {
        if ((size_t)slen + 1 > out_max) return -1;
        memcpy(out, sptr, (size_t)slen);
        out[slen] = '\0';
    }
    return 0;
}

static int h2_str_has_crlf(const char *s) {
    if (!s) return 0;
    for (size_t i = 0; s[i] != '\0'; i++) {
        if (s[i] == '\r' || s[i] == '\n' || s[i] == '\0') {
            return 1;
        }
    }
    return 0;
}

static she_h2_stream_t *h2_find_or_alloc_stream(she_h2_ctx_t *ctx, uint32_t stream_id, int create) {
    she_h2_stream_t *free_slot = NULL;
    for (int i = 0; i < SHE_H2_MAX_PENDING_STREAMS; i++) {
        if (ctx->streams[i].active && ctx->streams[i].stream_id == stream_id) {
            return &ctx->streams[i];
        }
        if (!ctx->streams[i].active && !free_slot) {
            free_slot = &ctx->streams[i];
        }
    }
    if (create && free_slot) {
        free_slot->active = 1;
        free_slot->stream_id = stream_id;
        free_slot->headers_complete = 0;
        free_slot->end_stream = 0;
        if (!free_slot->header_block) free_slot->header_block = she_buffer_init_size(512);
        else she_buffer_reset(free_slot->header_block);
        if (!free_slot->body) free_slot->body = she_buffer_init_size(512);
        else she_buffer_reset(free_slot->body);
        return free_slot;
    }
    return NULL;
}

static void h2_release_stream(she_h2_stream_t *st) {
    if (!st) return;
    st->active = 0;
    st->stream_id = 0;
    st->headers_complete = 0;
    st->end_stream = 0;
    if (st->header_block) she_buffer_reset(st->header_block);
    if (st->body) she_buffer_reset(st->body);
}

static she_h2_ctx_t *h2_ctx_create(she_server_t *srv, she_connection_t *con) {
    she_h2_ctx_t *ctx = (she_h2_ctx_t *)calloc(1, sizeof(she_h2_ctx_t));
    if (!ctx) return NULL;
    ctx->srv = srv;
    ctx->con = con;
    ctx->peer_max_frame_size = SHE_H2_DEFAULT_FRAME_SIZE;
    ctx->peer_initial_window_size = 65535U;
    ctx->conn_send_window = 65535LL;
    ctx->dyn_max_bytes = SHE_H2_MAX_DYN_TABLE_BYTES;
    return ctx;
}

void she_http2_cleanup_connection(she_server_t *srv, she_connection_t *con) {
    (void)srv;
    if (!con || !con->h2_ctx) return;
    she_h2_ctx_t *ctx = (she_h2_ctx_t *)con->h2_ctx;
    con->h2_ctx = NULL;
    con->is_http2 = 0;

    if (ctx->async_pending) {
        if (con->write_queue == ctx->async_resp_cq && ctx->async_orig_wq) {
            con->write_queue = ctx->async_orig_wq;
        }
        if (ctx->async_resp_cq) {
            she_chunkqueue_free(ctx->async_resp_cq);
            ctx->async_resp_cq = NULL;
        }
        ctx->async_pending = 0;
    }

    for (size_t i = 0; i < ctx->dyn_count; i++) {
        free(ctx->dyn[i].name);
        free(ctx->dyn[i].value);
    }
    for (int i = 0; i < SHE_H2_MAX_PENDING_STREAMS; i++) {
        if (ctx->streams[i].header_block) she_buffer_free(ctx->streams[i].header_block);
        if (ctx->streams[i].body) she_buffer_free(ctx->streams[i].body);
    }
    free(ctx);
}

int she_http2_upgrade_connection(she_server_t *srv, she_connection_t *con) {
    if (!con) return -1;
    if (!con->h2_ctx) {
        con->h2_ctx = h2_ctx_create(srv, con);
        if (!con->h2_ctx) return -1;
    }
    if (!con->is_http2) {
        con->is_http2 = 1;
        she_stats_inc_h2_conn(srv);
    }
    con->keep_alive = 1;
    return 0;
}

/* ---------------- HTTP/1.1 Response -> HTTP/2 HEADERS/DATA Encoder ---------------- */

static void hpack_encode_int(she_buffer_t *out, uint8_t prefix_mask, uint8_t prefix_bits, uint64_t val) {
    uint64_t max_first = (1ULL << prefix_bits) - 1ULL;
    if (val < max_first) {
        she_buffer_append_char(out, (char)(prefix_mask | (uint8_t)val));
        return;
    }
    she_buffer_append_char(out, (char)(prefix_mask | (uint8_t)max_first));
    val -= max_first;
    while (val >= 128ULL) {
        she_buffer_append_char(out, (char)((val & 0x7FU) | 0x80U));
        val >>= 7;
    }
    she_buffer_append_char(out, (char)val);
}

int she_http2_static_name_index(const char *name) {
    if (!name || name[0] == '\0') return 0;
    if (strcasecmp(name, "accept-ranges") == 0) return 18;
    if (strcasecmp(name, "cache-control") == 0) return 24;
    if (strcasecmp(name, "content-encoding") == 0) return 26;
    if (strcasecmp(name, "content-length") == 0) return 28;
    if (strcasecmp(name, "content-range") == 0) return 30;
    if (strcasecmp(name, "content-type") == 0) return 31;
    if (strcasecmp(name, "date") == 0) return 33;
    if (strcasecmp(name, "etag") == 0) return 34;
    if (strcasecmp(name, "last-modified") == 0) return 44;
    if (strcasecmp(name, "location") == 0) return 46;
    if (strcasecmp(name, "server") == 0) return 54;
    if (strcasecmp(name, "strict-transport-security") == 0) return 56;
    if (strcasecmp(name, "vary") == 0) return 59;
    if (strcasecmp(name, "www-authenticate") == 0) return 61;
    return 0;
}

static void hpack_encode_literal_header(she_buffer_t *out, const char *name, const char *value) {
    size_t nlen = strlen(name);
    size_t vlen = strlen(value);
    int static_idx = she_http2_static_name_index(name);
    if (static_idx > 0) {
        /* RFC 7541 §6.2.2: Literal without indexing, indexed name (4-bit prefix) */
        hpack_encode_int(out, 0x00, 4, (uint64_t)static_idx);
    } else {
        she_buffer_append_char(out, 0x00); /* Literal without indexing, new name */
        hpack_encode_int(out, 0x00, 7, nlen);
        for (size_t i = 0; i < nlen; i++) {
            she_buffer_append_char(out, (char)tolower((unsigned char)name[i]));
        }
    }
    hpack_encode_int(out, 0x00, 7, vlen);
    if (vlen > 0) {
        she_buffer_append_string_len(out, value, vlen);
    }
}

static void h2_encode_status_header(she_buffer_t *out, int status) {
    switch (status) {
        case 200: she_buffer_append_char(out, (char)0x88); break;
        case 204: she_buffer_append_char(out, (char)0x89); break;
        case 206: she_buffer_append_char(out, (char)0x8a); break;
        case 304: she_buffer_append_char(out, (char)0x8b); break;
        case 400: she_buffer_append_char(out, (char)0x8c); break;
        case 404: she_buffer_append_char(out, (char)0x8d); break;
        case 500: she_buffer_append_char(out, (char)0x8e); break;
        default: {
            char code_str[16];
            snprintf(code_str, sizeof(code_str), "%d", status);
            she_buffer_append_char(out, 0x08); /* Literal without indexing, name idx 8 (:status) */
            hpack_encode_int(out, 0x00, 7, strlen(code_str));
            she_buffer_append_string(out, code_str);
            break;
        }
    }
}

static void h2_flatten_chunkqueue(she_chunkqueue_t *cq, she_buffer_t *flat_out) {
    if (!cq || !flat_out) return;
    she_buffer_reset(flat_out);
    for (she_chunk_t *c = cq->first; c != NULL; c = c->next) {
        if (c->type == SHE_CHUNK_TYPE_MEM && c->mem) {
            size_t len = she_buffer_len(c->mem);
            if ((size_t)c->offset < len) {
                she_buffer_append_string_len(flat_out,
                    she_buffer_cstr(c->mem) + c->offset, len - (size_t)c->offset);
            }
        } else if (c->type == SHE_CHUNK_TYPE_FILE && c->file.fd >= 0) {
            off_t rem = c->file.length - c->offset;
            off_t off = c->file.start_offset + c->offset;
            char tmp[8192];
            while (rem > 0) {
                size_t to_read = (size_t)(rem > (off_t)sizeof(tmp) ? (off_t)sizeof(tmp) : rem);
                ssize_t r = pread(c->file.fd, tmp, to_read, off);
                if (r <= 0) break;
                she_buffer_append_string_len(flat_out, tmp, (size_t)r);
                off += r;
                rem -= r;
            }
        }
    }
}

static int h2_is_connection_specific_resp_hdr(const char *k, size_t klen) {
    if (!k || klen == 0) return 1;
    if (klen == 10 && strncasecmp(k, "connection", 10) == 0) return 1;
    if (klen == 10 && strncasecmp(k, "keep-alive", 10) == 0) return 1;
    if (klen == 16 && strncasecmp(k, "proxy-connection", 16) == 0) return 1;
    if (klen == 17 && strncasecmp(k, "transfer-encoding", 17) == 0) return 1;
    if (klen == 7 && strncasecmp(k, "upgrade", 7) == 0) return 1;
    return 0;
}

static void h2_emit_response_from_chunkqueue(she_h2_ctx_t *ctx, uint32_t stream_id,
                                             int is_head_req, she_chunkqueue_t *resp_cq) {
    she_buffer_t *flat = she_buffer_init_size(4096);
    she_buffer_t *hpack_out = she_buffer_init_size(512);
    if (!flat || !hpack_out) {
        if (flat) she_buffer_free(flat);
        if (hpack_out) she_buffer_free(hpack_out);
        return;
    }

    h2_flatten_chunkqueue(resp_cq, flat);
    const char *raw = she_buffer_cstr(flat);
    size_t total = she_buffer_len(flat);

    size_t hdr_end = 0;
    int found_sep = 0;
    for (size_t i = 0; i + 3 < total; i++) {
        if (raw[i] == '\r' && raw[i + 1] == '\n' && raw[i + 2] == '\r' && raw[i + 3] == '\n') {
            hdr_end = i;
            found_sep = 1;
            break;
        }
    }

    int status = 500;
    const char *body = "";
    size_t body_len = 0;

    if (found_sep) {
        const char *line_end = strstr(raw, "\r\n");
        if (line_end) {
            const char *sp = memchr(raw, ' ', (size_t)(line_end - raw));
            if (sp) {
                while (sp < line_end && *sp == ' ') sp++;
                if (sp + 3 <= line_end && isdigit((unsigned char)sp[0]) &&
                    isdigit((unsigned char)sp[1]) && isdigit((unsigned char)sp[2])) {
                    status = atoi(sp);
                }
            }
            h2_encode_status_header(hpack_out, status);

            const char *cur = line_end + 2;
            const char *endp = raw + hdr_end;
            while (cur < endp) {
                const char *next = strstr(cur, "\r\n");
                if (!next || next > endp) next = endp;
                if (next == cur) break;
                const char *colon = memchr(cur, ':', (size_t)(next - cur));
                if (colon) {
                    size_t klen = (size_t)(colon - cur);
                    const char *val = colon + 1;
                    while (val < next && (*val == ' ' || *val == '\t')) val++;
                    size_t vlen = (size_t)(next - val);
                    while (vlen > 0 && (val[vlen - 1] == ' ' || val[vlen - 1] == '\t')) vlen--;
                    if (!h2_is_connection_specific_resp_hdr(cur, klen) && klen < 128 && vlen < 4096) {
                        char kbuf[128];
                        char vbuf[4096];
                        memcpy(kbuf, cur, klen);
                        kbuf[klen] = '\0';
                        memcpy(vbuf, val, vlen);
                        vbuf[vlen] = '\0';
                        hpack_encode_literal_header(hpack_out, kbuf, vbuf);
                    }
                }
                if (next >= endp) break;
                cur = next + 2;
            }
        } else {
            h2_encode_status_header(hpack_out, status);
        }

        if (!is_head_req && total > hdr_end + 4) {
            body = raw + hdr_end + 4;
            body_len = total - (hdr_end + 4);
        }
    } else {
        h2_encode_status_header(hpack_out, 500);
    }

    uint8_t hflags = SHE_H2_FLAG_END_HEADERS | (body_len == 0 ? SHE_H2_FLAG_END_STREAM : 0);
    h2_queue_frame(ctx->srv, ctx->con->write_queue, SHE_H2_FRAME_HEADERS, hflags, stream_id,
                   she_buffer_cstr(hpack_out), (uint32_t)she_buffer_len(hpack_out));

    if (body_len > 0) {
        uint32_t max_chunk = ctx->peer_max_frame_size > 0 ? ctx->peer_max_frame_size : SHE_H2_DEFAULT_FRAME_SIZE;
        if (max_chunk > SHE_H2_MAX_FRAME_LIMIT) max_chunk = SHE_H2_MAX_FRAME_LIMIT;
        size_t off = 0;
        while (off < body_len) {
            size_t chunk = body_len - off;
            if (chunk > max_chunk) chunk = max_chunk;
            int is_last = (off + chunk == body_len);
            h2_queue_frame(ctx->srv, ctx->con->write_queue, SHE_H2_FRAME_DATA,
                           is_last ? SHE_H2_FLAG_END_STREAM : SHE_H2_FLAG_NONE,
                           stream_id, body + off, (uint32_t)chunk);
            off += chunk;
        }
    }

    she_buffer_free(flat);
    she_buffer_free(hpack_out);
}

/* ---------------- Stream Request Execution ---------------- */

static int h2_dispatch_stream(she_h2_ctx_t *ctx, she_h2_stream_t *st) {
    she_server_t *srv = ctx->srv;
    she_connection_t *con = ctx->con;
    if (!srv || !con || !st) return -1;

    const uint8_t *blk = (const uint8_t *)she_buffer_cstr(st->header_block);
    size_t blen = she_buffer_len(st->header_block);
    size_t pos = 0;

    char method[32] = {0};
    char req_path[2048] = {0};
    char authority[256] = {0};
    char scheme[16] = {0};

    typedef struct {
        char name[128];
        char value[2048];
    } dec_hdr_t;

    dec_hdr_t *extra_hdrs = (dec_hdr_t *)calloc(SHE_H2_MAX_HEADERS_OUT, sizeof(dec_hdr_t));
    if (!extra_hdrs) return -1;
    size_t extra_cnt = 0;
    int has_host_hdr = 0;

    while (pos < blen) {
        uint8_t b = blk[pos];
        char name_buf[256];
        char val_buf[4096];
        name_buf[0] = '\0';
        val_buf[0] = '\0';

        if (b & 0x80U) {
            /* Indexed Header Field Representation (Section 6.1) */
            uint64_t idx = 0;
            if (hpack_decode_int(blk, blen, &pos, 7, &idx) != 0) {
                free(extra_hdrs);
                return -SHE_H2_ERR_COMPRESSION_ERROR;
            }
            const char *hn = NULL, *hv = NULL;
            if (hpack_lookup_index(ctx, (size_t)idx, &hn, &hv) != 0) {
                free(extra_hdrs);
                return -SHE_H2_ERR_COMPRESSION_ERROR;
            }
            snprintf(name_buf, sizeof(name_buf), "%s", hn);
            snprintf(val_buf, sizeof(val_buf), "%s", hv ? hv : "");
        } else if ((b & 0xC0U) == 0x40U || (b & 0xF0U) == 0x00U || (b & 0xF0U) == 0x10U) {
            /* Literal Header Field (Incremental Indexing / Without Indexing / Never Indexed) */
            int add_to_dyn = ((b & 0xC0U) == 0x40U);
            uint8_t prefix_bits = add_to_dyn ? 6 : 4;
            uint64_t nidx = 0;
            if (hpack_decode_int(blk, blen, &pos, prefix_bits, &nidx) != 0) {
                free(extra_hdrs);
                return -SHE_H2_ERR_COMPRESSION_ERROR;
            }
            if (nidx > 0) {
                const char *hn = NULL, *hv = NULL;
                if (hpack_lookup_index(ctx, (size_t)nidx, &hn, &hv) != 0) {
                    free(extra_hdrs);
                    return -SHE_H2_ERR_COMPRESSION_ERROR;
                }
                snprintf(name_buf, sizeof(name_buf), "%s", hn);
            } else {
                if (hpack_decode_string(blk, blen, &pos, name_buf, sizeof(name_buf)) != 0) {
                    free(extra_hdrs);
                    return -SHE_H2_ERR_COMPRESSION_ERROR;
                }
            }
            if (hpack_decode_string(blk, blen, &pos, val_buf, sizeof(val_buf)) != 0) {
                free(extra_hdrs);
                return -SHE_H2_ERR_COMPRESSION_ERROR;
            }
            if (add_to_dyn) {
                hpack_dyn_insert(ctx, name_buf, val_buf);
            }
        } else if ((b & 0xE0U) == 0x20U) {
            /* Dynamic Table Size Update (Section 6.3) */
            uint64_t new_size = 0;
            if (hpack_decode_int(blk, blen, &pos, 5, &new_size) != 0) {
                free(extra_hdrs);
                return -SHE_H2_ERR_COMPRESSION_ERROR;
            }
            if (new_size > SHE_H2_MAX_DYN_TABLE_BYTES) {
                new_size = SHE_H2_MAX_DYN_TABLE_BYTES;
            }
            ctx->dyn_max_bytes = (size_t)new_size;
            hpack_dyn_evict_to_fit(ctx, ctx->dyn_max_bytes);
            continue;
        } else {
            free(extra_hdrs);
            return -SHE_H2_ERR_COMPRESSION_ERROR;
        }

        if (h2_str_has_crlf(name_buf) || h2_str_has_crlf(val_buf)) {
            free(extra_hdrs);
            return -SHE_H2_ERR_PROTOCOL_ERROR;
        }

        if (strcmp(name_buf, ":method") == 0) {
            size_t l = strlen(val_buf);
            if (l >= sizeof(method)) l = sizeof(method) - 1;
            memcpy(method, val_buf, l);
            method[l] = '\0';
        } else if (strcmp(name_buf, ":path") == 0) {
            size_t l = strlen(val_buf);
            if (l >= sizeof(req_path)) l = sizeof(req_path) - 1;
            memcpy(req_path, val_buf, l);
            req_path[l] = '\0';
        } else if (strcmp(name_buf, ":authority") == 0) {
            size_t l = strlen(val_buf);
            if (l >= sizeof(authority)) l = sizeof(authority) - 1;
            memcpy(authority, val_buf, l);
            authority[l] = '\0';
        } else if (strcmp(name_buf, ":scheme") == 0) {
            size_t l = strlen(val_buf);
            if (l >= sizeof(scheme)) l = sizeof(scheme) - 1;
            memcpy(scheme, val_buf, l);
            scheme[l] = '\0';
        } else if (name_buf[0] != ':') {
            if (strcasecmp(name_buf, "host") == 0) has_host_hdr = 1;
            if (extra_cnt < SHE_H2_MAX_HEADERS_OUT) {
                size_t nl = strlen(name_buf);
                if (nl >= sizeof(extra_hdrs[extra_cnt].name)) nl = sizeof(extra_hdrs[extra_cnt].name) - 1;
                memcpy(extra_hdrs[extra_cnt].name, name_buf, nl);
                extra_hdrs[extra_cnt].name[nl] = '\0';

                size_t vl = strlen(val_buf);
                if (vl >= sizeof(extra_hdrs[extra_cnt].value)) vl = sizeof(extra_hdrs[extra_cnt].value) - 1;
                memcpy(extra_hdrs[extra_cnt].value, val_buf, vl);
                extra_hdrs[extra_cnt].value[vl] = '\0';
                extra_cnt++;
            }
        }
    }
    (void)scheme;

    if (!method[0] || !req_path[0]) {
        free(extra_hdrs);
        return -SHE_H2_ERR_PROTOCOL_ERROR;
    }

    she_buffer_t *syn_req = she_buffer_init_size(2048);
    if (!syn_req) {
        free(extra_hdrs);
        return -SHE_H2_ERR_INTERNAL_ERROR;
    }

    she_buffer_append_printf(syn_req, "%s %s HTTP/1.1\r\n", method, req_path);
    if (!has_host_hdr && authority[0]) {
        she_buffer_append_printf(syn_req, "Host: %s\r\n", authority);
    }
    for (size_t i = 0; i < extra_cnt; i++) {
        she_buffer_append_printf(syn_req, "%s: %s\r\n",
                                 extra_hdrs[i].name, extra_hdrs[i].value);
    }
    she_buffer_append_string(syn_req, "\r\n");
    free(extra_hdrs);

    /* Isolate per-stream execution over SHE security + plugins + static docroot */
    she_chunkqueue_t *orig_wq = con->write_queue;
    int orig_ka = con->keep_alive;
    she_con_state_t orig_state = con->state;

    she_chunkqueue_t *resp_cq = she_chunkqueue_init();
    if (!resp_cq) {
        she_buffer_free(syn_req);
        return -SHE_H2_ERR_INTERNAL_ERROR;
    }

    she_http_request_reset(&con->request);
    if (con->request_body) she_buffer_reset(con->request_body);
    if (st->body && !she_buffer_is_empty(st->body) && con->request_body) {
        she_buffer_append_string_len(con->request_body,
                                     she_buffer_cstr(st->body), she_buffer_len(st->body));
    }

    con->write_queue = resp_cq;
    con->auth_verified = 0;
    con->http_status = 0;
    con->request_count++;
    she_stats_inc_request(srv);

    size_t parsed_hlen = 0;
    int prc = she_http_request_parse(&con->request,
                                     she_buffer_cstr(syn_req),
                                     she_buffer_len(syn_req),
                                     &parsed_hlen);
    she_buffer_free(syn_req);

    int is_head_req = (con->request.method == SHE_HTTP_METHOD_HEAD);
    if (prc != 1) {
        she_generate_error_response(srv, con, 400);
        she_stats_inc_status(srv, 400);
    } else if (she_connection_run_security_checks(srv, con) == 0) {
        if (she_plugins_call_handle_uri_clean(srv, con) != SHE_HANDLER_FINISHED) {
            she_handler_t hook_res = she_plugins_call_handle_subrequest_start(srv, con);
            if (hook_res == SHE_HANDLER_FINISHED && (con->proxy_ctx || con->fcgi_ctx)) {
                /* Async upstream (mod_proxy / mod_fastcgi) took ownership of epoll wait;
                 * keep con->write_queue pointed at resp_cq until upstream finishes. */
                ctx->async_pending = 1;
                ctx->async_stream_id = st->stream_id;
                ctx->async_is_head = is_head_req;
                ctx->async_orig_ka = orig_ka;
                ctx->async_orig_state = orig_state;
                ctx->async_orig_wq = orig_wq;
                ctx->async_resp_cq = resp_cq;
                return 2;
            } else if (hook_res == SHE_HANDLER_GO_ON) {
                she_connection_serve_static_response(srv, con);
            } else if (hook_res == SHE_HANDLER_ERROR) {
                she_generate_error_response(srv, con, 500);
                she_stats_inc_status(srv, 500);
            }
        }
    }

    con->write_queue = orig_wq;
    h2_emit_response_from_chunkqueue(ctx, st->stream_id, is_head_req, resp_cq);
    she_chunkqueue_free(resp_cq);

    /* Ensure plugins know HTTP/2 response completed cleanly */
    she_plugins_call_handle_response_done(srv, con);

    con->keep_alive = orig_ka;
    con->state = orig_state;
    she_http_request_reset(&con->request);
    if (con->request_body) she_buffer_reset(con->request_body);

    ctx->last_stream_id = st->stream_id;
    she_stats_inc_h2_stream(srv);
    return 0;
}

int she_http2_complete_async_stream(she_server_t *srv, she_connection_t *con) {
    if (!srv || !con || !con->is_http2 || !con->h2_ctx) return 0;
    she_h2_ctx_t *ctx = (she_h2_ctx_t *)con->h2_ctx;
    if (!ctx->async_pending) return 0;

    she_chunkqueue_t *resp_cq = ctx->async_resp_cq;
    con->write_queue = ctx->async_orig_wq;
    if (resp_cq) {
        h2_emit_response_from_chunkqueue(ctx, ctx->async_stream_id, ctx->async_is_head, resp_cq);
        she_chunkqueue_free(resp_cq);
    }

    she_plugins_call_handle_response_done(srv, con);

    con->keep_alive = ctx->async_orig_ka;
    con->state = ctx->async_orig_state;
    she_http_request_reset(&con->request);
    if (con->request_body) she_buffer_reset(con->request_body);

    ctx->last_stream_id = ctx->async_stream_id;
    ctx->async_pending = 0;
    ctx->async_stream_id = 0;
    ctx->async_orig_wq = NULL;
    ctx->async_resp_cq = NULL;
    she_stats_inc_h2_stream(srv);
    return 0;
}

/* ---------------- Binary Frame Loop (RFC 9113) ---------------- */

int she_http2_process_buffer(she_server_t *srv, she_connection_t *con) {
    if (!srv || !con || !con->read_buf || !con->write_queue) return 0;
    if (she_http2_upgrade_connection(srv, con) != 0) return -1;

    she_h2_ctx_t *ctx = (she_h2_ctx_t *)con->h2_ctx;
    if (ctx->async_pending) return 2;
    int queued = 0;

    if (!ctx->preface_received) {
        size_t avail = she_buffer_len(con->read_buf);
        if (avail < SHE_H2_PREFACE_LEN) {
            if (avail > 0 && memcmp(she_buffer_cstr(con->read_buf), SHE_H2_PREFACE, avail) != 0) {
                con->keep_alive = 0;
                return -1;
            }
            return 0;
        }
        if (memcmp(she_buffer_cstr(con->read_buf), SHE_H2_PREFACE, SHE_H2_PREFACE_LEN) != 0) {
            con->keep_alive = 0;
            return -1;
        }
        she_buffer_consume(con->read_buf, SHE_H2_PREFACE_LEN);
        ctx->preface_received = 1;
        h2_queue_server_settings(ctx);
        queued = 1;
    }

    while (she_buffer_len(con->read_buf) >= 9) {
        const uint8_t *buf = (const uint8_t *)she_buffer_cstr(con->read_buf);
        size_t avail = she_buffer_len(con->read_buf);

        uint32_t flen = unpack_24(buf);
        uint8_t ftype = buf[3];
        uint8_t fflags = buf[4];
        uint32_t sid_be = 0;
        memcpy(&sid_be, buf + 5, 4);
        uint32_t sid = ntohl(sid_be) & 0x7FFFFFFFU;

        if (flen > SHE_H2_MAX_FRAME_LIMIT) {
            h2_queue_goaway(ctx, SHE_H2_ERR_FRAME_SIZE_ERROR);
            con->keep_alive = 0;
            return -1;
        }
        if (avail < 9U + (size_t)flen) {
            break;
        }

        const uint8_t *payload = buf + 9;
        she_stats_inc_h2_rx(srv);

        switch (ftype) {
            case SHE_H2_FRAME_SETTINGS: {
                if (sid != 0 || ((fflags & SHE_H2_FLAG_ACK) && flen != 0) ||
                    (!(fflags & SHE_H2_FLAG_ACK) && (flen % 6) != 0)) {
                    h2_queue_goaway(ctx, SHE_H2_ERR_FRAME_SIZE_ERROR);
                    she_buffer_consume(con->read_buf, 9U + flen);
                    con->keep_alive = 0;
                    return -1;
                }
                if (!(fflags & SHE_H2_FLAG_ACK)) {
                    for (uint32_t off = 0; off + 6 <= flen; off += 6) {
                        uint16_t id;
                        uint32_t val;
                        memcpy(&id, payload + off, 2);
                        memcpy(&val, payload + off + 2, 4);
                        id = ntohs(id);
                        val = ntohl(val);
                        if (id == SHE_H2_SETTINGS_MAX_FRAME_SIZE &&
                            val >= SHE_H2_DEFAULT_FRAME_SIZE && val <= 16777215U) {
                            ctx->peer_max_frame_size = val;
                        } else if (id == SHE_H2_SETTINGS_INITIAL_WINDOW_SIZE && val <= 0x7FFFFFFFU) {
                            ctx->peer_initial_window_size = val;
                        }
                    }
                    h2_queue_frame(srv, con->write_queue, SHE_H2_FRAME_SETTINGS,
                                   SHE_H2_FLAG_ACK, 0, NULL, 0);
                    queued = 1;
                }
                break;
            }

            case SHE_H2_FRAME_PING: {
                if (sid != 0 || flen != 8) {
                    h2_queue_goaway(ctx, SHE_H2_ERR_FRAME_SIZE_ERROR);
                    she_buffer_consume(con->read_buf, 9U + flen);
                    con->keep_alive = 0;
                    return -1;
                }
                if (!(fflags & SHE_H2_FLAG_ACK)) {
                    h2_queue_frame(srv, con->write_queue, SHE_H2_FRAME_PING,
                                   SHE_H2_FLAG_ACK, 0, payload, 8);
                    queued = 1;
                }
                break;
            }

            case SHE_H2_FRAME_WINDOW_UPDATE: {
                if (flen != 4) {
                    h2_queue_goaway(ctx, SHE_H2_ERR_FRAME_SIZE_ERROR);
                    she_buffer_consume(con->read_buf, 9U + flen);
                    con->keep_alive = 0;
                    return -1;
                }
                uint32_t inc_be = 0;
                memcpy(&inc_be, payload, 4);
                uint32_t inc = ntohl(inc_be) & 0x7FFFFFFFU;
                if (inc == 0) {
                    h2_queue_goaway(ctx, SHE_H2_ERR_PROTOCOL_ERROR);
                    she_buffer_consume(con->read_buf, 9U + flen);
                    con->keep_alive = 0;
                    return -1;
                }
                if (sid == 0) {
                    if (ctx->conn_send_window + (int64_t)inc > 0x7FFFFFFFLL) {
                        h2_queue_goaway(ctx, SHE_H2_ERR_FLOW_CONTROL_ERROR);
                        she_buffer_consume(con->read_buf, 9U + flen);
                        con->keep_alive = 0;
                        return -1;
                    }
                    ctx->conn_send_window += (int64_t)inc;
                }
                break;
            }

            case SHE_H2_FRAME_PRIORITY: {
                if (flen != 5 || sid == 0) {
                    h2_queue_goaway(ctx, SHE_H2_ERR_FRAME_SIZE_ERROR);
                    she_buffer_consume(con->read_buf, 9U + flen);
                    con->keep_alive = 0;
                    return -1;
                }
                break;
            }

            case SHE_H2_FRAME_RST_STREAM: {
                if (flen != 4 || sid == 0) {
                    h2_queue_goaway(ctx, SHE_H2_ERR_FRAME_SIZE_ERROR);
                    she_buffer_consume(con->read_buf, 9U + flen);
                    con->keep_alive = 0;
                    return -1;
                }
                she_h2_stream_t *st = h2_find_or_alloc_stream(ctx, sid, 0);
                if (st) h2_release_stream(st);
                break;
            }

            case SHE_H2_FRAME_GOAWAY: {
                ctx->goaway_received = 1;
                con->keep_alive = 0;
                she_buffer_consume(con->read_buf, 9U + flen);
                return queued ? 1 : -1;
            }

            case SHE_H2_FRAME_HEADERS: {
                if (sid == 0 || (sid & 1U) == 0) {
                    h2_queue_goaway(ctx, SHE_H2_ERR_PROTOCOL_ERROR);
                    she_buffer_consume(con->read_buf, 9U + flen);
                    con->keep_alive = 0;
                    return -1;
                }
                size_t off = 0;
                uint8_t pad = 0;
                if (fflags & SHE_H2_FLAG_PADDED) {
                    if (off >= flen) {
                        h2_queue_goaway(ctx, SHE_H2_ERR_PROTOCOL_ERROR);
                        she_buffer_consume(con->read_buf, 9U + flen);
                        con->keep_alive = 0;
                        return -1;
                    }
                    pad = payload[off++];
                }
                if (fflags & SHE_H2_FLAG_PRIORITY) {
                    off += 5;
                }
                if (off + pad > flen) {
                    h2_queue_goaway(ctx, SHE_H2_ERR_PROTOCOL_ERROR);
                    she_buffer_consume(con->read_buf, 9U + flen);
                    con->keep_alive = 0;
                    return -1;
                }

                she_h2_stream_t *st = h2_find_or_alloc_stream(ctx, sid, 1);
                if (!st) {
                    h2_queue_goaway(ctx, SHE_H2_ERR_INTERNAL_ERROR);
                    she_buffer_consume(con->read_buf, 9U + flen);
                    con->keep_alive = 0;
                    return -1;
                }

                size_t frag_len = flen - off - pad;
                if (frag_len > 0) {
                    she_buffer_append_string_len(st->header_block,
                                                 (const char *)(payload + off), frag_len);
                }
                if (fflags & SHE_H2_FLAG_END_HEADERS) st->headers_complete = 1;
                if (fflags & SHE_H2_FLAG_END_STREAM) st->end_stream = 1;

                if (st->headers_complete && st->end_stream) {
                    int drc = h2_dispatch_stream(ctx, st);
                    h2_release_stream(st);
                    if (drc == 2) {
                        she_buffer_consume(con->read_buf, 9U + flen);
                        return 2;
                    }
                    if (drc < 0) {
                        h2_queue_goaway(ctx, (uint32_t)(-drc));
                        she_buffer_consume(con->read_buf, 9U + flen);
                        con->keep_alive = 0;
                        return -1;
                    }
                    queued = 1;
                }
                break;
            }

            case SHE_H2_FRAME_CONTINUATION: {
                she_h2_stream_t *st = h2_find_or_alloc_stream(ctx, sid, 0);
                if (!st) {
                    h2_queue_goaway(ctx, SHE_H2_ERR_PROTOCOL_ERROR);
                    she_buffer_consume(con->read_buf, 9U + flen);
                    con->keep_alive = 0;
                    return -1;
                }
                if (flen > 0) {
                    she_buffer_append_string_len(st->header_block, (const char *)payload, flen);
                }
                if (fflags & SHE_H2_FLAG_END_HEADERS) st->headers_complete = 1;
                if (st->headers_complete && st->end_stream) {
                    int drc = h2_dispatch_stream(ctx, st);
                    h2_release_stream(st);
                    if (drc == 2) {
                        she_buffer_consume(con->read_buf, 9U + flen);
                        return 2;
                    }
                    if (drc < 0) {
                        h2_queue_goaway(ctx, (uint32_t)(-drc));
                        she_buffer_consume(con->read_buf, 9U + flen);
                        con->keep_alive = 0;
                        return -1;
                    }
                    queued = 1;
                }
                break;
            }

            case SHE_H2_FRAME_DATA: {
                if (sid == 0) {
                    h2_queue_goaway(ctx, SHE_H2_ERR_PROTOCOL_ERROR);
                    she_buffer_consume(con->read_buf, 9U + flen);
                    con->keep_alive = 0;
                    return -1;
                }
                size_t off = 0;
                uint8_t pad = 0;
                if (fflags & SHE_H2_FLAG_PADDED) {
                    if (off >= flen) {
                        h2_queue_goaway(ctx, SHE_H2_ERR_PROTOCOL_ERROR);
                        she_buffer_consume(con->read_buf, 9U + flen);
                        con->keep_alive = 0;
                        return -1;
                    }
                    pad = payload[off++];
                }
                if (off + pad > flen) {
                    h2_queue_goaway(ctx, SHE_H2_ERR_PROTOCOL_ERROR);
                    she_buffer_consume(con->read_buf, 9U + flen);
                    con->keep_alive = 0;
                    return -1;
                }
                she_h2_stream_t *st = h2_find_or_alloc_stream(ctx, sid, 0);
                if (!st) {
                    h2_queue_goaway(ctx, SHE_H2_ERR_PROTOCOL_ERROR);
                    she_buffer_consume(con->read_buf, 9U + flen);
                    con->keep_alive = 0;
                    return -1;
                }
                size_t data_len = flen - off - pad;
                if (data_len > 0) {
                    if (she_buffer_len(st->body) + data_len > SHE_H2_MAX_STREAM_BODY_BYTES) {
                        h2_release_stream(st);
                        h2_queue_goaway(ctx, SHE_H2_ERR_FLOW_CONTROL_ERROR);
                        she_buffer_consume(con->read_buf, 9U + flen);
                        con->keep_alive = 0;
                        return -1;
                    }
                    she_buffer_append_string_len(st->body, (const char *)(payload + off), data_len);
                    uint32_t wu = htonl((uint32_t)data_len);
                    h2_queue_frame(srv, con->write_queue, SHE_H2_FRAME_WINDOW_UPDATE, SHE_H2_FLAG_NONE, 0, &wu, 4);
                    h2_queue_frame(srv, con->write_queue, SHE_H2_FRAME_WINDOW_UPDATE, SHE_H2_FLAG_NONE, sid, &wu, 4);
                    queued = 1;
                }
                if (fflags & SHE_H2_FLAG_END_STREAM) st->end_stream = 1;
                if (st->headers_complete && st->end_stream) {
                    int drc = h2_dispatch_stream(ctx, st);
                    h2_release_stream(st);
                    if (drc == 2) {
                        she_buffer_consume(con->read_buf, 9U + flen);
                        return 2;
                    }
                    if (drc < 0) {
                        h2_queue_goaway(ctx, (uint32_t)(-drc));
                        she_buffer_consume(con->read_buf, 9U + flen);
                        con->keep_alive = 0;
                        return -1;
                    }
                    queued = 1;
                }
                break;
            }

            default:
                break;
        }

        she_buffer_consume(con->read_buf, 9U + flen);
    }

    return queued ? 1 : 0;
}

/* ---------------- Status Telemetry Endpoint (/h2-status) ---------------- */

static she_handler_t mod_http2_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)p_data;
    const char *uri = she_buffer_cstr(con->request.uri_path);
    if (!uri) return SHE_HANDLER_GO_ON;

    if (strcmp(uri, "/h2-status") == 0) {
        con->http_status = 200;
        she_stats_inc_status(srv, 200);
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);

        she_server_stats_t snap;
        she_stats_snapshot(srv, &snap);

        char date_buf[64];
        time_t now = time(NULL);
        struct tm tm;
        gmtime_r(&now, &tm);
        strftime(date_buf, sizeof(date_buf), "%a, %d %b %Y %H:%M:%S GMT", &tm);

        int is_json = (con->request.uri_query && strstr(she_buffer_cstr(con->request.uri_query), "json"));
        char body[2560];
        int body_len;

        if (is_json) {
            body_len = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_http2\",\n"
                "  \"mode\": \"rfc9113-h2c-and-alpn-h2\",\n"
                "  \"spec\": \"RFC 9113 / RFC 7541 HPACK\",\n"
                "  \"http2_enabled\": %s,\n"
                "  \"h2c_prior_knowledge\": %s,\n"
                "  \"alpn_h2\": %s,\n"
                "  \"hpack_huffman\": true,\n"
                "  \"preface\": \"%s\",\n"
                "  \"frame_header_bytes\": 9,\n"
                "  \"h2_connections_total\": %llu,\n"
                "  \"h2_streams_total\": %llu,\n"
                "  \"h2_frames_rx\": %llu,\n"
                "  \"h2_frames_tx\": %llu,\n"
                "  \"supported_frames\": [\n"
                "    {\"type\": 0, \"name\": \"DATA\"},\n"
                "    {\"type\": 1, \"name\": \"HEADERS\"},\n"
                "    {\"type\": 2, \"name\": \"PRIORITY\"},\n"
                "    {\"type\": 3, \"name\": \"RST_STREAM\"},\n"
                "    {\"type\": 4, \"name\": \"SETTINGS\"},\n"
                "    {\"type\": 6, \"name\": \"PING\"},\n"
                "    {\"type\": 7, \"name\": \"GOAWAY\"},\n"
                "    {\"type\": 8, \"name\": \"WINDOW_UPDATE\"},\n"
                "    {\"type\": 9, \"name\": \"CONTINUATION\"}\n"
                "  ],\n"
                "  \"server_settings\": {\n"
                "    \"HEADER_TABLE_SIZE\": 4096,\n"
                "    \"ENABLE_PUSH\": 0,\n"
                "    \"MAX_CONCURRENT_STREAMS\": 100,\n"
                "    \"INITIAL_WINDOW_SIZE\": 65535\n"
                "  }\n"
                "}\n",
                srv->config.http2_enabled ? "true" : "false",
                srv->config.http2_enabled ? "true" : "false",
                srv->config.http2_enabled ? "true" : "false",
                "PRI * HTTP/2.0\\r\\n\\r\\nSM\\r\\n\\r\\n",
                (unsigned long long)snap.h2_connections,
                (unsigned long long)snap.h2_streams,
                (unsigned long long)snap.h2_frames_rx,
                (unsigned long long)snap.h2_frames_tx);
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE HTTP/2 Binary Framing</title>\n"
                "<style>\n"
                "  body{font-family:sans-serif;background:#0b0f19;color:#f1f5f9;padding:40px;margin:0;}\n"
                "  .card{max-width:720px;margin:0 auto;background:#111827;border:1px solid #6366f1;border-radius:12px;padding:30px;}\n"
                "  h2{color:#818cf8;margin-top:0;}\n"
                "  pre{background:#030712;padding:14px;border-radius:8px;border:1px solid #312e81;color:#a5b4fc;font-family:monospace;font-size:13px;}\n"
                "  .badge{background:#312e81;color:#c7d2fe;padding:3px 8px;border-radius:4px;font-size:11px;font-weight:bold;}\n"
                "</style></head>\n"
                "<body><div class=\"card\">\n"
                "  <span class=\"badge\">HTTP/2 (RFC 9113)</span>\n"
                "  <h2>SHE HTTP/2 Binary Framing Subsystem (mod_http2)</h2>\n"
                "  <pre>"
                "Mode:                   h2c Prior-Knowledge &amp; TLS ALPN h2 (%s)\n"
                "HTTP/2 Connections:     %llu\n"
                "Dispatched Streams:     %llu\n"
                "Frames RX / TX:         %llu / %llu\n"
                "Server Default Settings:\n"
                "  SETTINGS_MAX_CONCURRENT_STREAMS: 100\n"
                "  SETTINGS_INITIAL_WINDOW_SIZE:    65535\n"
                "  SETTINGS_HEADER_TABLE_SIZE:      4096 (HPACK + RFC 7541 Huffman)\n"
                "</pre>\n"
                "  <p><a href=\"/h2-status?json=1\" style=\"color:#818cf8;\">View JSON HTTP/2 Telemetry</a></p>\n"
                "</div></body></html>\n",
                srv->config.http2_enabled ? "enabled" : "disabled",
                (unsigned long long)snap.h2_connections,
                (unsigned long long)snap.h2_streams,
                (unsigned long long)snap.h2_frames_rx,
                (unsigned long long)snap.h2_frames_tx);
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

she_plugin_t *mod_http2_plugin_init(void) {
    static she_plugin_t p;
    memset(&p, 0, sizeof(p));
    p.version = 1;
    p.name = "mod_http2";
    p.description = "SHE HTTP/2 Binary Framing, HPACK & Stream Engine (h2c / ALPN h2, RFC 9113)";
    p.handle_subrequest_start = mod_http2_subrequest_start;
    return &p;
}
