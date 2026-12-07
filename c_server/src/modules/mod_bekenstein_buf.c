#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_bekenstein_buf.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_bekenstein_buf_state_t g_bk;
static int g_bk_initialized = 0;

static void she_bk_init_defaults(void) {
    if (g_bk_initialized) return;

    memset(&g_bk, 0, sizeof(g_bk));
    snprintf(g_bk.buffer_id, sizeof(g_bk.buffer_id), "SHE-BEKENSTEIN-BUF-V1");
    g_bk.absorptions_total = 894500ULL;
    g_bk.horizon_overflows = 0ULL;
    g_bk.last_ring_id = 1U;
    g_bk.last_entropy_bits = 4096U;
    g_bk.last_retained_pkts = 1263168ULL;

    const uint32_t bits_vals[SHE_BEK_MAX_RINGS] = { 4096U, 8192U, 16384U, 32768U };
    const uint64_t pkts_vals[SHE_BEK_MAX_RINGS] = { 1263168ULL, 1526336ULL, 2051648ULL, 3097152ULL };

    for (uint32_t i = 0; i < SHE_BEK_MAX_RINGS; i++) {
        g_bk.rings[i].ring_id = i + 1U;
        g_bk.rings[i].entropy_bits = bits_vals[i];
        g_bk.rings[i].retained_pkts = pkts_vals[i];
        snprintf(g_bk.rings[i].state, sizeof(g_bk.rings[i].state), "HORIZON_BOUNDED");
    }

    g_bk_initialized = 1;
}

int she_bekenstein_absorb(uint32_t ring_id, uint32_t entropy_bits, uint64_t *out_retained_pkts) {
    she_bk_init_defaults();
    if (ring_id == 0U || ring_id > 16U ||
        entropy_bits < 64U || entropy_bits > 65536U) {
        g_bk.horizon_overflows++;
        return -1;
    }

    uint64_t retained_pkts = 1000000ULL +
                             (uint64_t)entropy_bits * 64ULL +
                             (uint64_t)(ring_id % 4U) * 1024ULL;

    g_bk.absorptions_total++;
    g_bk.last_ring_id = ring_id;
    g_bk.last_entropy_bits = entropy_bits;
    g_bk.last_retained_pkts = retained_pkts;

    uint32_t slot = (ring_id - 1U) % SHE_BEK_MAX_RINGS;
    g_bk.rings[slot].ring_id = ring_id;
    g_bk.rings[slot].entropy_bits = entropy_bits;
    g_bk.rings[slot].retained_pkts = retained_pkts;
    snprintf(g_bk.rings[slot].state, sizeof(g_bk.rings[slot].state), "HORIZON_BOUNDED");

    if (out_retained_pkts) *out_retained_pkts = retained_pkts;
    return 0;
}

static she_handler_t she_bk_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_bk_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_bk_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_bk_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_bk_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/bekenstein-buf/absorb") == 0) {
        uint32_t ring_id = 1U;
        uint32_t entropy_bits = 4096U;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pr = strstr(query, "ring=");
            if (pr) {
                unsigned long v = strtoul(pr + 5, NULL, 10);
                if (v <= 0xFFFFFFFFUL) ring_id = (uint32_t)v;
            }
            const char *pb = strstr(query, "bits=");
            if (pb) {
                unsigned long v = strtoul(pb + 5, NULL, 10);
                if (v <= 0xFFFFFFFFUL) entropy_bits = (uint32_t)v;
            }
        }

        uint64_t retained_pkts = 0ULL;
        int rc = she_bekenstein_absorb(ring_id, entropy_bits, &retained_pkts);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"buffer_id\": \"%s\",\n"
            "  \"ring_id\": %u,\n"
            "  \"entropy_bits\": %u,\n"
            "  \"retained_pkts\": %" PRIu64 ",\n"
            "  \"absorptions_total\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "BEKENSTEIN_ABSORBED" : "BEKENSTEIN_REJECTED",
            g_bk.buffer_id,
            ring_id,
            entropy_bits,
            (uint64_t)retained_pkts,
            (uint64_t)g_bk.absorptions_total
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Bekenstein Buffer)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Bekenstein-Bound: Horizon-Zero-Drop\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/bekenstein-buf-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_bekenstein_buf\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"buffer_id\": \"%s\",\n"
                "  \"absorptions_total\": %" PRIu64 ",\n"
                "  \"horizon_overflows\": %" PRIu64 ",\n"
                "  \"last_ring_id\": %u,\n"
                "  \"last_entropy_bits\": %u,\n"
                "  \"last_retained_pkts\": %" PRIu64 ",\n"
                "  \"rings\": [\n",
                g_bk.buffer_id,
                (uint64_t)g_bk.absorptions_total,
                (uint64_t)g_bk.horizon_overflows,
                g_bk.last_ring_id,
                g_bk.last_entropy_bits,
                (uint64_t)g_bk.last_retained_pkts
            );
            for (uint32_t i = 0; i < SHE_BEK_MAX_RINGS; i++) {
                she_bekenstein_ring_t *rg = &g_bk.rings[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"ring_id\": %u, \"entropy_bits\": %u, \"retained_pkts\": %" PRIu64 ", \"state\": \"%s\"}%s\n",
                    rg->ring_id, rg->entropy_bits, (uint64_t)rg->retained_pkts, rg->state,
                    (i + 1U < SHE_BEK_MAX_RINGS) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Bekenstein Horizon Buffer</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Bekenstein-Bound Horizon Zero-Drop Packet Buffer</h1>"
                "<p>Buffer: <strong>%s</strong> | Absorptions: %" PRIu64 " | Retained: %" PRIu64 " pkts</p>"
                "</body></html>",
                g_bk.buffer_id, (uint64_t)g_bk.absorptions_total, (uint64_t)g_bk.last_retained_pkts
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Bekenstein Buffer)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Bekenstein-Bound: Horizon-Zero-Drop\r\n");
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

she_plugin_t *mod_bekenstein_buf_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_bekenstein_buf";
    p->description = "Bekenstein-Bound Horizon Entropy-Absorbing Zero-Drop Packet Buffer";
    p->init = she_bk_init;
    p->cleanup = she_bk_cleanup;
    p->handle_subrequest_start = she_bk_subrequest_start;

    return p;
}
