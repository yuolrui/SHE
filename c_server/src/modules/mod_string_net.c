#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_string_net.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_string_net_state_t g_sn;
static int g_sn_initialized = 0;

static void she_sn_sanitize(const char *src, char *dst, size_t dst_sz) {
    size_t j = 0;
    for (size_t i = 0; src && src[i] && src[i] != '&' && j + 1 < dst_sz; i++) {
        unsigned char c = (unsigned char)src[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_') {
            dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
}

static void she_sn_init_defaults(void) {
    if (g_sn_initialized) return;

    memset(&g_sn, 0, sizeof(g_sn));
    snprintf(g_sn.fabric_id, sizeof(g_sn.fabric_id), "SHE-STRING-NET-V1");
    g_sn.fusions_completed = 1024800ULL;
    g_sn.braid_faults = 1ULL;
    g_sn.last_fusion_rank = 8U;
    g_sn.last_bps = 6200000000000ULL;
    snprintf(g_sn.last_strand_id, sizeof(g_sn.last_strand_id), "levin-wen-z2-01");

    const char *ids[SHE_SN_MAX_STRANDS] = {
        "levin-wen-z2-01", "fibonacci-net-02", "toric-condensate-03", "pentagon-eq-04"
    };
    const uint32_t ranks[SHE_SN_MAX_STRANDS] = { 8U, 12U, 16U, 24U };
    const uint64_t bps_vals[SHE_SN_MAX_STRANDS] = {
        6200000000000ULL, 7100000000000ULL, 8000000000000ULL, 10000000000000ULL
    };

    for (uint32_t i = 0; i < SHE_SN_MAX_STRANDS; i++) {
        snprintf(g_sn.strands[i].strand_id, sizeof(g_sn.strands[i].strand_id), "%s", ids[i]);
        g_sn.strands[i].fusion_rank = ranks[i];
        g_sn.strands[i].bandwidth_bps = bps_vals[i];
        snprintf(g_sn.strands[i].state, sizeof(g_sn.strands[i].state), "STRING_NET_CONDENSED");
    }

    g_sn_initialized = 1;
}

int she_string_net_fuse(const char *strand_id, uint32_t fusion_rank, uint64_t *out_bps) {
    she_sn_init_defaults();
    if (!strand_id || !strand_id[0] || strlen(strand_id) > 31U ||
        fusion_rank < 2U || fusion_rank > 32U) {
        g_sn.braid_faults++;
        return -1;
    }
    if (strstr(strand_id, "sever") != NULL ||
        strstr(strand_id, "untangled") != NULL ||
        strstr(strand_id, "rogue") != NULL ||
        strstr(strand_id, "anomaly") != NULL) {
        g_sn.braid_faults++;
        return -1;
    }

    uint64_t bps = 4000000000000ULL +
                   (uint64_t)fusion_rank * 250000000000ULL +
                   ((uint64_t)(unsigned char)strand_id[0] % 8ULL) * 50000000000ULL;

    g_sn.fusions_completed++;
    g_sn.last_fusion_rank = fusion_rank;
    g_sn.last_bps = bps;
    snprintf(g_sn.last_strand_id, sizeof(g_sn.last_strand_id), "%.31s", strand_id);

    int slot = (int)(g_sn.fusions_completed % SHE_SN_MAX_STRANDS);
    for (int i = 0; i < SHE_SN_MAX_STRANDS; i++) {
        if (strcmp(g_sn.strands[i].strand_id, strand_id) == 0) {
            slot = i;
            break;
        }
    }
    snprintf(g_sn.strands[slot].strand_id, sizeof(g_sn.strands[slot].strand_id), "%.31s", strand_id);
    g_sn.strands[slot].fusion_rank = fusion_rank;
    g_sn.strands[slot].bandwidth_bps = bps;
    snprintf(g_sn.strands[slot].state, sizeof(g_sn.strands[slot].state), "STRING_NET_CONDENSED");

    if (out_bps) *out_bps = bps;
    return 0;
}

static she_handler_t she_sn_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_sn_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_sn_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_sn_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_sn_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/string-net/fuse") == 0) {
        char strand_id[32] = "levin-wen-z2-01";
        uint32_t fusion_rank = 8U;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *ps = strstr(query, "strand=");
            if (ps) {
                char parsed[32];
                she_sn_sanitize(ps + 7, parsed, sizeof(parsed));
                if (parsed[0]) snprintf(strand_id, sizeof(strand_id), "%.31s", parsed);
            }
            const char *pr = strstr(query, "rank=");
            if (pr) {
                unsigned long v = strtoul(pr + 5, NULL, 10);
                if (v <= 0xFFFFFFFFUL) fusion_rank = (uint32_t)v;
            }
        }

        uint64_t bps = 0ULL;
        int rc = she_string_net_fuse(strand_id, fusion_rank, &bps);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"fabric_id\": \"%s\",\n"
            "  \"strand_id\": \"%s\",\n"
            "  \"fusion_rank\": %u,\n"
            "  \"bandwidth_bps\": %" PRIu64 ",\n"
            "  \"fusions_completed\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "STRING_NET_FUSED" : "STRING_NET_REJECTED",
            g_sn.fabric_id,
            strand_id,
            fusion_rank,
            (uint64_t)bps,
            (uint64_t)g_sn.fusions_completed
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - String-Net)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-String-Net: Levin-Wen-Tensor\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/string-net-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_string_net\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"fabric_id\": \"%s\",\n"
                "  \"fusions_completed\": %" PRIu64 ",\n"
                "  \"braid_faults\": %" PRIu64 ",\n"
                "  \"last_fusion_rank\": %u,\n"
                "  \"last_bps\": %" PRIu64 ",\n"
                "  \"last_strand_id\": \"%s\",\n"
                "  \"strands\": [\n",
                g_sn.fabric_id,
                (uint64_t)g_sn.fusions_completed,
                (uint64_t)g_sn.braid_faults,
                g_sn.last_fusion_rank,
                (uint64_t)g_sn.last_bps,
                g_sn.last_strand_id
            );
            for (uint32_t i = 0; i < SHE_SN_MAX_STRANDS; i++) {
                she_string_net_strand_t *st = &g_sn.strands[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"strand_id\": \"%s\", \"fusion_rank\": %u, \"bandwidth_bps\": %" PRIu64 ", \"state\": \"%s\"}%s\n",
                    st->strand_id, st->fusion_rank, (uint64_t)st->bandwidth_bps, st->state,
                    (i + 1U < SHE_SN_MAX_STRANDS) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Levin-Wen String-Net Fabric</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Non-Perturbative Levin-Wen String-Net Optical Routing Fabric</h1>"
                "<p>Fabric: <strong>%s</strong> | Fusions: %" PRIu64 " | Bandwidth: %" PRIu64 " bps</p>"
                "</body></html>",
                g_sn.fabric_id, (uint64_t)g_sn.fusions_completed, (uint64_t)g_sn.last_bps
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - String-Net)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-String-Net: Levin-Wen-Tensor\r\n");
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

she_plugin_t *mod_string_net_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_string_net";
    p->description = "Levin-Wen Non-Perturbative String-Net Condensed Optical Routing Fabric";
    p->init = she_sn_init;
    p->cleanup = she_sn_cleanup;
    p->handle_subrequest_start = she_sn_subrequest_start;

    return p;
}
