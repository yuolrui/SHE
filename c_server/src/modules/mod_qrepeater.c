#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_qrepeater.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_qrepeater_state_t g_qr;
static int g_qr_initialized = 0;

static void she_qr_sanitize(const char *src, char *dst, size_t dst_sz) {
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

static int she_qr_valid_hop(const char *hop) {
    if (!hop || !hop[0] || strlen(hop) > 27U) return 0;
    if (strstr(hop, "rogue") != NULL ||
        strstr(hop, "intercept") != NULL ||
        strstr(hop, "untrusted") != NULL) {
        return 0;
    }
    return (strncmp(hop, "earth-", 6) == 0 ||
            strncmp(hop, "leo-", 4) == 0 ||
            strncmp(hop, "meo-", 4) == 0 ||
            strncmp(hop, "l1-", 3) == 0 ||
            strncmp(hop, "lunar-", 6) == 0 ||
            strncmp(hop, "gnd-", 4) == 0);
}

static void she_qr_init_defaults(void) {
    if (g_qr_initialized) return;

    memset(&g_qr, 0, sizeof(g_qr));
    snprintf(g_qr.broker_id, sizeof(g_qr.broker_id), "SHE-CISLUNAR-QREPEATER-V1");
    g_qr.swaps_completed = 24890ULL;
    g_qr.swaps_rejected = 11ULL;
    g_qr.last_fidelity_bps = 9860U;
    snprintf(g_qr.last_hop_a, sizeof(g_qr.last_hop_a), "leo-relay-01");
    snprintf(g_qr.last_hop_b, sizeof(g_qr.last_hop_b), "lunar-l1-hub");

    const char *ha[SHE_QREPEATER_MAX_LINKS] = {
        "leo-relay-01", "earth-zurich-01", "meo-node-04", "l1-halo-01"
    };
    const char *hb[SHE_QREPEATER_MAX_LINKS] = {
        "lunar-l1-hub", "leo-relay-01", "l1-halo-01", "lunar-south-01"
    };
    const uint32_t fids[SHE_QREPEATER_MAX_LINKS] = { 9860U, 9915U, 9830U, 9790U };
    const uint32_t rates[SHE_QREPEATER_MAX_LINKS] = { 128000U, 240000U, 96000U, 84000U };

    for (uint32_t i = 0; i < SHE_QREPEATER_MAX_LINKS; i++) {
        snprintf(g_qr.links[i].hop_a, sizeof(g_qr.links[i].hop_a), "%s", ha[i]);
        snprintf(g_qr.links[i].hop_b, sizeof(g_qr.links[i].hop_b), "%s", hb[i]);
        g_qr.links[i].fidelity_bps = fids[i];
        g_qr.links[i].bell_pairs_sec = rates[i];
        snprintf(g_qr.links[i].state, sizeof(g_qr.links[i].state), "ENTANGLED_LOCK");
    }

    g_qr_initialized = 1;
}

int she_qrepeater_swap(const char *hop_a, const char *hop_b, uint32_t *out_fidelity_bps) {
    she_qr_init_defaults();
    if (!she_qr_valid_hop(hop_a) || !she_qr_valid_hop(hop_b) || strcmp(hop_a, hop_b) == 0) {
        g_qr.swaps_rejected++;
        return -1;
    }

    uint32_t is_deep_space = (strncmp(hop_a, "lunar-", 6) == 0 || strncmp(hop_b, "lunar-", 6) == 0) ? 1U : 0U;
    uint32_t fidelity = is_deep_space ? 9840U : 9910U;

    g_qr.swaps_completed++;
    g_qr.last_fidelity_bps = fidelity;
    snprintf(g_qr.last_hop_a, sizeof(g_qr.last_hop_a), "%.27s", hop_a);
    snprintf(g_qr.last_hop_b, sizeof(g_qr.last_hop_b), "%.27s", hop_b);

    uint32_t slot = (uint32_t)(g_qr.swaps_completed % SHE_QREPEATER_MAX_LINKS);
    snprintf(g_qr.links[slot].hop_a, sizeof(g_qr.links[slot].hop_a), "%.27s", hop_a);
    snprintf(g_qr.links[slot].hop_b, sizeof(g_qr.links[slot].hop_b), "%.27s", hop_b);
    g_qr.links[slot].fidelity_bps = fidelity;
    snprintf(g_qr.links[slot].state, sizeof(g_qr.links[slot].state), "ENTANGLED_LOCK");

    if (out_fidelity_bps) *out_fidelity_bps = fidelity;
    return 0;
}

static she_handler_t she_qr_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_qr_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_qr_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_qr_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_qr_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/qrepeater/swap") == 0) {
        char hop_a[28] = "leo-relay-01";
        char hop_b[28] = "lunar-l1-hub";
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pa = strstr(query, "hop_a=");
            if (pa) {
                char parsed[28];
                she_qr_sanitize(pa + 6, parsed, sizeof(parsed));
                if (parsed[0]) snprintf(hop_a, sizeof(hop_a), "%.27s", parsed);
            }
            const char *pb = strstr(query, "hop_b=");
            if (pb) {
                char parsed[28];
                she_qr_sanitize(pb + 6, parsed, sizeof(parsed));
                if (parsed[0]) snprintf(hop_b, sizeof(hop_b), "%.27s", parsed);
            }
        }

        uint32_t fidelity_bps = 0U;
        int rc = she_qrepeater_swap(hop_a, hop_b, &fidelity_bps);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"broker_id\": \"%s\",\n"
            "  \"hop_a\": \"%s\",\n"
            "  \"hop_b\": \"%s\",\n"
            "  \"fidelity_bps\": %u,\n"
            "  \"swaps_completed\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "QREPEATER_SWAPPED" : "QREPEATER_REJECTED",
            g_qr.broker_id,
            hop_a,
            hop_b,
            fidelity_bps,
            (uint64_t)g_qr.swaps_completed
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Quantum Repeater)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-QRepeater: Bell-Pair-Locked\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/qrepeater-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_qrepeater\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"broker_id\": \"%s\",\n"
                "  \"swaps_completed\": %" PRIu64 ",\n"
                "  \"swaps_rejected\": %" PRIu64 ",\n"
                "  \"last_fidelity_bps\": %u,\n"
                "  \"last_hop_a\": \"%s\",\n"
                "  \"last_hop_b\": \"%s\",\n"
                "  \"links\": [\n",
                g_qr.broker_id,
                (uint64_t)g_qr.swaps_completed,
                (uint64_t)g_qr.swaps_rejected,
                g_qr.last_fidelity_bps,
                g_qr.last_hop_a,
                g_qr.last_hop_b
            );
            for (uint32_t i = 0; i < SHE_QREPEATER_MAX_LINKS; i++) {
                she_qrepeater_link_t *lk = &g_qr.links[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"hop_a\": \"%s\", \"hop_b\": \"%s\", \"fidelity_bps\": %u, \"bell_pairs_sec\": %u, \"state\": \"%s\"}%s\n",
                    lk->hop_a, lk->hop_b, lk->fidelity_bps, lk->bell_pairs_sec, lk->state,
                    (i + 1U < SHE_QREPEATER_MAX_LINKS) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Cislunar Quantum Repeater</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Multi-Hop Quantum Entanglement Repeater</h1>"
                "<p>Broker: <strong>%s</strong> | Swaps: %" PRIu64 " | Fidelity: %u bps</p>"
                "</body></html>",
                g_qr.broker_id, (uint64_t)g_qr.swaps_completed, g_qr.last_fidelity_bps
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Quantum Repeater)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-QRepeater: Bell-Pair-Locked\r\n");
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

she_plugin_t *mod_qrepeater_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_qrepeater";
    p->description = "Multi-Hop Cislunar Quantum Entanglement Repeater & Bell-Pair Fidelity Broker";
    p->init = she_qr_init;
    p->cleanup = she_qr_cleanup;
    p->handle_subrequest_start = she_qr_subrequest_start;

    return p;
}
