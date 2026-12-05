#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_swarm_beam.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_swarm_beam_state_t g_sb;
static int g_sb_initialized = 0;

static void she_sb_sanitize(const char *src, char *dst, size_t dst_sz) {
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

static int she_sb_valid_node(const char *node_id) {
    if (!node_id || !node_id[0] || strlen(node_id) > 31U) return 0;
    if (strstr(node_id, "rogue") != NULL ||
        strstr(node_id, "untrusted") != NULL ||
        strstr(node_id, "jammed") != NULL) {
        return 0;
    }
    return (strncmp(node_id, "swarm-", 6) == 0 ||
            strncmp(node_id, "dyson-", 6) == 0 ||
            strncmp(node_id, "helio-", 6) == 0);
}

static void she_sb_init_defaults(void) {
    if (g_sb_initialized) return;

    memset(&g_sb, 0, sizeof(g_sb));
    snprintf(g_sb.controller_id, sizeof(g_sb.controller_id), "SHE-DYSON-SWARM-BEAM-V1");
    g_sb.beams_steered = 98410ULL;
    g_sb.beam_rejections = 6ULL;
    g_sb.last_au_millidist = 1200U;
    g_sb.last_bw_bps = 12000000000000ULL;
    snprintf(g_sb.last_node_id, sizeof(g_sb.last_node_id), "swarm-l5-dyson-01");

    const char *ids[SHE_SWARM_MAX_NODES] = {
        "swarm-l5-dyson-01", "dyson-perihelion-02", "helio-outer-03", "swarm-lagrange-04"
    };
    const uint32_t aus[SHE_SWARM_MAX_NODES] = { 1200U, 280U, 14500U, 1000U };
    const uint64_t bws[SHE_SWARM_MAX_NODES] = {
        12000000000000ULL, 24000000000000ULL, 1600000000000ULL, 12000000000000ULL
    };

    for (uint32_t i = 0; i < SHE_SWARM_MAX_NODES; i++) {
        snprintf(g_sb.nodes[i].node_id, sizeof(g_sb.nodes[i].node_id), "%s", ids[i]);
        g_sb.nodes[i].au_millidist = aus[i];
        g_sb.nodes[i].bandwidth_bps = bws[i];
        snprintf(g_sb.nodes[i].state, sizeof(g_sb.nodes[i].state),
                 aus[i] <= 2000U ? "COHERENT_LOCK" : "HELIOPAUSE_RELAY");
    }

    g_sb_initialized = 1;
}

int she_swarm_beam_steer(const char *node_id, uint32_t au_millidist, uint64_t *out_bps) {
    she_sb_init_defaults();
    if (!she_sb_valid_node(node_id) || au_millidist < 50U || au_millidist > 50000U) {
        g_sb.beam_rejections++;
        return -1;
    }

    uint64_t bps = 24000000000000ULL / (1ULL + (uint64_t)(au_millidist / 1000U));

    g_sb.beams_steered++;
    g_sb.last_au_millidist = au_millidist;
    g_sb.last_bw_bps = bps;
    snprintf(g_sb.last_node_id, sizeof(g_sb.last_node_id), "%.31s", node_id);

    int slot = (int)(g_sb.beams_steered % SHE_SWARM_MAX_NODES);
    for (int i = 0; i < SHE_SWARM_MAX_NODES; i++) {
        if (strcmp(g_sb.nodes[i].node_id, node_id) == 0) {
            slot = i;
            break;
        }
    }
    snprintf(g_sb.nodes[slot].node_id, sizeof(g_sb.nodes[slot].node_id), "%.31s", node_id);
    g_sb.nodes[slot].au_millidist = au_millidist;
    g_sb.nodes[slot].bandwidth_bps = bps;
    snprintf(g_sb.nodes[slot].state, sizeof(g_sb.nodes[slot].state),
             au_millidist <= 2000U ? "COHERENT_LOCK" : "HELIOPAUSE_RELAY");

    if (out_bps) *out_bps = bps;
    return 0;
}

static she_handler_t she_sb_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_sb_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_sb_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_sb_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_sb_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/swarm-beam/steer") == 0) {
        char node_id[32] = "swarm-l5-dyson-01";
        uint32_t au_md = 1200U;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pn = strstr(query, "node=");
            if (pn) {
                char parsed[32];
                she_sb_sanitize(pn + 5, parsed, sizeof(parsed));
                if (parsed[0]) snprintf(node_id, sizeof(node_id), "%.31s", parsed);
            }
            const char *pa = strstr(query, "au_md=");
            if (pa) {
                unsigned long v = strtoul(pa + 6, NULL, 10);
                if (v <= 0xFFFFFFFFUL) au_md = (uint32_t)v;
            }
        }

        uint64_t bps = 0ULL;
        int rc = she_swarm_beam_steer(node_id, au_md, &bps);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"controller_id\": \"%s\",\n"
            "  \"node_id\": \"%s\",\n"
            "  \"au_millidist\": %u,\n"
            "  \"bandwidth_bps\": %" PRIu64 ",\n"
            "  \"beams_steered\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "SWARM_BEAM_LOCKED" : "SWARM_BEAM_REJECTED",
            g_sb.controller_id,
            node_id,
            au_md,
            (uint64_t)bps,
            (uint64_t)g_sb.beams_steered
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Swarm Beam)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Dyson-Swarm: Coherent-Heliopause\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/swarm-beam-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_swarm_beam\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"controller_id\": \"%s\",\n"
                "  \"beams_steered\": %" PRIu64 ",\n"
                "  \"beam_rejections\": %" PRIu64 ",\n"
                "  \"last_au_millidist\": %u,\n"
                "  \"last_bw_bps\": %" PRIu64 ",\n"
                "  \"last_node_id\": \"%s\",\n"
                "  \"nodes\": [\n",
                g_sb.controller_id,
                (uint64_t)g_sb.beams_steered,
                (uint64_t)g_sb.beam_rejections,
                g_sb.last_au_millidist,
                (uint64_t)g_sb.last_bw_bps,
                g_sb.last_node_id
            );
            for (uint32_t i = 0; i < SHE_SWARM_MAX_NODES; i++) {
                she_swarm_node_t *nd = &g_sb.nodes[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"node_id\": \"%s\", \"au_millidist\": %u, \"bandwidth_bps\": %" PRIu64 ", \"state\": \"%s\"}%s\n",
                    nd->node_id, nd->au_millidist, (uint64_t)nd->bandwidth_bps, nd->state,
                    (i + 1U < SHE_SWARM_MAX_NODES) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Dyson Swarm Optical Beam</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Heliopause Dyson-Swarm Optical Beam Controller</h1>"
                "<p>Controller: <strong>%s</strong> | Beams: %" PRIu64 " | Node: %s</p>"
                "</body></html>",
                g_sb.controller_id, (uint64_t)g_sb.beams_steered, g_sb.last_node_id
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Swarm Beam)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Dyson-Swarm: Coherent-Heliopause\r\n");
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

she_plugin_t *mod_swarm_beam_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_swarm_beam";
    p->description = "Heliopause Dyson-Swarm Optical Beam-Steering & Inter-AU HTTP Frame Scheduler";
    p->init = she_sb_init;
    p->cleanup = she_sb_cleanup;
    p->handle_subrequest_start = she_sb_subrequest_start;

    return p;
}
