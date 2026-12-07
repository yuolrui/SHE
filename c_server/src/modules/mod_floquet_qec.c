#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_floquet_qec.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_floquet_qec_state_t g_fq;
static int g_fq_initialized = 0;

static void she_fq_sanitize(const char *src, char *dst, size_t dst_sz) {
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

static void she_fq_init_defaults(void) {
    if (g_fq_initialized) return;

    memset(&g_fq, 0, sizeof(g_fq));
    snprintf(g_fq.controller_id, sizeof(g_fq.controller_id), "SHE-FLOQUET-QEC-V1");
    g_fq.rounds_stabilized = 782400ULL;
    g_fq.syndrome_traps = 2ULL;
    g_fq.last_round_id = 34001U;
    g_fq.last_threshold_bps = 9981U;
    snprintf(g_fq.last_lattice_id, sizeof(g_fq.last_lattice_id), "honeycomb-xyz-01");

    const char *ids[SHE_FLOQUET_MAX_LATTICES] = {
        "honeycomb-xyz-01", "floquet-css-02", "planck-surface-03", "heavyhex-core-04"
    };
    const uint32_t rounds[SHE_FLOQUET_MAX_LATTICES] = { 34001U, 34128U, 34256U, 34512U };
    const uint32_t thresh[SHE_FLOQUET_MAX_LATTICES] = { 9981U, 9974U, 9988U, 9969U };

    for (uint32_t i = 0; i < SHE_FLOQUET_MAX_LATTICES; i++) {
        snprintf(g_fq.lattices[i].lattice_id, sizeof(g_fq.lattices[i].lattice_id), "%s", ids[i]);
        g_fq.lattices[i].round_id = rounds[i];
        g_fq.lattices[i].threshold_bps = thresh[i];
        snprintf(g_fq.lattices[i].state, sizeof(g_fq.lattices[i].state), "FLOQUET_LOCKED");
    }

    g_fq_initialized = 1;
}

int she_floquet_qec_stabilize(const char *lattice_id, uint32_t round_id, uint32_t *out_threshold_bps) {
    she_fq_init_defaults();
    if (!lattice_id || !lattice_id[0] || strlen(lattice_id) > 31U ||
        round_id == 0U || round_id > 1000000U) {
        g_fq.syndrome_traps++;
        return -1;
    }
    if (strstr(lattice_id, "corrupt") != NULL ||
        strstr(lattice_id, "fault") != NULL ||
        strstr(lattice_id, "leak") != NULL ||
        strstr(lattice_id, "rogue") != NULL) {
        g_fq.syndrome_traps++;
        return -1;
    }

    uint32_t threshold_bps = 9940U + (round_id % 58U);

    g_fq.rounds_stabilized++;
    g_fq.last_round_id = round_id;
    g_fq.last_threshold_bps = threshold_bps;
    snprintf(g_fq.last_lattice_id, sizeof(g_fq.last_lattice_id), "%.31s", lattice_id);

    int slot = (int)(g_fq.rounds_stabilized % SHE_FLOQUET_MAX_LATTICES);
    for (int i = 0; i < SHE_FLOQUET_MAX_LATTICES; i++) {
        if (strcmp(g_fq.lattices[i].lattice_id, lattice_id) == 0) {
            slot = i;
            break;
        }
    }
    snprintf(g_fq.lattices[slot].lattice_id, sizeof(g_fq.lattices[slot].lattice_id), "%.31s", lattice_id);
    g_fq.lattices[slot].round_id = round_id;
    g_fq.lattices[slot].threshold_bps = threshold_bps;
    snprintf(g_fq.lattices[slot].state, sizeof(g_fq.lattices[slot].state), "FLOQUET_LOCKED");

    if (out_threshold_bps) *out_threshold_bps = threshold_bps;
    return 0;
}

static she_handler_t she_fq_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_fq_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_fq_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_fq_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_fq_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/floquet-qec/stabilize") == 0) {
        char lattice_id[32] = "honeycomb-xyz-01";
        uint32_t round_id = 34001U;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pl = strstr(query, "lattice=");
            if (pl) {
                char parsed[32];
                she_fq_sanitize(pl + 8, parsed, sizeof(parsed));
                if (parsed[0]) snprintf(lattice_id, sizeof(lattice_id), "%.31s", parsed);
            }
            const char *pr = strstr(query, "round=");
            if (pr) {
                unsigned long v = strtoul(pr + 6, NULL, 10);
                if (v <= 0xFFFFFFFFUL) round_id = (uint32_t)v;
            }
        }

        uint32_t threshold_bps = 0U;
        int rc = she_floquet_qec_stabilize(lattice_id, round_id, &threshold_bps);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"controller_id\": \"%s\",\n"
            "  \"lattice_id\": \"%s\",\n"
            "  \"round_id\": %u,\n"
            "  \"threshold_bps\": %u,\n"
            "  \"rounds_stabilized\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "FLOQUET_QEC_STABILIZED" : "FLOQUET_QEC_REJECTED",
            g_fq.controller_id,
            lattice_id,
            round_id,
            threshold_bps,
            (uint64_t)g_fq.rounds_stabilized
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Floquet QEC)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Floquet-QEC: Honeycomb-XYZ\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/floquet-qec-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_floquet_qec\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"controller_id\": \"%s\",\n"
                "  \"rounds_stabilized\": %" PRIu64 ",\n"
                "  \"syndrome_traps\": %" PRIu64 ",\n"
                "  \"last_round_id\": %u,\n"
                "  \"last_threshold_bps\": %u,\n"
                "  \"last_lattice_id\": \"%s\",\n"
                "  \"lattices\": [\n",
                g_fq.controller_id,
                (uint64_t)g_fq.rounds_stabilized,
                (uint64_t)g_fq.syndrome_traps,
                g_fq.last_round_id,
                g_fq.last_threshold_bps,
                g_fq.last_lattice_id
            );
            for (uint32_t i = 0; i < SHE_FLOQUET_MAX_LATTICES; i++) {
                she_floquet_lattice_t *lt = &g_fq.lattices[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"lattice_id\": \"%s\", \"round_id\": %u, \"threshold_bps\": %u, \"state\": \"%s\"}%s\n",
                    lt->lattice_id, lt->round_id, lt->threshold_bps, lt->state,
                    (i + 1U < SHE_FLOQUET_MAX_LATTICES) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Floquet Honeycomb QEC</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Floquet Honeycomb Quantum Error-Correcting Lattice Router</h1>"
                "<p>Controller: <strong>%s</strong> | Rounds: %" PRIu64 " | Threshold: %u bps</p>"
                "</body></html>",
                g_fq.controller_id, (uint64_t)g_fq.rounds_stabilized, g_fq.last_threshold_bps
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Floquet QEC)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Floquet-QEC: Honeycomb-XYZ\r\n");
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

she_plugin_t *mod_floquet_qec_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_floquet_qec";
    p->description = "Floquet Honeycomb Dynamic Quantum Error-Correcting Lattice Router";
    p->init = she_fq_init;
    p->cleanup = she_fq_cleanup;
    p->handle_subrequest_start = she_fq_subrequest_start;

    return p;
}
