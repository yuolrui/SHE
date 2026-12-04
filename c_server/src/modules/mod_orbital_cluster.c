#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_orbital_cluster.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_orbital_cluster_state_t g_oc;
static int g_oc_initialized = 0;

static void she_oc_sanitize(const char *src, char *dst, size_t dst_sz) {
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

static int she_oc_valid_cluster(const char *cid) {
    if (!cid || !cid[0] || strlen(cid) > 31U) return 0;
    if (strstr(cid, "rogue") != NULL ||
        strstr(cid, "jammed") != NULL ||
        strstr(cid, "untrusted") != NULL) {
        return 0;
    }
    return (strncmp(cid, "sun-sync-", 9) == 0 ||
            strncmp(cid, "leo-", 4) == 0 ||
            strncmp(cid, "meo-", 4) == 0 ||
            strncmp(cid, "l1-", 3) == 0);
}

static void she_oc_init_defaults(void) {
    if (g_oc_initialized) return;

    memset(&g_oc, 0, sizeof(g_oc));
    snprintf(g_oc.controller_id, sizeof(g_oc.controller_id), "SHE-ORBITAL-AI-CLUSTER-V1");
    g_oc.syncs_completed = 61420ULL;
    g_oc.syncs_rejected = 12ULL;
    g_oc.last_step_id = 8192ULL;
    g_oc.last_goodput_gbps = 9240U;
    snprintf(g_oc.last_cluster_id, sizeof(g_oc.last_cluster_id), "sun-sync-ai-01");

    const char *cids[SHE_ORBITAL_CLUSTER_MAX] = {
        "sun-sync-ai-01", "leo-train-02", "l1-halo-ai-03", "meo-grad-04"
    };
    const uint32_t solars[SHE_ORBITAL_CLUSTER_MAX] = { 4200U, 3100U, 2850U, 2400U };
    const uint32_t gbps[SHE_ORBITAL_CLUSTER_MAX] = { 9240U, 8680U, 7920U, 7150U };

    for (uint32_t i = 0; i < SHE_ORBITAL_CLUSTER_MAX; i++) {
        snprintf(g_oc.clusters[i].cluster_id, sizeof(g_oc.clusters[i].cluster_id), "%s", cids[i]);
        g_oc.clusters[i].step_id = 8192ULL + i;
        g_oc.clusters[i].solar_kw = solars[i];
        g_oc.clusters[i].goodput_gbps = gbps[i];
        snprintf(g_oc.clusters[i].state, sizeof(g_oc.clusters[i].state), "SOLAR_OPTICAL_SYNC");
    }

    g_oc_initialized = 1;
}

int she_orbital_cluster_sync(const char *cluster_id, uint64_t step_id, uint32_t *out_goodput_gbps) {
    she_oc_init_defaults();
    if (!she_oc_valid_cluster(cluster_id) || step_id == 0ULL) {
        g_oc.syncs_rejected++;
        return -1;
    }

    uint32_t goodput = (strncmp(cluster_id, "sun-sync-", 9) == 0) ? 9320U : 8460U;

    g_oc.syncs_completed++;
    g_oc.last_step_id = step_id;
    g_oc.last_goodput_gbps = goodput;
    snprintf(g_oc.last_cluster_id, sizeof(g_oc.last_cluster_id), "%.31s", cluster_id);

    int slot = (int)(g_oc.syncs_completed % SHE_ORBITAL_CLUSTER_MAX);
    for (int i = 0; i < SHE_ORBITAL_CLUSTER_MAX; i++) {
        if (strcmp(g_oc.clusters[i].cluster_id, cluster_id) == 0) {
            slot = i;
            break;
        }
    }
    snprintf(g_oc.clusters[slot].cluster_id, sizeof(g_oc.clusters[slot].cluster_id), "%.31s", cluster_id);
    g_oc.clusters[slot].step_id = step_id;
    g_oc.clusters[slot].goodput_gbps = goodput;
    snprintf(g_oc.clusters[slot].state, sizeof(g_oc.clusters[slot].state), "SOLAR_OPTICAL_SYNC");

    if (out_goodput_gbps) *out_goodput_gbps = goodput;
    return 0;
}

static she_handler_t she_oc_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_oc_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_oc_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_oc_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_oc_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/orbital-cluster/sync") == 0) {
        char cid[32] = "sun-sync-ai-01";
        uint64_t step_id = 8192ULL;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pc = strstr(query, "cluster=");
            if (pc) {
                char parsed[32];
                she_oc_sanitize(pc + 8, parsed, sizeof(parsed));
                if (parsed[0]) snprintf(cid, sizeof(cid), "%.31s", parsed);
            }
            const char *ps = strstr(query, "step=");
            if (ps) {
                step_id = (uint64_t)strtoull(ps + 5, NULL, 10);
            }
        }

        uint32_t goodput = 0U;
        int rc = she_orbital_cluster_sync(cid, step_id, &goodput);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"controller_id\": \"%s\",\n"
            "  \"cluster_id\": \"%s\",\n"
            "  \"step_id\": %" PRIu64 ",\n"
            "  \"goodput_gbps\": %u,\n"
            "  \"syncs_completed\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "ORBITAL_CLUSTER_SYNCED" : "ORBITAL_CLUSTER_REJECTED",
            g_oc.controller_id,
            cid,
            (uint64_t)step_id,
            goodput,
            (uint64_t)g_oc.syncs_completed
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Orbital AI Cluster)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Orbital-AI: 10Tbps-Laser-Sync\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/orbital-cluster-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_orbital_cluster\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"controller_id\": \"%s\",\n"
                "  \"syncs_completed\": %" PRIu64 ",\n"
                "  \"syncs_rejected\": %" PRIu64 ",\n"
                "  \"last_step_id\": %" PRIu64 ",\n"
                "  \"last_goodput_gbps\": %u,\n"
                "  \"last_cluster_id\": \"%s\",\n"
                "  \"clusters\": [\n",
                g_oc.controller_id,
                (uint64_t)g_oc.syncs_completed,
                (uint64_t)g_oc.syncs_rejected,
                (uint64_t)g_oc.last_step_id,
                g_oc.last_goodput_gbps,
                g_oc.last_cluster_id
            );
            for (uint32_t i = 0; i < SHE_ORBITAL_CLUSTER_MAX; i++) {
                she_orbital_cluster_node_t *nd = &g_oc.clusters[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"cluster_id\": \"%s\", \"step_id\": %" PRIu64 ", \"solar_kw\": %u, \"goodput_gbps\": %u, \"state\": \"%s\"}%s\n",
                    nd->cluster_id, (uint64_t)nd->step_id, nd->solar_kw, nd->goodput_gbps, nd->state,
                    (i + 1U < SHE_ORBITAL_CLUSTER_MAX) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Orbital AI Cluster</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Autonomous Orbital Optical AI Cluster</h1>"
                "<p>Controller: <strong>%s</strong> | Syncs: %" PRIu64 " | Goodput: %u Gbps</p>"
                "</body></html>",
                g_oc.controller_id, (uint64_t)g_oc.syncs_completed, g_oc.last_goodput_gbps
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Orbital AI Cluster)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Orbital-AI: 10Tbps-Laser-Sync\r\n");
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

she_plugin_t *mod_orbital_cluster_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_orbital_cluster";
    p->description = "Autonomous Solar Orbital Optical AI Training Cluster Consensus & Checkpoint Router";
    p->init = she_oc_init;
    p->cleanup = she_oc_cleanup;
    p->handle_subrequest_start = she_oc_subrequest_start;

    return p;
}
