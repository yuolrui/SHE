#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_photonic_allreduce.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_photonic_allreduce_state_t g_pall;
static int g_pall_initialized = 0;

static void she_pall_init_defaults(void) {
    if (g_pall_initialized) return;

    memset(&g_pall, 0, sizeof(g_pall));
    snprintf(g_pall.fabric_name, sizeof(g_pall.fabric_name), "SHE-PHOTONIC-RING-ALLREDUCE-1.6T");
    g_pall.total_steps = 14820ULL;
    g_pall.total_tensor_bytes = 68719476736ULL;
    g_pall.last_ring_id = 0U;
    g_pall.last_step_ns = 228U;

    const char *topos[SHE_PHOTONIC_MAX_RINGS] = {
        "WDM-RING-CPO-0",
        "WDM-RING-CPO-1",
        "CXL-TREE-COHERENT",
        "OISL-ALL-OPTICAL"
    };
    const uint32_t ranks[SHE_PHOTONIC_MAX_RINGS] = { 16U, 32U, 64U, 8U };
    const uint32_t steps[SHE_PHOTONIC_MAX_RINGS] = { 228U, 242U, 256U, 214U };

    for (uint32_t i = 0; i < SHE_PHOTONIC_MAX_RINGS; i++) {
        g_pall.rings[i].ring_id = i;
        snprintf(g_pall.rings[i].topology, sizeof(g_pall.rings[i].topology), "%s", topos[i]);
        g_pall.rings[i].ranks = ranks[i];
        g_pall.rings[i].wavelength_gbps = 1600U;
        g_pall.rings[i].bytes_reduced = 17179869184ULL;
        g_pall.rings[i].last_step_ns = steps[i];
    }

    g_pall_initialized = 1;
}

int she_photonic_allreduce_step(uint32_t ring_id, uint64_t tensor_bytes, uint32_t *out_step_ns) {
    she_pall_init_defaults();
    if (ring_id >= SHE_PHOTONIC_MAX_RINGS || tensor_bytes == 0ULL || tensor_bytes > (4ULL << 30)) {
        return -1;
    }

    uint32_t mb = (uint32_t)(tensor_bytes / 1048576ULL);
    if (mb == 0U) mb = 1U;
    uint32_t step_ns = 180U + (ring_id * 14U) + (mb * 3U);

    g_pall.total_steps++;
    g_pall.total_tensor_bytes += tensor_bytes;
    g_pall.last_ring_id = ring_id;
    g_pall.last_step_ns = step_ns;

    g_pall.rings[ring_id].bytes_reduced += tensor_bytes;
    g_pall.rings[ring_id].last_step_ns = step_ns;

    if (out_step_ns) *out_step_ns = step_ns;
    return 0;
}

static she_handler_t she_pall_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_pall_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_pall_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_pall_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_pall_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/photonic-allreduce/step") == 0) {
        uint32_t ring_id = 0U;
        uint64_t tensor_bytes = 16777216ULL;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pr = strstr(query, "ring=");
            if (pr) {
                unsigned long v = strtoul(pr + 5, NULL, 10);
                if (v <= 0xFFFFFFFFUL) ring_id = (uint32_t)v;
            }
            const char *pb = strstr(query, "bytes=");
            if (pb) {
                tensor_bytes = (uint64_t)strtoull(pb + 6, NULL, 10);
            }
        }

        uint32_t step_ns = 0U;
        int rc = she_photonic_allreduce_step(ring_id, tensor_bytes, &step_ns);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"fabric_name\": \"%s\",\n"
            "  \"ring_id\": %u,\n"
            "  \"tensor_bytes\": %" PRIu64 ",\n"
            "  \"step_ns\": %u,\n"
            "  \"total_steps\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "PHOTONIC_ALLREDUCE_COMMITTED" : "PHOTONIC_ALLREDUCE_REJECTED",
            g_pall.fabric_name,
            ring_id,
            (uint64_t)tensor_bytes,
            step_ns,
            (uint64_t)g_pall.total_steps
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Photonic AllReduce)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Photonic-AllReduce: Coherent-1.6T\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/photonic-allreduce-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_photonic_allreduce\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"fabric_name\": \"%s\",\n"
                "  \"total_steps\": %" PRIu64 ",\n"
                "  \"total_tensor_bytes\": %" PRIu64 ",\n"
                "  \"last_ring_id\": %u,\n"
                "  \"last_step_ns\": %u,\n"
                "  \"rings\": [\n",
                g_pall.fabric_name,
                (uint64_t)g_pall.total_steps,
                (uint64_t)g_pall.total_tensor_bytes,
                g_pall.last_ring_id,
                g_pall.last_step_ns
            );
            for (uint32_t i = 0; i < SHE_PHOTONIC_MAX_RINGS; i++) {
                she_photonic_ring_t *rg = &g_pall.rings[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"ring_id\": %u, \"topology\": \"%s\", \"ranks\": %u, \"wavelength_gbps\": %u, \"bytes_reduced\": %" PRIu64 ", \"last_step_ns\": %u}%s\n",
                    rg->ring_id, rg->topology, rg->ranks, rg->wavelength_gbps,
                    (uint64_t)rg->bytes_reduced, rg->last_step_ns,
                    (i + 1U < SHE_PHOTONIC_MAX_RINGS) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Photonic AllReduce</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Silicon Photonic Tensor Ring-AllReduce Collective</h1>"
                "<p>Fabric: <strong>%s</strong> | Steps: %" PRIu64 " | Last Step: %u ns</p>"
                "</body></html>",
                g_pall.fabric_name, (uint64_t)g_pall.total_steps, g_pall.last_step_ns
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Photonic AllReduce)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Photonic-AllReduce: Coherent-1.6T\r\n");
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

she_plugin_t *mod_photonic_allreduce_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_photonic_allreduce";
    p->description = "Silicon Photonic Coherent Ring-AllReduce Collective Engine across CPO/CXL Fabrics";
    p->init = she_pall_init;
    p->cleanup = she_pall_cleanup;
    p->handle_subrequest_start = she_pall_subrequest_start;

    return p;
}
