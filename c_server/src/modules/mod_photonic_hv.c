#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_photonic_hv.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_photonic_hv_state_t g_phv;
static int g_phv_initialized = 0;

static void she_phv_init_defaults(void) {
    if (g_phv_initialized) return;

    memset(&g_phv, 0, sizeof(g_phv));
    snprintf(g_phv.hypervisor_id, sizeof(g_phv.hypervisor_id), "SHE-PHOTONIC-HYPERVISOR-V1");
    g_phv.total_slices = 18240ULL;
    g_phv.total_pages_sliced = 262144ULL;
    g_phv.last_tenant_id = 1U;
    g_phv.last_vfabric_id = 0xF400000100004740ULL;

    const char *modes[SHE_PHOTONIC_HV_MAX_SLICES] = {
        "CXL-CPO-SRIOV-0",
        "CXL-CPO-SRIOV-1",
        "NVLINK-PHOTONIC-2",
        "OISL-TENANT-RING-3"
    };
    const uint32_t lats[SHE_PHOTONIC_HV_MAX_SLICES] = { 112U, 124U, 138U, 152U };

    for (uint32_t i = 0; i < SHE_PHOTONIC_HV_MAX_SLICES; i++) {
        g_phv.slices[i].slice_idx = i;
        g_phv.slices[i].tenant_id = i + 1U;
        snprintf(g_phv.slices[i].isolation_mode, sizeof(g_phv.slices[i].isolation_mode), "%s", modes[i]);
        g_phv.slices[i].pages_allocated = 65536ULL;
        g_phv.slices[i].latency_ns = lats[i];
        g_phv.slices[i].vfabric_id = 0xF400000000000000ULL |
                                     ((uint64_t)(i + 1U) << 32) |
                                     (uint64_t)(0x4740U + i);
    }

    g_phv_initialized = 1;
}

int she_photonic_hv_slice(uint32_t tenant_id, uint64_t pages, uint64_t *out_vfabric_id) {
    she_phv_init_defaults();
    if (tenant_id == 0U || tenant_id > 64U || pages == 0ULL || pages > 1048576ULL) {
        return -1;
    }

    g_phv.total_slices++;
    g_phv.total_pages_sliced += pages;
    g_phv.last_tenant_id = tenant_id;

    uint64_t vfid = 0xF400000000000000ULL |
                    ((uint64_t)tenant_id << 32) |
                    (g_phv.total_slices & 0xFFFFFFFFULL);
    g_phv.last_vfabric_id = vfid;

    uint32_t slot = (tenant_id - 1U) % SHE_PHOTONIC_HV_MAX_SLICES;
    g_phv.slices[slot].tenant_id = tenant_id;
    g_phv.slices[slot].pages_allocated += pages;
    g_phv.slices[slot].latency_ns = 110U + (slot * 12U);
    g_phv.slices[slot].vfabric_id = vfid;

    if (out_vfabric_id) *out_vfabric_id = vfid;
    return 0;
}

static she_handler_t she_phv_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_phv_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_phv_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_phv_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_phv_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/photonic-hv/slice") == 0) {
        uint32_t tenant_id = 1U;
        uint64_t pages = 4096ULL;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pt = strstr(query, "tenant=");
            if (pt) {
                unsigned long v = strtoul(pt + 7, NULL, 10);
                if (v <= 0xFFFFFFFFUL) tenant_id = (uint32_t)v;
            }
            const char *pp = strstr(query, "pages=");
            if (pp) {
                pages = (uint64_t)strtoull(pp + 6, NULL, 10);
            }
        }

        uint64_t vfid = 0ULL;
        int rc = she_photonic_hv_slice(tenant_id, pages, &vfid);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"hypervisor_id\": \"%s\",\n"
            "  \"tenant_id\": %u,\n"
            "  \"pages_sliced\": %" PRIu64 ",\n"
            "  \"vfabric_id\": \"0x%016" PRIx64 "\",\n"
            "  \"total_slices\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "PHOTONIC_HV_SLICED" : "PHOTONIC_HV_REJECTED",
            g_phv.hypervisor_id,
            tenant_id,
            (uint64_t)pages,
            rc == 0 ? (uint64_t)vfid : (uint64_t)0,
            (uint64_t)g_phv.total_slices
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Photonic HV)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Photonic-HV: Bare-Metal-Slice\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/photonic-hv-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_photonic_hv\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"hypervisor_id\": \"%s\",\n"
                "  \"total_slices\": %" PRIu64 ",\n"
                "  \"total_pages_sliced\": %" PRIu64 ",\n"
                "  \"last_tenant_id\": %u,\n"
                "  \"last_vfabric_id\": \"0x%016" PRIx64 "\",\n"
                "  \"slices\": [\n",
                g_phv.hypervisor_id,
                (uint64_t)g_phv.total_slices,
                (uint64_t)g_phv.total_pages_sliced,
                g_phv.last_tenant_id,
                (uint64_t)g_phv.last_vfabric_id
            );
            for (uint32_t i = 0; i < SHE_PHOTONIC_HV_MAX_SLICES; i++) {
                she_photonic_hv_slice_t *sl = &g_phv.slices[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"slice_idx\": %u, \"tenant_id\": %u, \"isolation_mode\": \"%s\", \"pages_allocated\": %" PRIu64 ", \"latency_ns\": %u, \"vfabric_id\": \"0x%016" PRIx64 "\"}%s\n",
                    sl->slice_idx, sl->tenant_id, sl->isolation_mode,
                    (uint64_t)sl->pages_allocated, sl->latency_ns, (uint64_t)sl->vfabric_id,
                    (i + 1U < SHE_PHOTONIC_HV_MAX_SLICES) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Photonic Hypervisor</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Photonic Bare-Metal Hypervisor</h1>"
                "<p>Hypervisor: <strong>%s</strong> | Slices: %" PRIu64 " | Last VFabric: 0x%016" PRIx64 "</p>"
                "</body></html>",
                g_phv.hypervisor_id, (uint64_t)g_phv.total_slices, (uint64_t)g_phv.last_vfabric_id
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Photonic HV)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Photonic-HV: Bare-Metal-Slice\r\n");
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

she_plugin_t *mod_photonic_hv_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_photonic_hv";
    p->description = "Photonic Bare-Metal Hypervisor Slicing Zero-Copy CXL/CPO Queues per Tenant";
    p->init = she_phv_init;
    p->cleanup = she_phv_cleanup;
    p->handle_subrequest_start = she_phv_subrequest_start;

    return p;
}
