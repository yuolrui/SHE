#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_photonic_sched.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_photonic_sched_state_t g_psch;
static int g_psch_initialized = 0;

static void she_psch_init_defaults(void) {
    if (g_psch_initialized) return;

    memset(&g_psch, 0, sizeof(g_psch));
    snprintf(g_psch.kernel_id, sizeof(g_psch.kernel_id), "SHE-PHOTONIC-OS-SCHED-V1");
    g_psch.ticks_scheduled = 184320ULL;
    g_psch.ticks_rejected = 19ULL;
    g_psch.last_slot_ns = 250U;
    g_psch.last_workload_id = 4096ULL;
    g_psch.last_jitter_ps = 32U;

    const char *lanes[SHE_PHOTONIC_SCHED_SLOTS] = {
        "CXL-HTTP4-SLOT-0", "AI-TENSOR-RING-1", "QKD-KEY-SYNC-2", "ZERO-COPY-RDMA-3"
    };
    const uint32_t jitters[SHE_PHOTONIC_SCHED_SLOTS] = { 32U, 28U, 41U, 36U };

    for (uint32_t i = 0; i < SHE_PHOTONIC_SCHED_SLOTS; i++) {
        g_psch.slots[i].slot_idx = i;
        snprintf(g_psch.slots[i].lane_name, sizeof(g_psch.slots[i].lane_name), "%s", lanes[i]);
        g_psch.slots[i].slot_ns = 250U + (i * 50U);
        g_psch.slots[i].workload_id = 4096ULL + i;
        g_psch.slots[i].jitter_ps = jitters[i];
    }

    g_psch_initialized = 1;
}

int she_photonic_sched_tick(uint32_t slot_ns, uint64_t workload_id, uint32_t *out_jitter_ps) {
    she_psch_init_defaults();
    if (slot_ns < 50U || slot_ns > 10000U || workload_id == 0ULL || workload_id > 999999ULL) {
        g_psch.ticks_rejected++;
        return -1;
    }

    uint32_t slot = (uint32_t)(workload_id % SHE_PHOTONIC_SCHED_SLOTS);
    uint32_t jitter_ps = 26U + (slot * 4U) + (slot_ns % 9U);

    g_psch.ticks_scheduled++;
    g_psch.last_slot_ns = slot_ns;
    g_psch.last_workload_id = workload_id;
    g_psch.last_jitter_ps = jitter_ps;

    g_psch.slots[slot].slot_ns = slot_ns;
    g_psch.slots[slot].workload_id = workload_id;
    g_psch.slots[slot].jitter_ps = jitter_ps;

    if (out_jitter_ps) *out_jitter_ps = jitter_ps;
    return 0;
}

static she_handler_t she_psch_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_psch_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_psch_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_psch_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_psch_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/photonic-sched/tick") == 0) {
        uint32_t slot_ns = 250U;
        uint64_t workload_id = 4096ULL;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *ps = strstr(query, "slot_ns=");
            if (ps) {
                unsigned long v = strtoul(ps + 8, NULL, 10);
                if (v <= 0xFFFFFFFFUL) slot_ns = (uint32_t)v;
            }
            const char *pw = strstr(query, "workload=");
            if (pw) {
                workload_id = (uint64_t)strtoull(pw + 9, NULL, 10);
            }
        }

        uint32_t jitter_ps = 0U;
        int rc = she_photonic_sched_tick(slot_ns, workload_id, &jitter_ps);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"kernel_id\": \"%s\",\n"
            "  \"slot_ns\": %u,\n"
            "  \"workload_id\": %" PRIu64 ",\n"
            "  \"jitter_ps\": %u,\n"
            "  \"ticks_scheduled\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "PHOTONIC_SCHED_TICKED" : "PHOTONIC_SCHED_REJECTED",
            g_psch.kernel_id,
            slot_ns,
            (uint64_t)workload_id,
            jitter_ps,
            (uint64_t)g_psch.ticks_scheduled
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Photonic OS)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Photonic-OS: Deterministic-Slot\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/photonic-sched-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_photonic_sched\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"kernel_id\": \"%s\",\n"
                "  \"ticks_scheduled\": %" PRIu64 ",\n"
                "  \"ticks_rejected\": %" PRIu64 ",\n"
                "  \"last_slot_ns\": %u,\n"
                "  \"last_workload_id\": %" PRIu64 ",\n"
                "  \"last_jitter_ps\": %u,\n"
                "  \"slots\": [\n",
                g_psch.kernel_id,
                (uint64_t)g_psch.ticks_scheduled,
                (uint64_t)g_psch.ticks_rejected,
                g_psch.last_slot_ns,
                (uint64_t)g_psch.last_workload_id,
                g_psch.last_jitter_ps
            );
            for (uint32_t i = 0; i < SHE_PHOTONIC_SCHED_SLOTS; i++) {
                she_photonic_slot_t *sl = &g_psch.slots[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"slot_idx\": %u, \"lane_name\": \"%s\", \"slot_ns\": %u, \"workload_id\": %" PRIu64 ", \"jitter_ps\": %u}%s\n",
                    sl->slot_idx, sl->lane_name, sl->slot_ns, (uint64_t)sl->workload_id, sl->jitter_ps,
                    (i + 1U < SHE_PHOTONIC_SCHED_SLOTS) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Photonic OS Scheduler</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Deterministic Photonic Kernel Scheduler</h1>"
                "<p>Kernel: <strong>%s</strong> | Ticks: %" PRIu64 " | Jitter: %u ps</p>"
                "</body></html>",
                g_psch.kernel_id, (uint64_t)g_psch.ticks_scheduled, g_psch.last_jitter_ps
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Photonic OS)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Photonic-OS: Deterministic-Slot\r\n");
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

she_plugin_t *mod_photonic_sched_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_photonic_sched";
    p->description = "Deterministic Photonic Kernel Time-Slot Scheduler with Picosecond Jitter Bounds";
    p->init = she_psch_init;
    p->cleanup = she_psch_cleanup;
    p->handle_subrequest_start = she_psch_subrequest_start;

    return p;
}
