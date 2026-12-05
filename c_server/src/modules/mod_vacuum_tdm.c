#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_vacuum_tdm.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_vacuum_tdm_state_t g_vtdm;
static int g_vtdm_initialized = 0;

static void she_vtdm_init_defaults(void) {
    if (g_vtdm_initialized) return;

    memset(&g_vtdm, 0, sizeof(g_vtdm));
    snprintf(g_vtdm.arbiter_id, sizeof(g_vtdm.arbiter_id), "SHE-VACUUM-TDM-ARBITER-V1");
    g_vtdm.slots_allocated = 918200ULL;
    g_vtdm.decoherence_rejects = 2ULL;
    g_vtdm.last_channel_id = 1U;
    g_vtdm.last_squeeze_db = 15U;
    g_vtdm.last_slots_hz = 15000000000000ULL;

    const uint32_t sqs[SHE_VACUUM_MAX_CHANNELS] = { 15U, 18U, 12U, 9U };
    for (uint32_t i = 0; i < SHE_VACUUM_MAX_CHANNELS; i++) {
        g_vtdm.channels[i].channel_id = i + 1U;
        g_vtdm.channels[i].squeeze_db = sqs[i];
        g_vtdm.channels[i].slots_hz = (uint64_t)sqs[i] * 1000000000000ULL;
        snprintf(g_vtdm.channels[i].state, sizeof(g_vtdm.channels[i].state),
                 sqs[i] >= 12U ? "SHOT_NOISE_SQUEEZED" : "VACUUM_GUARD");
    }

    g_vtdm_initialized = 1;
}

int she_vacuum_tdm_allocate(uint32_t channel_id, uint32_t squeeze_db, uint64_t *out_slots_hz) {
    she_vtdm_init_defaults();
    if (channel_id == 0U || channel_id > 32U || squeeze_db < 3U || squeeze_db > 20U) {
        g_vtdm.decoherence_rejects++;
        return -1;
    }

    uint64_t slots_hz = (uint64_t)squeeze_db * 1000000000000ULL;

    g_vtdm.slots_allocated++;
    g_vtdm.last_channel_id = channel_id;
    g_vtdm.last_squeeze_db = squeeze_db;
    g_vtdm.last_slots_hz = slots_hz;

    int slot = (int)((channel_id - 1U) % SHE_VACUUM_MAX_CHANNELS);
    g_vtdm.channels[slot].channel_id = channel_id;
    g_vtdm.channels[slot].squeeze_db = squeeze_db;
    g_vtdm.channels[slot].slots_hz = slots_hz;
    snprintf(g_vtdm.channels[slot].state, sizeof(g_vtdm.channels[slot].state),
             squeeze_db >= 12U ? "SHOT_NOISE_SQUEEZED" : "VACUUM_GUARD");

    if (out_slots_hz) *out_slots_hz = slots_hz;
    return 0;
}

static she_handler_t she_vtdm_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_vtdm_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_vtdm_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_vtdm_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_vtdm_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/vacuum-tdm/allocate") == 0) {
        uint32_t channel_id = 1U;
        uint32_t squeeze_db = 15U;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pc = strstr(query, "channel=");
            if (pc) {
                unsigned long v = strtoul(pc + 8, NULL, 10);
                if (v <= 0xFFFFFFFFUL) channel_id = (uint32_t)v;
            }
            const char *ps = strstr(query, "squeeze=");
            if (ps) {
                unsigned long v = strtoul(ps + 8, NULL, 10);
                if (v <= 0xFFFFFFFFUL) squeeze_db = (uint32_t)v;
            }
        }

        uint64_t slots_hz = 0ULL;
        int rc = she_vacuum_tdm_allocate(channel_id, squeeze_db, &slots_hz);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"arbiter_id\": \"%s\",\n"
            "  \"channel_id\": %u,\n"
            "  \"squeeze_db\": %u,\n"
            "  \"slots_hz\": %" PRIu64 ",\n"
            "  \"slots_allocated\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "VACUUM_TDM_LOCKED" : "VACUUM_TDM_REJECTED",
            g_vtdm.arbiter_id,
            channel_id,
            squeeze_db,
            (uint64_t)slots_hz,
            (uint64_t)g_vtdm.slots_allocated
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Vacuum TDM)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Attosecond-TDM: Vacuum-Squeezed\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/vacuum-tdm-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_vacuum_tdm\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"arbiter_id\": \"%s\",\n"
                "  \"slots_allocated\": %" PRIu64 ",\n"
                "  \"decoherence_rejects\": %" PRIu64 ",\n"
                "  \"last_channel_id\": %u,\n"
                "  \"last_squeeze_db\": %u,\n"
                "  \"last_slots_hz\": %" PRIu64 ",\n"
                "  \"channels\": [\n",
                g_vtdm.arbiter_id,
                (uint64_t)g_vtdm.slots_allocated,
                (uint64_t)g_vtdm.decoherence_rejects,
                g_vtdm.last_channel_id,
                g_vtdm.last_squeeze_db,
                (uint64_t)g_vtdm.last_slots_hz
            );
            for (uint32_t i = 0; i < SHE_VACUUM_MAX_CHANNELS; i++) {
                she_vacuum_channel_t *ch = &g_vtdm.channels[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"channel_id\": %u, \"squeeze_db\": %u, \"slots_hz\": %" PRIu64 ", \"state\": \"%s\"}%s\n",
                    ch->channel_id, ch->squeeze_db, (uint64_t)ch->slots_hz, ch->state,
                    (i + 1U < SHE_VACUUM_MAX_CHANNELS) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Vacuum-Squeezed Optical TDM</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Vacuum-Squeezed Attosecond Optical TDM Arbiter</h1>"
                "<p>Arbiter: <strong>%s</strong> | Allocated: %" PRIu64 " | Channel#%u (%u dB)</p>"
                "</body></html>",
                g_vtdm.arbiter_id, (uint64_t)g_vtdm.slots_allocated, g_vtdm.last_channel_id, g_vtdm.last_squeeze_db
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Vacuum TDM)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Attosecond-TDM: Vacuum-Squeezed\r\n");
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

she_plugin_t *mod_vacuum_tdm_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_vacuum_tdm";
    p->description = "Vacuum-Squeezed Quantum-Noise-Limited Attosecond Optical TDM Arbiter";
    p->init = she_vtdm_init;
    p->cleanup = she_vtdm_cleanup;
    p->handle_subrequest_start = she_vtdm_subrequest_start;

    return p;
}
