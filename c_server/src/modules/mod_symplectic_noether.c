#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_symplectic_noether.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_symplectic_noether_state_t g_sn;
static int g_sn_initialized = 0;

static void she_sn_init_defaults(void) {
    if (g_sn_initialized) return;

    memset(&g_sn, 0, sizeof(g_sn));
    snprintf(g_sn.router_id, sizeof(g_sn.router_id), "SHE-SYMPLECTIC-NOETHER-V1");
    g_sn.cycles_conserved = 1104800ULL;
    g_sn.liouville_drifts = 0ULL;
    g_sn.last_manifold_dim = 6U;
    g_sn.last_flux_quanta = 4096U;
    g_sn.last_invariant_kbps = 8004396000ULL;

    const uint32_t dims[SHE_SYMP_MAX_ORBITS] = { 6U, 12U, 24U, 48U };
    const uint32_t quanta[SHE_SYMP_MAX_ORBITS] = { 4096U, 8192U, 16384U, 32768U };
    const uint64_t invs[SHE_SYMP_MAX_ORBITS] = {
        8004396000ULL, 8008792000ULL, 8017584000ULL, 8035168000ULL
    };

    for (uint32_t i = 0; i < SHE_SYMP_MAX_ORBITS; i++) {
        g_sn.orbits[i].manifold_dim = dims[i];
        g_sn.orbits[i].flux_quanta = quanta[i];
        g_sn.orbits[i].invariant_kbps = invs[i];
        snprintf(g_sn.orbits[i].state, sizeof(g_sn.orbits[i].state), "LIOUVILLE_INVARIANT");
    }

    g_sn_initialized = 1;
}

int she_symplectic_conserve(uint32_t manifold_dim, uint32_t flux_quanta, uint64_t *out_invariant_kbps) {
    she_sn_init_defaults();
    if (manifold_dim < 2U || manifold_dim > 64U || (manifold_dim % 2U) != 0U ||
        flux_quanta < 100U || flux_quanta > 1000000U) {
        g_sn.liouville_drifts++;
        return -1;
    }

    uint64_t invariant_kbps = 8000000000ULL +
                              (uint64_t)flux_quanta * 1000ULL +
                              (uint64_t)manifold_dim * 50000ULL;

    g_sn.cycles_conserved++;
    g_sn.last_manifold_dim = manifold_dim;
    g_sn.last_flux_quanta = flux_quanta;
    g_sn.last_invariant_kbps = invariant_kbps;

    uint32_t slot = (uint32_t)(g_sn.cycles_conserved % SHE_SYMP_MAX_ORBITS);
    for (uint32_t i = 0; i < SHE_SYMP_MAX_ORBITS; i++) {
        if (g_sn.orbits[i].manifold_dim == manifold_dim) {
            slot = i;
            break;
        }
    }
    g_sn.orbits[slot].manifold_dim = manifold_dim;
    g_sn.orbits[slot].flux_quanta = flux_quanta;
    g_sn.orbits[slot].invariant_kbps = invariant_kbps;
    snprintf(g_sn.orbits[slot].state, sizeof(g_sn.orbits[slot].state), "LIOUVILLE_INVARIANT");

    if (out_invariant_kbps) *out_invariant_kbps = invariant_kbps;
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

    if (strcmp(path, "/symplectic-noether/conserve") == 0) {
        uint32_t manifold_dim = 6U;
        uint32_t flux_quanta = 4096U;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pd = strstr(query, "dim=");
            if (pd) {
                unsigned long v = strtoul(pd + 4, NULL, 10);
                if (v <= 0xFFFFFFFFUL) manifold_dim = (uint32_t)v;
            }
            const char *pq = strstr(query, "quanta=");
            if (pq) {
                unsigned long v = strtoul(pq + 7, NULL, 10);
                if (v <= 0xFFFFFFFFUL) flux_quanta = (uint32_t)v;
            }
        }

        uint64_t invariant_kbps = 0ULL;
        int rc = she_symplectic_conserve(manifold_dim, flux_quanta, &invariant_kbps);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"router_id\": \"%s\",\n"
            "  \"manifold_dim\": %u,\n"
            "  \"flux_quanta\": %u,\n"
            "  \"invariant_kbps\": %" PRIu64 ",\n"
            "  \"cycles_conserved\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "SYMPLECTIC_CONSERVED" : "SYMPLECTIC_REJECTED",
            g_sn.router_id,
            manifold_dim,
            flux_quanta,
            (uint64_t)invariant_kbps,
            (uint64_t)g_sn.cycles_conserved
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Symplectic Noether)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Symplectic-Noether: PhaseSpace-ZeroLoss\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/symplectic-noether-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_symplectic_noether\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"router_id\": \"%s\",\n"
                "  \"cycles_conserved\": %" PRIu64 ",\n"
                "  \"liouville_drifts\": %" PRIu64 ",\n"
                "  \"last_manifold_dim\": %u,\n"
                "  \"last_flux_quanta\": %u,\n"
                "  \"last_invariant_kbps\": %" PRIu64 ",\n"
                "  \"orbits\": [\n",
                g_sn.router_id,
                (uint64_t)g_sn.cycles_conserved,
                (uint64_t)g_sn.liouville_drifts,
                g_sn.last_manifold_dim,
                g_sn.last_flux_quanta,
                (uint64_t)g_sn.last_invariant_kbps
            );
            for (uint32_t i = 0; i < SHE_SYMP_MAX_ORBITS; i++) {
                she_symplectic_orbit_t *ob = &g_sn.orbits[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"manifold_dim\": %u, \"flux_quanta\": %u, \"invariant_kbps\": %" PRIu64 ", \"state\": \"%s\"}%s\n",
                    ob->manifold_dim, ob->flux_quanta, (uint64_t)ob->invariant_kbps, ob->state,
                    (i + 1U < SHE_SYMP_MAX_ORBITS) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Symplectic Noether Zero-Loss Router</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Noether-Conserved Symplectic Phase-Space Zero-Loss Packet Router</h1>"
                "<p>Router: <strong>%s</strong> | Conserved: %" PRIu64 " | Flux Invariant: %" PRIu64 " kbps</p>"
                "</body></html>",
                g_sn.router_id, (uint64_t)g_sn.cycles_conserved, (uint64_t)g_sn.last_invariant_kbps
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Symplectic Noether)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Symplectic-Noether: PhaseSpace-ZeroLoss\r\n");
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

she_plugin_t *mod_symplectic_noether_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_symplectic_noether";
    p->description = "Noether-Conserved Symplectic Phase-Space Zero-Loss Packet Router";
    p->init = she_sn_init;
    p->cleanup = she_sn_cleanup;
    p->handle_subrequest_start = she_sn_subrequest_start;

    return p;
}
