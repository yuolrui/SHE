#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "modules/mod_oort_lens.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_oort_lens_state_t g_ol;
static int g_ol_initialized = 0;

static void she_ol_sanitize(const char *src, char *dst, size_t dst_sz) {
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

static int she_ol_valid_beacon(const char *beacon_id) {
    if (!beacon_id || !beacon_id[0] || strlen(beacon_id) > 31U) return 0;
    if (strstr(beacon_id, "rogue") != NULL ||
        strstr(beacon_id, "jammed") != NULL ||
        strstr(beacon_id, "untrusted") != NULL) {
        return 0;
    }
    return (strncmp(beacon_id, "sgl-", 4) == 0 ||
            strncmp(beacon_id, "oort-", 5) == 0 ||
            strncmp(beacon_id, "alpha-", 6) == 0);
}

static void she_ol_init_defaults(void) {
    if (g_ol_initialized) return;

    memset(&g_ol, 0, sizeof(g_ol));
    snprintf(g_ol.tracker_id, sizeof(g_ol.tracker_id), "SHE-OORT-GRAV-LENS-V1");
    g_ol.alignments_locked = 118240ULL;
    g_ol.doppler_rejects = 9ULL;
    g_ol.last_arcsec_offset = 42U;
    g_ol.last_snr_db = 48ULL;
    snprintf(g_ol.last_beacon_id, sizeof(g_ol.last_beacon_id), "sgl-focal-550au");

    const char *ids[SHE_OORT_MAX_BEACONS] = {
        "sgl-focal-550au", "oort-cloud-2k", "alpha-centauri-rx", "sgl-antihelion-2"
    };
    const uint32_t arcs[SHE_OORT_MAX_BEACONS] = { 42U, 110U, 28U, 420U };
    const uint64_t snrs[SHE_OORT_MAX_BEACONS] = { 48ULL, 36ULL, 48ULL, 36ULL };

    for (uint32_t i = 0; i < SHE_OORT_MAX_BEACONS; i++) {
        snprintf(g_ol.beacons[i].beacon_id, sizeof(g_ol.beacons[i].beacon_id), "%s", ids[i]);
        g_ol.beacons[i].arcsec_offset = arcs[i];
        g_ol.beacons[i].snr_db = snrs[i];
        snprintf(g_ol.beacons[i].state, sizeof(g_ol.beacons[i].state),
                 arcs[i] <= 60U ? "SGL_FOCAL_LOCK" : "OORT_DOPPLER_SYNC");
    }

    g_ol_initialized = 1;
}

int she_oort_lens_align(const char *beacon_id, uint32_t arcsec_offset, uint64_t *out_snr_db) {
    she_ol_init_defaults();
    if (!she_ol_valid_beacon(beacon_id) || arcsec_offset == 0U || arcsec_offset > 3600U) {
        g_ol.doppler_rejects++;
        return -1;
    }

    uint64_t snr_db = (arcsec_offset <= 60U) ? 48ULL : ((arcsec_offset <= 600U) ? 36ULL : 24ULL);

    g_ol.alignments_locked++;
    g_ol.last_arcsec_offset = arcsec_offset;
    g_ol.last_snr_db = snr_db;
    snprintf(g_ol.last_beacon_id, sizeof(g_ol.last_beacon_id), "%.31s", beacon_id);

    int slot = (int)(g_ol.alignments_locked % SHE_OORT_MAX_BEACONS);
    for (int i = 0; i < SHE_OORT_MAX_BEACONS; i++) {
        if (strcmp(g_ol.beacons[i].beacon_id, beacon_id) == 0) {
            slot = i;
            break;
        }
    }
    snprintf(g_ol.beacons[slot].beacon_id, sizeof(g_ol.beacons[slot].beacon_id), "%.31s", beacon_id);
    g_ol.beacons[slot].arcsec_offset = arcsec_offset;
    g_ol.beacons[slot].snr_db = snr_db;
    snprintf(g_ol.beacons[slot].state, sizeof(g_ol.beacons[slot].state),
             arcsec_offset <= 60U ? "SGL_FOCAL_LOCK" : "OORT_DOPPLER_SYNC");

    if (out_snr_db) *out_snr_db = snr_db;
    return 0;
}

static she_handler_t she_ol_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_ol_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_ol_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_ol_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_ol_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/oort-lens/align") == 0) {
        char beacon_id[32] = "sgl-focal-550au";
        uint32_t arcsec = 42U;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *pb = strstr(query, "beacon=");
            if (pb) {
                char parsed[32];
                she_ol_sanitize(pb + 7, parsed, sizeof(parsed));
                if (parsed[0]) snprintf(beacon_id, sizeof(beacon_id), "%.31s", parsed);
            }
            const char *pa = strstr(query, "arcsec=");
            if (pa) {
                unsigned long v = strtoul(pa + 7, NULL, 10);
                if (v <= 0xFFFFFFFFUL) arcsec = (uint32_t)v;
            }
        }

        uint64_t snr_db = 0ULL;
        int rc = she_oort_lens_align(beacon_id, arcsec, &snr_db);

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"tracker_id\": \"%s\",\n"
            "  \"beacon_id\": \"%s\",\n"
            "  \"arcsec_offset\": %u,\n"
            "  \"snr_db\": %" PRIu64 ",\n"
            "  \"alignments_locked\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "OORT_LENS_LOCKED" : "OORT_LENS_REJECTED",
            g_ol.tracker_id,
            beacon_id,
            arcsec,
            (uint64_t)snr_db,
            (uint64_t)g_ol.alignments_locked
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Oort Grav Lens)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Interstellar: Solar-Grav-Lens\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/oort-lens-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_oort_lens\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"tracker_id\": \"%s\",\n"
                "  \"alignments_locked\": %" PRIu64 ",\n"
                "  \"doppler_rejects\": %" PRIu64 ",\n"
                "  \"last_arcsec_offset\": %u,\n"
                "  \"last_snr_db\": %" PRIu64 ",\n"
                "  \"last_beacon_id\": \"%s\",\n"
                "  \"beacons\": [\n",
                g_ol.tracker_id,
                (uint64_t)g_ol.alignments_locked,
                (uint64_t)g_ol.doppler_rejects,
                g_ol.last_arcsec_offset,
                (uint64_t)g_ol.last_snr_db,
                g_ol.last_beacon_id
            );
            for (uint32_t i = 0; i < SHE_OORT_MAX_BEACONS; i++) {
                she_oort_beacon_t *b = &g_ol.beacons[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"beacon_id\": \"%s\", \"arcsec_offset\": %u, \"snr_db\": %" PRIu64 ", \"state\": \"%s\"}%s\n",
                    b->beacon_id, b->arcsec_offset, (uint64_t)b->snr_db, b->state,
                    (i + 1U < SHE_OORT_MAX_BEACONS) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Oort Gravitational Lens</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Interstellar Oort Gravitational-Lens Relay</h1>"
                "<p>Tracker: <strong>%s</strong> | Locked: %" PRIu64 " | Beacon: %s</p>"
                "</body></html>",
                g_ol.tracker_id, (uint64_t)g_ol.alignments_locked, g_ol.last_beacon_id
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Oort Grav Lens)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Interstellar: Solar-Grav-Lens\r\n");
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

she_plugin_t *mod_oort_lens_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_oort_lens";
    p->description = "Solar Gravitational-Lens Coherent Laser Relay Alignment & Doppler Framing";
    p->init = she_ol_init;
    p->cleanup = she_ol_cleanup;
    p->handle_subrequest_start = she_ol_subrequest_start;

    return p;
}
