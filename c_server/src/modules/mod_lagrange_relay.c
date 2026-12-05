#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <openssl/evp.h>
#include "modules/mod_lagrange_relay.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_lagrange_relay_state_t g_lr;
static int g_lr_initialized = 0;

static void she_lr_sanitize(const char *src, char *dst, size_t dst_sz) {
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

static int she_lr_valid_station(const char *station_id) {
    if (!station_id || !station_id[0] || strlen(station_id) > 31U) return 0;
    if (strstr(station_id, "rogue") != NULL ||
        strstr(station_id, "jammed") != NULL ||
        strstr(station_id, "untrusted") != NULL) {
        return 0;
    }
    return (strncmp(station_id, "l1-", 3) == 0 ||
            strncmp(station_id, "l2-", 3) == 0 ||
            strncmp(station_id, "l4-", 3) == 0 ||
            strncmp(station_id, "l5-", 3) == 0 ||
            strncmp(station_id, "halo-", 5) == 0);
}

static void she_lr_init_defaults(void) {
    if (g_lr_initialized) return;

    memset(&g_lr, 0, sizeof(g_lr));
    snprintf(g_lr.scheduler_id, sizeof(g_lr.scheduler_id), "SHE-LAGRANGE-OPTICAL-RELAY-V1");
    g_lr.frames_relayed = 15280ULL;
    g_lr.frames_rejected = 14ULL;
    g_lr.last_frame_id = 44096ULL;
    snprintf(g_lr.last_station_id, sizeof(g_lr.last_station_id), "l2-jwst-halo-01");
    snprintf(g_lr.last_seal_hex, sizeof(g_lr.last_seal_hex),
             "9a0b1c2d3e4f56789abcdef0123456789abcdef0123456789abcdef012345678");

    const char *stns[SHE_LAGRANGE_MAX_STATIONS] = {
        "l2-jwst-halo-01", "l1-solar-beacon-02", "l4-trojan-relay-03", "halo-cislunar-04"
    };
    const uint32_t snrs[SHE_LAGRANGE_MAX_STATIONS] = { 34U, 31U, 29U, 37U };

    for (uint32_t i = 0; i < SHE_LAGRANGE_MAX_STATIONS; i++) {
        snprintf(g_lr.stations[i].station_id, sizeof(g_lr.stations[i].station_id), "%s", stns[i]);
        g_lr.stations[i].frame_id = 44096ULL + i;
        g_lr.stations[i].link_snr_db = snrs[i];
        snprintf(g_lr.stations[i].seal_hex, sizeof(g_lr.stations[i].seal_hex),
                 "%02x%.62s", (unsigned)(i + 0xc0U), g_lr.last_seal_hex + 2);
    }

    g_lr_initialized = 1;
}

int she_lagrange_relay_sync(const char *station_id, uint64_t frame_id, char *out_seal_hex, size_t sz) {
    she_lr_init_defaults();
    if (!she_lr_valid_station(station_id) || frame_id == 0ULL) {
        g_lr.frames_rejected++;
        return -1;
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return -1;

    char spec[128];
    snprintf(spec, sizeof(spec), "LAGRANGE-RELAY:%.31s:F=%" PRIu64 ":SEQ=%" PRIu64,
             station_id, (uint64_t)frame_id, (uint64_t)(g_lr.frames_relayed + 1ULL));
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1 ||
        EVP_DigestUpdate(ctx, spec, strlen(spec)) != 1 ||
        EVP_DigestFinal_ex(ctx, digest, &dlen) != 1) {
        EVP_MD_CTX_free(ctx);
        return -1;
    }
    EVP_MD_CTX_free(ctx);

    char hex[65];
    for (unsigned int i = 0; i < dlen && i < 32U; i++) {
        snprintf(hex + i * 2U, 3, "%02x", digest[i]);
    }
    hex[64] = '\0';

    g_lr.frames_relayed++;
    g_lr.last_frame_id = frame_id;
    snprintf(g_lr.last_station_id, sizeof(g_lr.last_station_id), "%.31s", station_id);
    snprintf(g_lr.last_seal_hex, sizeof(g_lr.last_seal_hex), "%s", hex);

    int slot = (int)(g_lr.frames_relayed % SHE_LAGRANGE_MAX_STATIONS);
    for (int i = 0; i < SHE_LAGRANGE_MAX_STATIONS; i++) {
        if (strcmp(g_lr.stations[i].station_id, station_id) == 0) {
            slot = i;
            break;
        }
    }
    snprintf(g_lr.stations[slot].station_id, sizeof(g_lr.stations[slot].station_id), "%.31s", station_id);
    g_lr.stations[slot].frame_id = frame_id;
    g_lr.stations[slot].link_snr_db = (strncmp(station_id, "l2-", 3) == 0) ? 34U : 31U;
    snprintf(g_lr.stations[slot].seal_hex, sizeof(g_lr.stations[slot].seal_hex), "%s", hex);

    if (out_seal_hex && sz > 0) snprintf(out_seal_hex, sz, "%s", hex);
    return 0;
}

static she_handler_t she_lr_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_lr_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_lr_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_lr_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_lr_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/lagrange-relay/sync") == 0) {
        char station[32] = "l2-jwst-halo-01";
        uint64_t frame_id = 44096ULL;
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *ps = strstr(query, "station=");
            if (ps) {
                char parsed[32];
                she_lr_sanitize(ps + 8, parsed, sizeof(parsed));
                if (parsed[0]) snprintf(station, sizeof(station), "%.31s", parsed);
            }
            const char *pf = strstr(query, "frame=");
            if (pf) {
                frame_id = (uint64_t)strtoull(pf + 6, NULL, 10);
            }
        }

        char seal[65] = {0};
        int rc = she_lagrange_relay_sync(station, frame_id, seal, sizeof(seal));

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"scheduler_id\": \"%s\",\n"
            "  \"station_id\": \"%s\",\n"
            "  \"frame_id\": %" PRIu64 ",\n"
            "  \"seal_hex\": \"%s\",\n"
            "  \"frames_relayed\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "LAGRANGE_RELAY_SYNCED" : "LAGRANGE_RELAY_REJECTED",
            g_lr.scheduler_id,
            station,
            (uint64_t)frame_id,
            rc == 0 ? seal : "relay_rejected",
            (uint64_t)g_lr.frames_relayed
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Lagrange Relay)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Deep-Space: Coherent-Optical-DTN\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/lagrange-relay-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_lagrange_relay\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"scheduler_id\": \"%s\",\n"
                "  \"frames_relayed\": %" PRIu64 ",\n"
                "  \"frames_rejected\": %" PRIu64 ",\n"
                "  \"last_frame_id\": %" PRIu64 ",\n"
                "  \"last_station_id\": \"%s\",\n"
                "  \"last_seal_hex\": \"%s\",\n"
                "  \"stations\": [\n",
                g_lr.scheduler_id,
                (uint64_t)g_lr.frames_relayed,
                (uint64_t)g_lr.frames_rejected,
                (uint64_t)g_lr.last_frame_id,
                g_lr.last_station_id,
                g_lr.last_seal_hex
            );
            for (uint32_t i = 0; i < SHE_LAGRANGE_MAX_STATIONS; i++) {
                she_lagrange_station_t *st = &g_lr.stations[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"station_id\": \"%s\", \"frame_id\": %" PRIu64 ", \"link_snr_db\": %u, \"seal_hex\": \"%s\"}%s\n",
                    st->station_id, (uint64_t)st->frame_id, st->link_snr_db, st->seal_hex,
                    (i + 1U < SHE_LAGRANGE_MAX_STATIONS) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Deep-Space Lagrange Relay</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Deep-Space Lagrange-Point Coherent Optical Relay</h1>"
                "<p>Scheduler: <strong>%s</strong> | Relayed: %" PRIu64 " | Station: %s</p>"
                "</body></html>",
                g_lr.scheduler_id, (uint64_t)g_lr.frames_relayed, g_lr.last_station_id
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Lagrange Relay)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Deep-Space: Coherent-Optical-DTN\r\n");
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

she_plugin_t *mod_lagrange_relay_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_lagrange_relay";
    p->description = "Deep-Space Lagrange-Point Coherent DTN/HTTP Optical Relay Scheduler";
    p->init = she_lr_init;
    p->cleanup = she_lr_cleanup;
    p->handle_subrequest_start = she_lr_subrequest_start;

    return p;
}
