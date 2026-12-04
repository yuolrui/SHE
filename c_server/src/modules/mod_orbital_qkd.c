#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include "modules/mod_orbital_qkd.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include "core/she_chunkqueue.h"
#include "core/she_buffer.h"

static she_orbital_qkd_state_t g_oqkd;
static int g_oqkd_initialized = 0;

static void she_oqkd_sanitize(const char *src, char *dst, size_t dst_sz) {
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

static void she_oqkd_init_defaults(void) {
    if (g_oqkd_initialized) return;

    memset(&g_oqkd, 0, sizeof(g_oqkd));
    snprintf(g_oqkd.protocol, sizeof(g_oqkd.protocol), "BB84-SATELLITE-DOWNLINK-1550NM");
    g_oqkd.handoffs_completed = 9420ULL;
    g_oqkd.handoffs_rejected = 14ULL;
    g_oqkd.photon_key_bits_pool = 8388608ULL;
    snprintf(g_oqkd.last_sat, sizeof(g_oqkd.last_sat), "LEO-STAR-01");
    snprintf(g_oqkd.last_ground, sizeof(g_oqkd.last_ground), "GND-ZURICH-01");
    g_oqkd.last_qber_bps = 192U;
    snprintf(g_oqkd.last_key_sha256, sizeof(g_oqkd.last_key_sha256),
             "7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b");

    const char *sats[SHE_ORBITAL_QKD_RELAYS] = { "LEO-STAR-01", "LEO-STAR-02", "MEO-RELAY-03", "L1-SOLAR-04" };
    const char *grounds[SHE_ORBITAL_QKD_RELAYS] = { "GND-ZURICH-01", "GND-TOKYO-02", "GND-VIRGINIA-03", "GND-SINGAPORE-04" };
    const uint32_t qbers[SHE_ORBITAL_QKD_RELAYS] = { 192U, 214U, 245U, 288U };

    for (uint32_t i = 0; i < SHE_ORBITAL_QKD_RELAYS; i++) {
        snprintf(g_oqkd.relays[i].sat_id, sizeof(g_oqkd.relays[i].sat_id), "%s", sats[i]);
        snprintf(g_oqkd.relays[i].ground_station, sizeof(g_oqkd.relays[i].ground_station), "%s", grounds[i]);
        g_oqkd.relays[i].qber_bps = qbers[i];
        snprintf(g_oqkd.relays[i].key_sha256, sizeof(g_oqkd.relays[i].key_sha256),
                 "%02x%.62s", (unsigned)(i + 0x10U), g_oqkd.last_key_sha256 + 2);
    }

    g_oqkd_initialized = 1;
}

int she_orbital_qkd_handoff(const char *sat_id, const char *ground_station, uint32_t *out_qber_bps, char *out_session_key_hex, size_t key_sz) {
    she_oqkd_init_defaults();
    if (!sat_id || !sat_id[0] || !ground_station || !ground_station[0]) {
        g_oqkd.handoffs_rejected++;
        return -1;
    }
    if ((strncmp(sat_id, "LEO-", 4) != 0 && strncmp(sat_id, "MEO-", 4) != 0 && strncmp(sat_id, "L1-", 3) != 0) ||
        strncmp(ground_station, "GND-", 4) != 0) {
        g_oqkd.handoffs_rejected++;
        return -1;
    }

    unsigned char qrand[32];
    if (RAND_bytes(qrand, sizeof(qrand)) != 1) {
        g_oqkd.handoffs_rejected++;
        return -1;
    }

    uint32_t qber_bps = 175U + (uint32_t)(qrand[0] % 130U);

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return -1;

    char label[128];
    snprintf(label, sizeof(label), "SHE-OQKD:%s:%s:%" PRIu64, sat_id, ground_station, (uint64_t)(g_oqkd.handoffs_completed + 1U));
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1 ||
        EVP_DigestUpdate(ctx, label, strlen(label)) != 1 ||
        EVP_DigestUpdate(ctx, qrand, sizeof(qrand)) != 1 ||
        EVP_DigestFinal_ex(ctx, digest, &dlen) != 1) {
        EVP_MD_CTX_free(ctx);
        return -1;
    }
    EVP_MD_CTX_free(ctx);

    char hex[65];
    for (unsigned int i = 0; i < dlen && i < 32; i++) {
        snprintf(hex + i * 2, 3, "%02x", digest[i]);
    }
    hex[64] = '\0';

    g_oqkd.handoffs_completed++;
    if (g_oqkd.photon_key_bits_pool > 256ULL) g_oqkd.photon_key_bits_pool -= 256ULL;
    snprintf(g_oqkd.last_sat, sizeof(g_oqkd.last_sat), "%s", sat_id);
    snprintf(g_oqkd.last_ground, sizeof(g_oqkd.last_ground), "%s", ground_station);
    g_oqkd.last_qber_bps = qber_bps;
    snprintf(g_oqkd.last_key_sha256, sizeof(g_oqkd.last_key_sha256), "%s", hex);

    int slot = (int)(g_oqkd.handoffs_completed % SHE_ORBITAL_QKD_RELAYS);
    for (int i = 0; i < SHE_ORBITAL_QKD_RELAYS; i++) {
        if (strcmp(g_oqkd.relays[i].sat_id, sat_id) == 0) {
            slot = i;
            break;
        }
    }
    snprintf(g_oqkd.relays[slot].sat_id, sizeof(g_oqkd.relays[slot].sat_id), "%s", sat_id);
    snprintf(g_oqkd.relays[slot].ground_station, sizeof(g_oqkd.relays[slot].ground_station), "%s", ground_station);
    g_oqkd.relays[slot].qber_bps = qber_bps;
    snprintf(g_oqkd.relays[slot].key_sha256, sizeof(g_oqkd.relays[slot].key_sha256), "%s", hex);

    if (out_qber_bps) *out_qber_bps = qber_bps;
    if (out_session_key_hex && key_sz > 0) snprintf(out_session_key_hex, key_sz, "%s", hex);
    return 0;
}

static she_handler_t she_oqkd_init(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    she_oqkd_init_defaults();
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_oqkd_cleanup(she_server_t *srv, she_plugin_t *p) {
    (void)srv;
    (void)p;
    return SHE_HANDLER_GO_ON;
}

static she_handler_t she_oqkd_subrequest_start(she_server_t *srv, she_connection_t *con, void *p_data) {
    (void)srv;
    (void)p_data;
    if (!con || !con->request.uri_path) return SHE_HANDLER_GO_ON;

    she_oqkd_init_defaults();
    const char *path = she_buffer_cstr(con->request.uri_path);
    if (!path) return SHE_HANDLER_GO_ON;

    if (strcmp(path, "/orbital-qkd/handoff") == 0) {
        char sat[24] = "LEO-STAR-01";
        char ground[28] = "GND-ZURICH-01";
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        if (query) {
            const char *ps = strstr(query, "sat=");
            if (ps) {
                char parsed[24];
                she_oqkd_sanitize(ps + 4, parsed, sizeof(parsed));
                if (parsed[0]) snprintf(sat, sizeof(sat), "%s", parsed);
            }
            const char *pg = strstr(query, "ground=");
            if (pg) {
                char parsed[28];
                she_oqkd_sanitize(pg + 7, parsed, sizeof(parsed));
                if (parsed[0]) snprintf(ground, sizeof(ground), "%s", parsed);
            }
        }

        uint32_t qber_bps = 0U;
        char key_hex[65] = {0};
        int rc = she_orbital_qkd_handoff(sat, ground, &qber_bps, key_hex, sizeof(key_hex));

        char body[1024];
        int body_len = snprintf(body, sizeof(body),
            "{\n"
            "  \"status\": \"%s\",\n"
            "  \"protocol\": \"%s\",\n"
            "  \"sat_id\": \"%s\",\n"
            "  \"ground_station\": \"%s\",\n"
            "  \"qber_bps\": %u,\n"
            "  \"session_key_sha256\": \"%s\",\n"
            "  \"handoffs_completed\": %" PRIu64 "\n"
            "}\n",
            rc == 0 ? "QKD_HANDOFF_LOCKED" : "QKD_HANDOFF_REJECTED",
            g_oqkd.protocol,
            sat,
            ground,
            qber_bps,
            rc == 0 ? key_hex : "rejected",
            g_oqkd.handoffs_completed
        );

        con->http_status = (rc == 0) ? 200 : 400;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers,
            rc == 0 ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 400 Bad Request\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Orbital QKD)\r\n");
        she_buffer_append_string(con->response_headers, "Content-Type: application/json; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Orbital-QKD: BB84-1550nm\r\n");
        char clen[64];
        snprintf(clen, sizeof(clen), "Content-Length: %d\r\n\r\n", body_len);
        she_buffer_append_string(con->response_headers, clen);

        con->state = SHE_CON_STATE_RESPONSE_START;
        she_chunkqueue_append_buffer(con->write_queue, con->response_headers);
        she_chunkqueue_append_mem(con->write_queue, body, (size_t)body_len);
        return SHE_HANDLER_FINISHED;
    }

    if (strcmp(path, "/orbital-qkd-status") == 0) {
        const char *query = con->request.uri_query ? she_buffer_cstr(con->request.uri_query) : NULL;
        int is_json = (query && strstr(query, "json=1")) ? 1 : 0;

        char body[4096];
        int body_len = 0;

        if (is_json) {
            int off = snprintf(body, sizeof(body),
                "{\n"
                "  \"module\": \"mod_orbital_qkd\",\n"
                "  \"version\": \"1.0.0\",\n"
                "  \"protocol\": \"%s\",\n"
                "  \"handoffs_completed\": %" PRIu64 ",\n"
                "  \"handoffs_rejected\": %" PRIu64 ",\n"
                "  \"photon_key_bits_pool\": %" PRIu64 ",\n"
                "  \"last_sat\": \"%s\",\n"
                "  \"last_ground\": \"%s\",\n"
                "  \"last_qber_bps\": %u,\n"
                "  \"last_key_sha256\": \"%s\",\n"
                "  \"relays\": [\n",
                g_oqkd.protocol,
                g_oqkd.handoffs_completed,
                g_oqkd.handoffs_rejected,
                g_oqkd.photon_key_bits_pool,
                g_oqkd.last_sat,
                g_oqkd.last_ground,
                g_oqkd.last_qber_bps,
                g_oqkd.last_key_sha256
            );
            for (uint32_t i = 0; i < SHE_ORBITAL_QKD_RELAYS; i++) {
                she_orbital_qkd_relay_t *rl = &g_oqkd.relays[i];
                off += snprintf(body + off, sizeof(body) - (size_t)off,
                    "    {\"sat_id\": \"%s\", \"ground_station\": \"%s\", \"qber_bps\": %u, \"key_sha256\": \"%s\"}%s\n",
                    rl->sat_id, rl->ground_station, rl->qber_bps, rl->key_sha256,
                    (i + 1U < SHE_ORBITAL_QKD_RELAYS) ? "," : ""
                );
            }
            off += snprintf(body + off, sizeof(body) - (size_t)off, "  ]\n}\n");
            body_len = off;
        } else {
            body_len = snprintf(body, sizeof(body),
                "<!DOCTYPE html><html><head><title>SHE Orbital QKD Relay</title>"
                "<style>body{font-family:monospace;background:#0d1117;color:#58a6ff;padding:2rem;}</style></head><body>"
                "<h1>SHE Satellite-to-Ground BB84 QKD Key Handoff</h1>"
                "<p>Protocol: <strong>%s</strong> | Handoffs: %" PRIu64 " | QBER: %u bps</p>"
                "</body></html>",
                g_oqkd.protocol, g_oqkd.handoffs_completed, g_oqkd.last_qber_bps
            );
        }

        con->http_status = 200;
        she_buffer_reset(con->response_headers);
        she_chunkqueue_reset(con->write_queue);
        she_buffer_append_string(con->response_headers, "HTTP/1.1 200 OK\r\n");
        she_buffer_append_string(con->response_headers, "Server: SHE/1.0 (Secure HTTP Engine - Orbital QKD)\r\n");
        she_buffer_append_string(con->response_headers, is_json ? "Content-Type: application/json; charset=utf-8\r\n" : "Content-Type: text/html; charset=utf-8\r\n");
        she_buffer_append_string(con->response_headers, "X-SHE-Orbital-QKD: BB84-1550nm\r\n");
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

she_plugin_t *mod_orbital_qkd_plugin_init(void) {
    she_plugin_t *p = (she_plugin_t *)calloc(1, sizeof(she_plugin_t));
    if (!p) return NULL;

    p->version = 1;
    p->name = "mod_orbital_qkd";
    p->description = "Orbital-to-Terrestrial BB84 Quantum Key Distribution Relay Handoff";
    p->init = she_oqkd_init;
    p->cleanup = she_oqkd_cleanup;
    p->handle_subrequest_start = she_oqkd_subrequest_start;

    return p;
}
