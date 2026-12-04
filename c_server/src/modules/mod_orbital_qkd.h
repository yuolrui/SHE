#ifndef MOD_ORBITAL_QKD_H
#define MOD_ORBITAL_QKD_H

#include <stdint.h>
#include <stddef.h>
#include "modules/she_plugin.h"

#define SHE_ORBITAL_QKD_RELAYS 4

typedef struct {
    char sat_id[24];
    char ground_station[28];
    uint32_t qber_bps;
    char key_sha256[65];
} she_orbital_qkd_relay_t;

typedef struct {
    char protocol[40];
    uint64_t handoffs_completed;
    uint64_t handoffs_rejected;
    uint64_t photon_key_bits_pool;
    char last_sat[24];
    char last_ground[28];
    uint32_t last_qber_bps;
    char last_key_sha256[65];
    she_orbital_qkd_relay_t relays[SHE_ORBITAL_QKD_RELAYS];
} she_orbital_qkd_state_t;

int she_orbital_qkd_handoff(const char *sat_id, const char *ground_station, uint32_t *out_qber_bps, char *out_session_key_hex, size_t key_sz);
she_plugin_t *mod_orbital_qkd_plugin_init(void);

#endif /* MOD_ORBITAL_QKD_H */
