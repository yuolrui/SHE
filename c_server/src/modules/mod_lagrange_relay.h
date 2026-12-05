#ifndef MOD_LAGRANGE_RELAY_H
#define MOD_LAGRANGE_RELAY_H

#include <stdint.h>
#include <stddef.h>
#include "modules/she_plugin.h"

#define SHE_LAGRANGE_MAX_STATIONS 4

typedef struct she_lagrange_station_s {
    char station_id[32];
    uint64_t frame_id;
    uint32_t link_snr_db;
    char seal_hex[65];
} she_lagrange_station_t;

typedef struct she_lagrange_relay_state_s {
    char scheduler_id[48];
    uint64_t frames_relayed;
    uint64_t frames_rejected;
    uint64_t last_frame_id;
    char last_station_id[32];
    char last_seal_hex[65];
    she_lagrange_station_t stations[SHE_LAGRANGE_MAX_STATIONS];
} she_lagrange_relay_state_t;

she_plugin_t *mod_lagrange_relay_plugin_init(void);
int she_lagrange_relay_sync(const char *station_id, uint64_t frame_id, char *out_seal_hex, size_t sz);

#endif /* MOD_LAGRANGE_RELAY_H */
