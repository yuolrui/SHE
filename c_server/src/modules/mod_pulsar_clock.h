#ifndef MOD_PULSAR_CLOCK_H
#define MOD_PULSAR_CLOCK_H

#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_PULSAR_MAX_CLOCKS 4

typedef struct she_pulsar_beacon_s {
    char pulsar_id[32];
    uint64_t mjd_ticks;
    uint64_t jitter_as;
    char state[24];
} she_pulsar_beacon_t;

typedef struct she_pulsar_clock_state_s {
    char tracker_id[48];
    uint64_t syncs_locked;
    uint64_t drift_rejects;
    uint64_t last_mjd_ticks;
    uint64_t last_jitter_as;
    char last_pulsar_id[32];
    she_pulsar_beacon_t clocks[SHE_PULSAR_MAX_CLOCKS];
} she_pulsar_clock_state_t;

she_plugin_t *mod_pulsar_clock_plugin_init(void);
int she_pulsar_clock_sync(const char *pulsar_id, uint64_t mjd_ticks, uint64_t *out_jitter_as);

#endif /* MOD_PULSAR_CLOCK_H */
