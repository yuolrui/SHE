#ifndef MOD_VACUUM_TDM_H
#define MOD_VACUUM_TDM_H

#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_VACUUM_MAX_CHANNELS 4

typedef struct she_vacuum_channel_s {
    uint32_t channel_id;
    uint32_t squeeze_db;
    uint64_t slots_hz;
    char state[24];
} she_vacuum_channel_t;

typedef struct she_vacuum_tdm_state_s {
    char arbiter_id[48];
    uint64_t slots_allocated;
    uint64_t decoherence_rejects;
    uint32_t last_channel_id;
    uint32_t last_squeeze_db;
    uint64_t last_slots_hz;
    she_vacuum_channel_t channels[SHE_VACUUM_MAX_CHANNELS];
} she_vacuum_tdm_state_t;

she_plugin_t *mod_vacuum_tdm_plugin_init(void);
int she_vacuum_tdm_allocate(uint32_t channel_id, uint32_t squeeze_db, uint64_t *out_slots_hz);

#endif /* MOD_VACUUM_TDM_H */
