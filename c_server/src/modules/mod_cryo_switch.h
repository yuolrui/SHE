#ifndef MOD_CRYO_SWITCH_H
#define MOD_CRYO_SWITCH_H

#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_CRYO_MAX_BANKS 4

typedef struct she_cryo_bank_s {
    uint32_t cryo_bank;
    uint32_t kelvin_mk;
    uint64_t bandwidth_gbps;
    char state[24];
} she_cryo_bank_t;

typedef struct she_cryo_switch_state_s {
    char controller_id[48];
    uint64_t switches_completed;
    uint64_t thermal_rejections;
    uint32_t last_bank;
    uint32_t last_kelvin_mk;
    uint64_t last_bw_gbps;
    she_cryo_bank_t banks[SHE_CRYO_MAX_BANKS];
} she_cryo_switch_state_t;

she_plugin_t *mod_cryo_switch_plugin_init(void);
int she_cryo_switch_route(uint32_t cryo_bank, uint32_t kelvin_mk, uint64_t *out_bw_gbps);

#endif /* MOD_CRYO_SWITCH_H */
