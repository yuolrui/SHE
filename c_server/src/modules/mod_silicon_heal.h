#ifndef MOD_SILICON_HEAL_H
#define MOD_SILICON_HEAL_H

#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_SILICON_HEAL_MAX_DIES 4

typedef struct she_silicon_die_s {
    uint32_t die_id;
    uint32_t lane_idx;
    uint32_t eye_margin_mv;
    uint32_t skew_fs;
    char state[24];
} she_silicon_die_t;

typedef struct she_silicon_heal_state_s {
    char healer_id[48];
    uint64_t recoveries_completed;
    uint64_t fault_rejections;
    uint32_t last_die_id;
    uint32_t last_lane_idx;
    uint32_t last_margin_mv;
    uint32_t last_skew_fs;
    she_silicon_die_t dies[SHE_SILICON_HEAL_MAX_DIES];
} she_silicon_heal_state_t;

she_plugin_t *mod_silicon_heal_plugin_init(void);
int she_silicon_heal_lane(uint32_t die_id, uint32_t lane_idx, uint32_t *out_margin_mv);

#endif /* MOD_SILICON_HEAL_H */
