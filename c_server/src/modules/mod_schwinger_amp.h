#ifndef MOD_SCHWINGER_AMP_H
#define MOD_SCHWINGER_AMP_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_SCHW_MAX_CAVITIES 4

typedef struct she_schwinger_cavity_s {
    uint32_t cavity_id;
    uint32_t field_kv_m;
    uint64_t gain_mbps;
    char state[24];
} she_schwinger_cavity_t;

typedef struct she_schwinger_amp_state_s {
    char matrix_id[48];
    uint64_t amplifications_total;
    uint64_t pair_breakdown_traps;
    uint32_t last_cavity_id;
    uint32_t last_field_kv_m;
    uint64_t last_gain_mbps;
    she_schwinger_cavity_t cavities[SHE_SCHW_MAX_CAVITIES];
} she_schwinger_amp_state_t;

she_plugin_t *mod_schwinger_amp_plugin_init(void);
int she_schwinger_amplify(uint32_t cavity_id, uint32_t field_kv_m, uint64_t *out_gain_mbps);

#endif /* MOD_SCHWINGER_AMP_H */
