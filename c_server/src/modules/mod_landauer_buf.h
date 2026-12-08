#ifndef MOD_LANDAUER_BUF_H
#define MOD_LANDAUER_BUF_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_LANDAUER_MAX_GATES 4

typedef struct she_landauer_gate_s {
    uint32_t gate_id;
    uint32_t entropy_pj;
    uint64_t ballistic_mpps;
    char state[24];
} she_landauer_gate_t;

typedef struct she_landauer_buf_state_s {
    char array_id[48];
    uint64_t reversible_ops;
    uint64_t erasure_heat_traps;
    uint32_t last_gate_id;
    uint32_t last_entropy_pj;
    uint64_t last_ballistic_mpps;
    she_landauer_gate_t gates[SHE_LANDAUER_MAX_GATES];
} she_landauer_buf_state_t;

she_plugin_t *mod_landauer_buf_plugin_init(void);
int she_landauer_switch(uint32_t gate_id, uint32_t entropy_pj, uint64_t *out_ballistic_mpps);

#endif /* MOD_LANDAUER_BUF_H */
