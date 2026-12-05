#ifndef MOD_ADIABATIC_GATE_H
#define MOD_ADIABATIC_GATE_H

#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_ADIABATIC_MAX_RAILS 4

typedef struct she_adiabatic_rail_s {
    uint32_t rail_id;
    uint32_t pj_budget;
    uint64_t ops_budget;
    char state[24];
} she_adiabatic_rail_t;

typedef struct she_adiabatic_gate_state_s {
    char governor_id[48];
    uint64_t budgets_enforced;
    uint64_t dissipation_faults;
    uint32_t last_rail_id;
    uint32_t last_pj_budget;
    uint64_t last_ops_budget;
    she_adiabatic_rail_t rails[SHE_ADIABATIC_MAX_RAILS];
} she_adiabatic_gate_state_t;

she_plugin_t *mod_adiabatic_gate_plugin_init(void);
int she_adiabatic_gate_budget(uint32_t rail_id, uint32_t pj_budget, uint64_t *out_ops);

#endif /* MOD_ADIABATIC_GATE_H */
