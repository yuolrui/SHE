#ifndef MOD_CASIMIR_SWITCH_H
#define MOD_CASIMIR_SWITCH_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_CASIMIR_MAX_CAVITIES 4

typedef struct she_casimir_cavity_s {
    uint32_t cavity_id;
    uint32_t gap_nm;
    uint64_t switch_ps;
    char state[24];
} she_casimir_cavity_t;

typedef struct she_casimir_switch_state_s {
    char switch_id[48];
    uint64_t actuations_total;
    uint64_t vacuum_faults;
    uint32_t last_cavity_id;
    uint32_t last_gap_nm;
    uint64_t last_switch_ps;
    she_casimir_cavity_t cavities[SHE_CASIMIR_MAX_CAVITIES];
} she_casimir_switch_state_t;

she_plugin_t *mod_casimir_switch_plugin_init(void);
int she_casimir_actuate_cavity(uint32_t cavity_id, uint32_t gap_nm, uint64_t *out_switch_ps);

#endif /* MOD_CASIMIR_SWITCH_H */
