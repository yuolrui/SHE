#ifndef MOD_FLOQUET_QEC_H
#define MOD_FLOQUET_QEC_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_FLOQUET_MAX_LATTICES 4

typedef struct she_floquet_lattice_s {
    char lattice_id[32];
    uint32_t round_id;
    uint32_t threshold_bps;
    char state[24];
} she_floquet_lattice_t;

typedef struct she_floquet_qec_state_s {
    char controller_id[48];
    uint64_t rounds_stabilized;
    uint64_t syndrome_traps;
    uint32_t last_round_id;
    uint32_t last_threshold_bps;
    char last_lattice_id[32];
    she_floquet_lattice_t lattices[SHE_FLOQUET_MAX_LATTICES];
} she_floquet_qec_state_t;

she_plugin_t *mod_floquet_qec_plugin_init(void);
int she_floquet_qec_stabilize(const char *lattice_id, uint32_t round_id, uint32_t *out_threshold_bps);

#endif /* MOD_FLOQUET_QEC_H */
