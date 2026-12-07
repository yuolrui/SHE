#ifndef MOD_HOLOGRAPHIC_MIRROR_H
#define MOD_HOLOGRAPHIC_MIRROR_H

#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_HOLO_MAX_BOUNDARIES 4

typedef struct she_holo_boundary_s {
    char boundary_id[32];
    uint64_t entropy_bits;
    uint64_t bulk_addr;
    char state[24];
} she_holo_boundary_t;

typedef struct she_holographic_mirror_state_s {
    char controller_id[48];
    uint64_t mirrors_synced;
    uint64_t entropy_violations;
    uint64_t last_entropy_bits;
    uint64_t last_bulk_addr;
    char last_boundary_id[32];
    she_holo_boundary_t boundaries[SHE_HOLO_MAX_BOUNDARIES];
} she_holographic_mirror_state_t;

she_plugin_t *mod_holographic_mirror_plugin_init(void);
int she_holographic_mirror(const char *boundary_id, uint64_t entropy_bits, uint64_t *out_bulk_addr);

#endif /* MOD_HOLOGRAPHIC_MIRROR_H */
