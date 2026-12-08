#ifndef MOD_SEGAL_SPACE_H
#define MOD_SEGAL_SPACE_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_SEGAL_MAX_GROUPOIDS 4

typedef struct she_segal_groupoid_s {
    char groupoid_id[32];
    uint32_t simplex_dim;
    uint64_t throughput_gbps;
    char state[24];
} she_segal_groupoid_t;

typedef struct she_segal_space_state_s {
    char fabric_id[48];
    uint64_t simplices_routed;
    uint64_t horn_filler_faults;
    uint32_t last_simplex_dim;
    uint64_t last_gbps;
    char last_groupoid_id[32];
    she_segal_groupoid_t groupoids[SHE_SEGAL_MAX_GROUPOIDS];
} she_segal_space_state_t;

she_plugin_t *mod_segal_space_plugin_init(void);
int she_segal_space_route(const char *groupoid_id, uint32_t simplex_dim, uint64_t *out_gbps);

#endif /* MOD_SEGAL_SPACE_H */
