#ifndef MOD_AGI_FABRIC_H
#define MOD_AGI_FABRIC_H

#include <stdint.h>
#include <stddef.h>
#include "modules/she_plugin.h"

#define SHE_AGI_FABRIC_MAX_REGIONS 4

typedef struct she_agi_fabric_node_s {
    char region[32];
    uint64_t tensor_id;
    uint32_t coherence_bps;
    char route_hex[65];
} she_agi_fabric_node_t;

typedef struct she_agi_fabric_state_s {
    char fabric_id[48];
    uint64_t dispatches_completed;
    uint64_t boundary_blocks;
    uint64_t last_tensor_id;
    char last_region[32];
    char last_route_hex[65];
    she_agi_fabric_node_t nodes[SHE_AGI_FABRIC_MAX_REGIONS];
} she_agi_fabric_state_t;

she_plugin_t *mod_agi_fabric_plugin_init(void);
int she_agi_fabric_dispatch(const char *region, uint64_t tensor_id, char *out_route_hex, size_t sz);

#endif /* MOD_AGI_FABRIC_H */
