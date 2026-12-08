#ifndef MOD_OPERAD_ROUTER_H
#define MOD_OPERAD_ROUTER_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_OPERAD_MAX_TREES 4

typedef struct she_operad_tree_s {
    char operad_id[32];
    uint32_t arity;
    uint64_t throughput_gbps;
    char state[24];
} she_operad_tree_t;

typedef struct she_operad_router_state_s {
    char fabric_id[48];
    uint64_t trees_routed;
    uint64_t dendroid_faults;
    uint32_t last_arity;
    uint64_t last_gbps;
    char last_operad_id[32];
    she_operad_tree_t operads[SHE_OPERAD_MAX_TREES];
} she_operad_router_state_t;

she_plugin_t *mod_operad_router_plugin_init(void);
int she_operad_route(const char *operad_id, uint32_t arity, uint64_t *out_gbps);

#endif /* MOD_OPERAD_ROUTER_H */
