#ifndef MOD_DERIVED_STACK_H
#define MOD_DERIVED_STACK_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_DERIVED_MAX_STACKS 4

typedef struct she_derived_stack_s {
    char stack_id[32];
    uint32_t cotangent_dim;
    uint64_t throughput_gbps;
    char state[24];
} she_derived_stack_t;

typedef struct she_derived_stack_state_s {
    char fabric_id[48];
    uint64_t stacks_routed;
    uint64_t descent_faults;
    uint32_t last_cotangent_dim;
    uint64_t last_gbps;
    char last_stack_id[32];
    she_derived_stack_t stacks[SHE_DERIVED_MAX_STACKS];
} she_derived_stack_state_t;

she_plugin_t *mod_derived_stack_plugin_init(void);
int she_derived_stack_route(const char *stack_id, uint32_t cotangent_dim, uint64_t *out_gbps);

#endif /* MOD_DERIVED_STACK_H */
