#ifndef MOD_MERA_ROUTER_H
#define MOD_MERA_ROUTER_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_MERA_MAX_TENSORS 4

typedef struct she_mera_tensor_s {
    char tensor_id[32];
    uint32_t scale_depth;
    uint64_t throughput_gbps;
    char state[24];
} she_mera_tensor_t;

typedef struct she_mera_router_state_s {
    char fabric_id[48];
    uint64_t renorm_steps_total;
    uint64_t entanglement_faults;
    uint32_t last_scale_depth;
    uint64_t last_gbps;
    char last_tensor_id[32];
    she_mera_tensor_t tensors[SHE_MERA_MAX_TENSORS];
} she_mera_router_state_t;

she_plugin_t *mod_mera_router_plugin_init(void);
int she_mera_renormalize(const char *tensor_id, uint32_t scale_depth, uint64_t *out_gbps);

#endif /* MOD_MERA_ROUTER_H */
