#ifndef MOD_STRING_NET_H
#define MOD_STRING_NET_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_SN_MAX_STRANDS 4

typedef struct she_string_net_strand_s {
    char strand_id[32];
    uint32_t fusion_rank;
    uint64_t bandwidth_bps;
    char state[24];
} she_string_net_strand_t;

typedef struct she_string_net_state_s {
    char fabric_id[48];
    uint64_t fusions_completed;
    uint64_t braid_faults;
    uint32_t last_fusion_rank;
    uint64_t last_bps;
    char last_strand_id[32];
    she_string_net_strand_t strands[SHE_SN_MAX_STRANDS];
} she_string_net_state_t;

she_plugin_t *mod_string_net_plugin_init(void);
int she_string_net_fuse(const char *strand_id, uint32_t fusion_rank, uint64_t *out_bps);

#endif /* MOD_STRING_NET_H */
