#ifndef MOD_SWARM_BEAM_H
#define MOD_SWARM_BEAM_H

#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_SWARM_MAX_NODES 4

typedef struct she_swarm_node_s {
    char node_id[32];
    uint32_t au_millidist;
    uint64_t bandwidth_bps;
    char state[24];
} she_swarm_node_t;

typedef struct she_swarm_beam_state_s {
    char controller_id[48];
    uint64_t beams_steered;
    uint64_t beam_rejections;
    uint32_t last_au_millidist;
    uint64_t last_bw_bps;
    char last_node_id[32];
    she_swarm_node_t nodes[SHE_SWARM_MAX_NODES];
} she_swarm_beam_state_t;

she_plugin_t *mod_swarm_beam_plugin_init(void);
int she_swarm_beam_steer(const char *node_id, uint32_t au_millidist, uint64_t *out_bps);

#endif /* MOD_SWARM_BEAM_H */
