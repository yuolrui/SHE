#ifndef MOD_ORBITAL_CLUSTER_H
#define MOD_ORBITAL_CLUSTER_H

#include <stdint.h>
#include <stddef.h>
#include "modules/she_plugin.h"

#define SHE_ORBITAL_CLUSTER_MAX 4

typedef struct {
    char cluster_id[32];
    uint64_t step_id;
    uint32_t solar_kw;
    uint32_t goodput_gbps;
    char state[20];
} she_orbital_cluster_node_t;

typedef struct {
    char controller_id[48];
    uint64_t syncs_completed;
    uint64_t syncs_rejected;
    uint64_t last_step_id;
    uint32_t last_goodput_gbps;
    char last_cluster_id[32];
    she_orbital_cluster_node_t clusters[SHE_ORBITAL_CLUSTER_MAX];
} she_orbital_cluster_state_t;

int she_orbital_cluster_sync(const char *cluster_id, uint64_t step_id, uint32_t *out_goodput_gbps);
she_plugin_t *mod_orbital_cluster_plugin_init(void);

#endif
