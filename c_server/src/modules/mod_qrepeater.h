#ifndef MOD_QREPEATER_H
#define MOD_QREPEATER_H

#include <stdint.h>
#include <stddef.h>
#include "modules/she_plugin.h"

#define SHE_QREPEATER_MAX_LINKS 4

typedef struct {
    char hop_a[28];
    char hop_b[28];
    uint32_t fidelity_bps;
    uint32_t bell_pairs_sec;
    char state[20];
} she_qrepeater_link_t;

typedef struct {
    char broker_id[48];
    uint64_t swaps_completed;
    uint64_t swaps_rejected;
    uint32_t last_fidelity_bps;
    char last_hop_a[28];
    char last_hop_b[28];
    she_qrepeater_link_t links[SHE_QREPEATER_MAX_LINKS];
} she_qrepeater_state_t;

int she_qrepeater_swap(const char *hop_a, const char *hop_b, uint32_t *out_fidelity_bps);
she_plugin_t *mod_qrepeater_plugin_init(void);

#endif
