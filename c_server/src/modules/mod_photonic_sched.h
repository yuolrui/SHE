#ifndef MOD_PHOTONIC_SCHED_H
#define MOD_PHOTONIC_SCHED_H

#include <stdint.h>
#include <stddef.h>
#include "modules/she_plugin.h"

#define SHE_PHOTONIC_SCHED_SLOTS 4

typedef struct {
    uint32_t slot_idx;
    char lane_name[28];
    uint32_t slot_ns;
    uint64_t workload_id;
    uint32_t jitter_ps;
} she_photonic_slot_t;

typedef struct {
    char kernel_id[48];
    uint64_t ticks_scheduled;
    uint64_t ticks_rejected;
    uint32_t last_slot_ns;
    uint64_t last_workload_id;
    uint32_t last_jitter_ps;
    she_photonic_slot_t slots[SHE_PHOTONIC_SCHED_SLOTS];
} she_photonic_sched_state_t;

int she_photonic_sched_tick(uint32_t slot_ns, uint64_t workload_id, uint32_t *out_jitter_ps);
she_plugin_t *mod_photonic_sched_plugin_init(void);

#endif
