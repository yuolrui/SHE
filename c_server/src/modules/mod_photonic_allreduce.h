#ifndef MOD_PHOTONIC_ALLREDUCE_H
#define MOD_PHOTONIC_ALLREDUCE_H

#include <stdint.h>
#include <stddef.h>
#include "modules/she_plugin.h"

#define SHE_PHOTONIC_MAX_RINGS 4

typedef struct {
    uint32_t ring_id;
    char topology[24];
    uint32_t ranks;
    uint32_t wavelength_gbps;
    uint64_t bytes_reduced;
    uint32_t last_step_ns;
} she_photonic_ring_t;

typedef struct {
    char fabric_name[48];
    uint64_t total_steps;
    uint64_t total_tensor_bytes;
    uint32_t last_ring_id;
    uint32_t last_step_ns;
    she_photonic_ring_t rings[SHE_PHOTONIC_MAX_RINGS];
} she_photonic_allreduce_state_t;

int she_photonic_allreduce_step(uint32_t ring_id, uint64_t tensor_bytes, uint32_t *out_step_ns);
she_plugin_t *mod_photonic_allreduce_plugin_init(void);

#endif /* MOD_PHOTONIC_ALLREDUCE_H */
