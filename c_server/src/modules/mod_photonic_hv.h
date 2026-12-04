#ifndef MOD_PHOTONIC_HV_H
#define MOD_PHOTONIC_HV_H

#include <stdint.h>
#include <stddef.h>
#include "modules/she_plugin.h"

#define SHE_PHOTONIC_HV_MAX_SLICES 4

typedef struct {
    uint32_t slice_idx;
    uint32_t tenant_id;
    char isolation_mode[32];
    uint64_t pages_allocated;
    uint32_t latency_ns;
    uint64_t vfabric_id;
} she_photonic_hv_slice_t;

typedef struct {
    char hypervisor_id[48];
    uint64_t total_slices;
    uint64_t total_pages_sliced;
    uint32_t last_tenant_id;
    uint64_t last_vfabric_id;
    she_photonic_hv_slice_t slices[SHE_PHOTONIC_HV_MAX_SLICES];
} she_photonic_hv_state_t;

int she_photonic_hv_slice(uint32_t tenant_id, uint64_t pages, uint64_t *out_vfabric_id);
she_plugin_t *mod_photonic_hv_plugin_init(void);

#endif /* MOD_PHOTONIC_HV_H */
