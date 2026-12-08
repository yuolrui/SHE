#ifndef MOD_SYMPLECTIC_NOETHER_H
#define MOD_SYMPLECTIC_NOETHER_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_SYMP_MAX_ORBITS 4

typedef struct she_symplectic_orbit_s {
    uint32_t manifold_dim;
    uint32_t flux_quanta;
    uint64_t invariant_kbps;
    char state[24];
} she_symplectic_orbit_t;

typedef struct she_symplectic_noether_state_s {
    char router_id[48];
    uint64_t cycles_conserved;
    uint64_t liouville_drifts;
    uint32_t last_manifold_dim;
    uint32_t last_flux_quanta;
    uint64_t last_invariant_kbps;
    she_symplectic_orbit_t orbits[SHE_SYMP_MAX_ORBITS];
} she_symplectic_noether_state_t;

she_plugin_t *mod_symplectic_noether_plugin_init(void);
int she_symplectic_conserve(uint32_t manifold_dim, uint32_t flux_quanta, uint64_t *out_invariant_kbps);

#endif /* MOD_SYMPLECTIC_NOETHER_H */
