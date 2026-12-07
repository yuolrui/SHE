#ifndef MOD_ANYON_BRAID_H
#define MOD_ANYON_BRAID_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_ANYON_MAX_BRAIDS 4

typedef struct she_anyon_lattice_s {
    char braid_id[32];
    uint32_t topological_charge;
    uint32_t braid_depth;
    char unitary_hex[65];
} she_anyon_lattice_t;

typedef struct she_anyon_braid_state_s {
    char braider_id[48];
    uint64_t braids_sealed;
    uint64_t decoherence_traps;
    uint32_t last_charge;
    char last_braid_id[32];
    char last_unitary_hex[65];
    she_anyon_lattice_t braids[SHE_ANYON_MAX_BRAIDS];
} she_anyon_braid_state_t;

she_plugin_t *mod_anyon_braid_plugin_init(void);
int she_anyon_braid_seal(const char *braid_id, uint32_t topological_charge, char *out_unitary_hex, size_t sz);

#endif /* MOD_ANYON_BRAID_H */
