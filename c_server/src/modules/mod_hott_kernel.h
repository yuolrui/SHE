#ifndef MOD_HOTT_KERNEL_H
#define MOD_HOTT_KERNEL_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_HOTT_MAX_PATHS 4

typedef struct she_hott_path_s {
    char path_id[32];
    uint64_t transport_id;
    uint32_t universe_level;
    char equiv_hex[65];
} she_hott_path_t;

typedef struct she_hott_kernel_state_s {
    char prover_id[48];
    uint64_t paths_proved;
    uint64_t incoherent_blocked;
    uint64_t last_transport_id;
    char last_path_id[32];
    char last_equiv_hex[65];
    she_hott_path_t paths[SHE_HOTT_MAX_PATHS];
} she_hott_kernel_state_t;

she_plugin_t *mod_hott_kernel_plugin_init(void);
int she_hott_univalent_prove(const char *path_id, uint64_t transport_id, char *out_equiv_hex, size_t sz);

#endif /* MOD_HOTT_KERNEL_H */
