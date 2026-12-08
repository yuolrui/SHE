#ifndef MOD_TQFT_COBORDISM_H
#define MOD_TQFT_COBORDISM_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_TQFT_MAX_MANIFOLDS 4

typedef struct she_tqft_manifold_s {
    char manifold_id[32];
    uint32_t genus;
    uint64_t throughput_gbps;
    char state[24];
} she_tqft_manifold_t;

typedef struct she_tqft_cobordism_state_s {
    char fabric_id[48];
    uint64_t gluings_completed;
    uint64_t cobordism_tears;
    uint32_t last_genus;
    uint64_t last_gbps;
    char last_manifold_id[32];
    she_tqft_manifold_t manifolds[SHE_TQFT_MAX_MANIFOLDS];
} she_tqft_cobordism_state_t;

she_plugin_t *mod_tqft_cobordism_plugin_init(void);
int she_tqft_cobordism_glue(const char *manifold_id, uint32_t genus, uint64_t *out_gbps);

#endif /* MOD_TQFT_COBORDISM_H */
