#ifndef MOD_SYNTHETIC_DIFF_H
#define MOD_SYNTHETIC_DIFF_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_SYNTHDIFF_MAX_BUNDLES 4

typedef struct she_synth_bundle_s {
    char bundle_id[32];
    uint64_t epoch;
    uint32_t nilpotent_order;
    char proof_hex[65];
} she_synth_bundle_t;

typedef struct she_synthetic_diff_state_s {
    char prover_id[48];
    uint64_t bundles_proved;
    uint64_t tangent_faults;
    uint64_t last_epoch;
    char last_bundle_id[32];
    char last_proof_hex[65];
    she_synth_bundle_t bundles[SHE_SYNTHDIFF_MAX_BUNDLES];
} she_synthetic_diff_state_t;

she_plugin_t *mod_synthetic_diff_plugin_init(void);
int she_synthetic_diff_prove(const char *bundle_id, uint64_t epoch, char *out_proof_hex, size_t sz);

#endif /* MOD_SYNTHETIC_DIFF_H */
