#ifndef MOD_MICRO_HV_SYNTH_H
#define MOD_MICRO_HV_SYNTH_H

#include <stdint.h>
#include <stddef.h>
#include "modules/she_plugin.h"

#define SHE_MICROHV_MAX_CAPSULES 4

typedef struct she_microhv_capsule_s {
    char domain_id[32];
    uint64_t lemma_id;
    uint32_t proof_depth;
    char proof_hex[65];
} she_microhv_capsule_t;

typedef struct she_micro_hv_synth_state_s {
    char synth_id[48];
    uint64_t capsules_proved;
    uint64_t unsound_rejected;
    uint64_t last_lemma_id;
    char last_domain_id[32];
    char last_proof_hex[65];
    she_microhv_capsule_t capsules[SHE_MICROHV_MAX_CAPSULES];
} she_micro_hv_synth_state_t;

she_plugin_t *mod_micro_hv_synth_plugin_init(void);
int she_micro_hv_synth(const char *domain_id, uint64_t lemma_id, char *out_proof_hex, size_t sz);

#endif /* MOD_MICRO_HV_SYNTH_H */
