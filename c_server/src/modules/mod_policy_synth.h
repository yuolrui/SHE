#ifndef MOD_POLICY_SYNTH_H
#define MOD_POLICY_SYNTH_H

#include <stdint.h>
#include <stddef.h>
#include "modules/she_plugin.h"

#define SHE_POLICY_SYNTH_MAX_POLICIES 4

typedef struct {
    char intent[48];
    uint32_t ebpf_insns;
    char proof_sha256[65];
} she_synth_policy_t;

typedef struct {
    char verifier_engine[36];
    uint64_t policies_synthesized;
    uint64_t policies_rejected;
    uint32_t avg_ebpf_insns;
    char last_intent[48];
    char last_proof_sha256[65];
    she_synth_policy_t policies[SHE_POLICY_SYNTH_MAX_POLICIES];
} she_policy_synth_state_t;

int she_policy_synth_compile(const char *intent, uint32_t *out_ebpf_insns, char *out_proof_sha256, size_t p_sz);
she_plugin_t *mod_policy_synth_plugin_init(void);

#endif /* MOD_POLICY_SYNTH_H */
