#ifndef MOD_ZK_INVARIANCE_H
#define MOD_ZK_INVARIANCE_H

#include <stdint.h>
#include <stddef.h>
#include "modules/she_plugin.h"

#define SHE_ZK_INVARIANCE_MAX_PROOFS 4

typedef struct she_zk_invariance_entry_s {
    char invariant_id[36];
    uint64_t epoch_id;
    char proof_hex[65];
} she_zk_invariance_entry_t;

typedef struct she_zk_invariance_state_s {
    char prover_id[48];
    uint64_t proofs_verified;
    uint64_t drift_blocked;
    uint64_t last_epoch_id;
    char last_invariant_id[36];
    char last_proof_hex[65];
    she_zk_invariance_entry_t proofs[SHE_ZK_INVARIANCE_MAX_PROOFS];
} she_zk_invariance_state_t;

she_plugin_t *mod_zk_invariance_plugin_init(void);
int she_zk_invariance_prove(const char *invariant_id, uint64_t epoch_id, char *out_proof_hex, size_t sz);

#endif /* MOD_ZK_INVARIANCE_H */
