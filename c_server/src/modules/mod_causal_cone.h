#ifndef MOD_CAUSAL_CONE_H
#define MOD_CAUSAL_CONE_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_CAUSAL_MAX_EPOCHS 4

typedef struct she_causal_epoch_s {
    char epoch_id[32];
    uint64_t causal_seq;
    uint32_t cone_hops;
    char seal_hex[65];
} she_causal_epoch_t;

typedef struct she_causal_cone_state_s {
    char ledger_id[48];
    uint64_t commits_sealed;
    uint64_t acausal_rejected;
    uint64_t last_causal_seq;
    char last_epoch_id[32];
    char last_seal_hex[65];
    she_causal_epoch_t epochs[SHE_CAUSAL_MAX_EPOCHS];
} she_causal_cone_state_t;

she_plugin_t *mod_causal_cone_plugin_init(void);
int she_causal_cone_commit(const char *epoch_id, uint64_t causal_seq, char *out_seal_hex, size_t sz);

#endif /* MOD_CAUSAL_CONE_H */
