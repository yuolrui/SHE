#ifndef MOD_NEUTRINO_LEDGER_H
#define MOD_NEUTRINO_LEDGER_H

#include <stdint.h>
#include <stddef.h>
#include "modules/she_plugin.h"

#define SHE_NEUTRINO_MAX_SHARDS 4

typedef struct she_neutrino_shard_s {
    char shard_id[32];
    uint64_t seq_id;
    uint32_t tmr_votes;
    char hash_hex[65];
} she_neutrino_shard_t;

typedef struct she_neutrino_ledger_state_s {
    char ledger_id[48];
    uint64_t commits_verified;
    uint64_t seu_corrected;
    uint64_t last_seq_id;
    char last_shard_id[32];
    char last_hash_hex[65];
    she_neutrino_shard_t shards[SHE_NEUTRINO_MAX_SHARDS];
} she_neutrino_ledger_state_t;

she_plugin_t *mod_neutrino_ledger_plugin_init(void);
int she_neutrino_ledger_commit(const char *shard_id, uint64_t seq_id, char *out_hash_hex, size_t sz);

#endif /* MOD_NEUTRINO_LEDGER_H */
