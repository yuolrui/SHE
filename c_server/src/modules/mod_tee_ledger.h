#ifndef MOD_TEE_LEDGER_H
#define MOD_TEE_LEDGER_H

#include <stdint.h>
#include <stddef.h>
#include "modules/she_plugin.h"

#define SHE_TEE_LEDGER_MAX_ENTRIES 4

typedef struct {
    uint64_t seq;
    char actor[48];
    char event_digest[65];
    char merkle_root[65];
} she_tee_ledger_entry_t;

typedef struct {
    char ledger_id[48];
    uint64_t entries_committed;
    uint64_t entries_rejected;
    char latest_merkle_root[65];
    she_tee_ledger_entry_t recent[SHE_TEE_LEDGER_MAX_ENTRIES];
} she_tee_ledger_state_t;

int she_tee_ledger_append(const char *actor, const char *event_digest, char *out_merkle_root, size_t sz);
she_plugin_t *mod_tee_ledger_plugin_init(void);

#endif /* MOD_TEE_LEDGER_H */
