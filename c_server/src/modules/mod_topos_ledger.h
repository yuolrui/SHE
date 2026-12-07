#ifndef MOD_TOPOS_LEDGER_H
#define MOD_TOPOS_LEDGER_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_TOPOS_MAX_SITES 4

typedef struct she_topos_site_s {
    char site_id[32];
    uint64_t cohomology_epoch;
    uint32_t sheaf_sections;
    char digest_hex[65];
} she_topos_site_t;

typedef struct she_topos_ledger_state_s {
    char consensus_id[48];
    uint64_t sheaves_glued;
    uint64_t obstruction_traps;
    uint64_t last_epoch;
    char last_site_id[32];
    char last_digest_hex[65];
    she_topos_site_t sites[SHE_TOPOS_MAX_SITES];
} she_topos_ledger_state_t;

she_plugin_t *mod_topos_ledger_plugin_init(void);
int she_topos_sheaf_glue(const char *site_id, uint64_t cohomology_epoch, char *out_digest_hex, size_t sz);

#endif /* MOD_TOPOS_LEDGER_H */
