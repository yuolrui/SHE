#ifndef MOD_CHERI_MTE_H
#define MOD_CHERI_MTE_H

#include <stdint.h>
#include <stddef.h>
#include "modules/she_plugin.h"

#define SHE_CHERI_MAX_CAPS 4

typedef struct she_cheri_cap_entry_s {
    char region_tag[32];
    uint64_t base_addr;
    uint64_t cap_len;
    char cap_hex[65];
} she_cheri_cap_entry_t;

typedef struct she_cheri_mte_state_s {
    char engine_id[48];
    uint64_t caps_sealed;
    uint64_t bounds_trapped;
    uint64_t last_base_addr;
    uint64_t last_cap_len;
    char last_region_tag[32];
    char last_cap_hex[65];
    she_cheri_cap_entry_t caps[SHE_CHERI_MAX_CAPS];
} she_cheri_mte_state_t;

she_plugin_t *mod_cheri_mte_plugin_init(void);
int she_cheri_mte_seal_cap(const char *region_tag, uint64_t base_addr, size_t len, char *out_cap_hex, size_t sz);

#endif /* MOD_CHERI_MTE_H */
