#ifndef MOD_RTL_EQUIV_H
#define MOD_RTL_EQUIV_H

#include <stdint.h>
#include <stddef.h>
#include "modules/she_plugin.h"

#define SHE_RTL_MAX_UNITS 4

typedef struct she_rtl_unit_s {
    char unit_id[32];
    uint64_t cycle_id;
    uint32_t gate_count;
    char digest_hex[65];
} she_rtl_unit_t;

typedef struct she_rtl_equiv_state_s {
    char verifier_id[48];
    uint64_t proofs_passed;
    uint64_t mismatches_trapped;
    uint64_t last_cycle_id;
    char last_unit_id[32];
    char last_digest_hex[65];
    she_rtl_unit_t units[SHE_RTL_MAX_UNITS];
} she_rtl_equiv_state_t;

she_plugin_t *mod_rtl_equiv_plugin_init(void);
int she_rtl_equiv_verify(const char *unit_id, uint64_t cycle_id, char *out_digest_hex, size_t sz);

#endif /* MOD_RTL_EQUIV_H */
