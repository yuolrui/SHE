#ifndef MOD_MARTINLOF_KERNEL_H
#define MOD_MARTINLOF_KERNEL_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_ML_MAX_JUDGMENTS 4

typedef struct she_martinlof_judgment_s {
    char term_id[32];
    uint64_t univ_epoch;
    uint32_t universe_level;
    char proof_hex[65];
} she_martinlof_judgment_t;

typedef struct she_martinlof_kernel_state_s {
    char prover_id[48];
    uint64_t terms_checked;
    uint64_t universe_violations;
    uint64_t last_univ_epoch;
    char last_term_id[32];
    char last_proof_hex[65];
    she_martinlof_judgment_t judgments[SHE_ML_MAX_JUDGMENTS];
} she_martinlof_kernel_state_t;

she_plugin_t *mod_martinlof_kernel_plugin_init(void);
int she_martinlof_check(const char *term_id, uint64_t univ_epoch, char *out_proof_hex, size_t sz);

#endif /* MOD_MARTINLOF_KERNEL_H */
