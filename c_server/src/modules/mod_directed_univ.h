#ifndef MOD_DIRECTED_UNIV_H
#define MOD_DIRECTED_UNIV_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_DIRECTED_MAX_CATS 4

typedef struct she_directed_cat_s {
    char cat_id[32];
    uint64_t epoch;
    uint32_t hom_dim;
    char proof_hex[65];
} she_directed_cat_t;

typedef struct she_directed_univ_state_s {
    char prover_id[48];
    uint64_t functors_proved;
    uint64_t functor_violations;
    uint64_t last_epoch;
    char last_cat_id[32];
    char last_proof_hex[65];
    she_directed_cat_t categories[SHE_DIRECTED_MAX_CATS];
} she_directed_univ_state_t;

she_plugin_t *mod_directed_univ_plugin_init(void);
int she_directed_univalence_prove(const char *cat_id, uint64_t epoch, char *out_proof_hex, size_t sz);

#endif /* MOD_DIRECTED_UNIV_H */
