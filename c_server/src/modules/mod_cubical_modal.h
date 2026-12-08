#ifndef MOD_CUBICAL_MODAL_H
#define MOD_CUBICAL_MODAL_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_CUBICAL_MAX_MODALITIES 4

typedef struct she_cubical_modality_s {
    char modality_id[32];
    uint64_t epoch;
    uint32_t kan_dim;
    char proof_hex[65];
} she_cubical_modality_t;

typedef struct she_cubical_modal_state_s {
    char prover_id[48];
    uint64_t coherences_proved;
    uint64_t modality_faults;
    uint64_t last_epoch;
    char last_modality_id[32];
    char last_proof_hex[65];
    she_cubical_modality_t modalities[SHE_CUBICAL_MAX_MODALITIES];
} she_cubical_modal_state_t;

she_plugin_t *mod_cubical_modal_plugin_init(void);
int she_cubical_modal_prove(const char *modality_id, uint64_t epoch, char *out_proof_hex, size_t sz);

#endif /* MOD_CUBICAL_MODAL_H */
