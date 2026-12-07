#ifndef MOD_OMEGA_PROVER_H
#define MOD_OMEGA_PROVER_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_OMEGA_MAX_AXIOMS 4

typedef struct she_omega_axiom_s {
    char axiom_id[32];
    uint64_t ord_epoch;
    uint32_t fixed_depth;
    char cert_hex[65];
} she_omega_axiom_t;

typedef struct she_omega_prover_state_s {
    char prover_id[48];
    uint64_t proofs_fixed;
    uint64_t paradox_traps;
    uint64_t last_ord_epoch;
    char last_axiom_id[32];
    char last_cert_hex[65];
    she_omega_axiom_t axioms[SHE_OMEGA_MAX_AXIOMS];
} she_omega_prover_state_t;

she_plugin_t *mod_omega_prover_plugin_init(void);
int she_omega_induct_prove(const char *axiom_id, uint64_t ord_epoch, char *out_cert_hex, size_t sz);

#endif /* MOD_OMEGA_PROVER_H */
