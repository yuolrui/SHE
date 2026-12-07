#ifndef MOD_LEAN_PROVER_H
#define MOD_LEAN_PROVER_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_LEAN_MAX_THEOREMS 4

typedef struct she_lean_theorem_s {
    char theorem_id[32];
    uint64_t proof_steps;
    uint32_t axioms_used;
    char cert_hex[65];
} she_lean_theorem_t;

typedef struct she_lean_prover_state_s {
    char prover_id[48];
    uint64_t theorems_proved;
    uint64_t unsound_blocked;
    uint64_t last_proof_steps;
    char last_theorem_id[32];
    char last_cert_hex[65];
    she_lean_theorem_t theorems[SHE_LEAN_MAX_THEOREMS];
} she_lean_prover_state_t;

she_plugin_t *mod_lean_prover_plugin_init(void);
int she_lean_prover_check(const char *theorem_id, uint64_t proof_steps, char *out_cert_hex, size_t sz);

#endif /* MOD_LEAN_PROVER_H */
