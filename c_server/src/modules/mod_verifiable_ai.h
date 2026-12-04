#ifndef MOD_VERIFIABLE_AI_H
#define MOD_VERIFIABLE_AI_H

#include <stdint.h>
#include <stddef.h>
#include "modules/she_plugin.h"

#define SHE_VERIFIABLE_AI_MAX_RECEIPTS 4

typedef struct {
    uint64_t seq;
    char model_id[32];
    char prompt_hash[32];
    char receipt_hex[65];
} she_ai_receipt_t;

typedef struct {
    char prover_id[48];
    uint64_t receipts_issued;
    uint64_t receipts_rejected;
    char last_model_id[32];
    char latest_receipt_hex[65];
    she_ai_receipt_t receipts[SHE_VERIFIABLE_AI_MAX_RECEIPTS];
} she_verifiable_ai_state_t;

int she_verifiable_ai_attest(const char *model_id, const char *prompt_hash, char *out_receipt_hex, size_t sz);
she_plugin_t *mod_verifiable_ai_plugin_init(void);

#endif
