#ifndef MOD_BIO_QUORUM_H
#define MOD_BIO_QUORUM_H

#include <stdint.h>
#include <stddef.h>
#include "modules/she_plugin.h"

#define SHE_BIO_QUORUM_MAX_OPS 4

typedef struct {
    char op_id[36];
    uint32_t signers;
    char seal_hex[65];
} she_bio_quorum_op_t;

typedef struct {
    char governor_id[48];
    uint64_t ops_authorized;
    uint64_t ops_denied;
    uint32_t last_signers;
    char last_op_id[36];
    char last_seal_hex[65];
    she_bio_quorum_op_t ops[SHE_BIO_QUORUM_MAX_OPS];
} she_bio_quorum_state_t;

int she_bio_quorum_authorize(const char *op_id, uint32_t signers, char *out_seal_hex, size_t sz);
she_plugin_t *mod_bio_quorum_plugin_init(void);

#endif
