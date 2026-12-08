#ifndef MOD_BISIM_GUARD_H
#define MOD_BISIM_GUARD_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_BISIM_MAX_STREAMS 4

typedef struct she_bisim_stream_s {
    char stream_id[32];
    uint64_t coind_epoch;
    uint32_t guard_depth;
    char proof_hex[65];
} she_bisim_stream_t;

typedef struct she_bisim_guard_state_s {
    char verifier_id[48];
    uint64_t bisims_proved;
    uint64_t guard_violations;
    uint64_t last_coind_epoch;
    char last_stream_id[32];
    char last_proof_hex[65];
    she_bisim_stream_t streams[SHE_BISIM_MAX_STREAMS];
} she_bisim_guard_state_t;

she_plugin_t *mod_bisim_guard_plugin_init(void);
int she_bisim_guard_prove(const char *stream_id, uint64_t coind_epoch, char *out_proof_hex, size_t sz);

#endif /* MOD_BISIM_GUARD_H */
