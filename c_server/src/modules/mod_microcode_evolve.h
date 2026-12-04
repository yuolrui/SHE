#ifndef MOD_MICROCODE_EVOLVE_H
#define MOD_MICROCODE_EVOLVE_H

#include <stdint.h>
#include <stddef.h>
#include "modules/she_plugin.h"

#define SHE_MICROCODE_MAX_STAGES 4

typedef struct {
    char stage_name[32];
    uint32_t target_ps;
    uint32_t gates_synthesized;
    char bitstream_hex[65];
} she_microcode_stage_t;

typedef struct {
    char synth_id[48];
    uint64_t generations_verified;
    uint64_t unsafe_rejected;
    uint32_t last_target_ps;
    char last_stage_name[32];
    char last_bitstream_hex[65];
    she_microcode_stage_t stages[SHE_MICROCODE_MAX_STAGES];
} she_microcode_evolve_state_t;

int she_microcode_evolve(const char *stage_name, uint32_t target_ps, char *out_bitstream_hex, size_t sz);
she_plugin_t *mod_microcode_evolve_plugin_init(void);

#endif
