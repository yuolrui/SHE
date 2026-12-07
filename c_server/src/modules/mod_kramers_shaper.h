#ifndef MOD_KRAMERS_SHAPER_H
#define MOD_KRAMERS_SHAPER_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_KRAMERS_MAX_BANDS 4

typedef struct she_kramers_band_s {
    uint32_t band_id;
    uint32_t group_index_milli;
    uint64_t bw_thz;
    char state[24];
} she_kramers_band_t;

typedef struct she_kramers_shaper_state_s {
    char shaper_id[48];
    uint64_t waves_shaped;
    uint64_t dispersion_faults;
    uint32_t last_band_id;
    uint32_t last_group_index_milli;
    uint64_t last_bw_thz;
    she_kramers_band_t bands[SHE_KRAMERS_MAX_BANDS];
} she_kramers_shaper_state_t;

she_plugin_t *mod_kramers_shaper_plugin_init(void);
int she_kramers_shape_wave(uint32_t band_id, uint32_t group_index_milli, uint64_t *out_bw_thz);

#endif /* MOD_KRAMERS_SHAPER_H */
