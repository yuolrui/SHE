#ifndef MOD_YANG_MILLS_H
#define MOD_YANG_MILLS_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_YM_MAX_FLUX 4

typedef struct she_yang_mills_flux_s {
    char flux_id[32];
    uint32_t gauge_rank;
    uint64_t bw_gbps;
    char state[24];
} she_yang_mills_flux_t;

typedef struct she_yang_mills_state_s {
    char router_id[48];
    uint64_t flux_confined;
    uint64_t gauge_violations;
    uint32_t last_gauge_rank;
    uint64_t last_bw_gbps;
    char last_flux_id[32];
    she_yang_mills_flux_t fluxes[SHE_YM_MAX_FLUX];
} she_yang_mills_state_t;

she_plugin_t *mod_yang_mills_plugin_init(void);
int she_yang_mills_confine(const char *flux_id, uint32_t gauge_rank, uint64_t *out_bw_gbps);

#endif /* MOD_YANG_MILLS_H */
