#ifndef MOD_HAWKING_PAGE_H
#define MOD_HAWKING_PAGE_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_HAWKING_MAX_HORIZONS 4

typedef struct she_hawking_horizon_s {
    uint32_t horizon_id;
    uint32_t temp_mk;
    uint64_t bulk_mpps;
    char state[28];
} she_hawking_horizon_t;

typedef struct she_hawking_page_state_s {
    char balancer_id[48];
    uint64_t phase_shifts_total;
    uint64_t thermal_collapses;
    uint32_t last_horizon_id;
    uint32_t last_temp_mk;
    uint64_t last_bulk_mpps;
    she_hawking_horizon_t horizons[SHE_HAWKING_MAX_HORIZONS];
} she_hawking_page_state_t;

she_plugin_t *mod_hawking_page_plugin_init(void);
int she_hawking_balance(uint32_t horizon_id, uint32_t temp_mk, uint64_t *out_bulk_mpps);

#endif /* MOD_HAWKING_PAGE_H */
