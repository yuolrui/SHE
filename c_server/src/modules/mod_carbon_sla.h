#ifndef MOD_CARBON_SLA_H
#define MOD_CARBON_SLA_H

#include <stdint.h>
#include <stddef.h>
#include "modules/she_plugin.h"

#define SHE_CARBON_SLA_MAX_REGIONS 4

typedef struct {
    char region[24];
    uint32_t gco2_kwh;
    uint32_t mw_allocated;
    char sla_tier[28];
} she_carbon_region_t;

typedef struct {
    char optimizer_id[48];
    uint64_t routing_decisions;
    uint64_t throttled_events;
    uint32_t avg_gco2_kwh;
    char last_region[24];
    char last_tier[28];
    she_carbon_region_t regions[SHE_CARBON_SLA_MAX_REGIONS];
} she_carbon_sla_state_t;

int she_carbon_sla_route(const char *region, uint32_t mw_budget, uint32_t *out_gco2_kwh, char *out_tier, size_t t_sz);
she_plugin_t *mod_carbon_sla_plugin_init(void);

#endif /* MOD_CARBON_SLA_H */
