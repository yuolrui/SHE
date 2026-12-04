#ifndef MOD_THERMAL_GUARD_H
#define MOD_THERMAL_GUARD_H

#include <stdint.h>
#include <stddef.h>
#include "modules/she_plugin.h"

#define SHE_THERMAL_GUARD_MAX_RACKS 4

typedef struct {
    uint32_t rack_id;
    uint32_t temp_mc;
    uint32_t watts;
    char action[28];
} she_thermal_rack_t;

typedef struct {
    char guard_id[48];
    uint64_t telemetry_checks;
    uint64_t throttle_triggers;
    uint64_t fault_halts;
    uint32_t last_rack_id;
    char last_action[28];
    she_thermal_rack_t racks[SHE_THERMAL_GUARD_MAX_RACKS];
} she_thermal_guard_state_t;

int she_thermal_guard_check(uint32_t rack_id, uint32_t temp_mc, uint32_t watts, char *out_action, size_t a_sz);
she_plugin_t *mod_thermal_guard_plugin_init(void);

#endif
