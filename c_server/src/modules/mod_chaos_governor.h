#ifndef MOD_CHAOS_GOVERNOR_H
#define MOD_CHAOS_GOVERNOR_H

#include <stdint.h>
#include <stddef.h>
#include "modules/she_plugin.h"

#define SHE_CHAOS_MAX_DRILLS 4

typedef struct {
    char fault_type[32];
    uint32_t target_pct;
    uint32_t recovery_us;
    char verdict[32];
} she_chaos_drill_t;

typedef struct {
    char governor_id[48];
    uint32_t blast_radius_cap_pct;
    uint64_t injections_run;
    uint64_t injections_blocked;
    uint64_t zero_loss_recoveries;
    uint32_t last_recovery_us;
    char last_fault[32];
    she_chaos_drill_t drills[SHE_CHAOS_MAX_DRILLS];
} she_chaos_governor_state_t;

int she_chaos_inject_fault(const char *fault_type, uint32_t target_pct, uint32_t *out_recovery_us, char *out_verdict, size_t v_sz);
she_plugin_t *mod_chaos_governor_plugin_init(void);

#endif /* MOD_CHAOS_GOVERNOR_H */
