#ifndef MOD_SOVEREIGN_MIGRATE_H
#define MOD_SOVEREIGN_MIGRATE_H

#include <stdint.h>
#include <stddef.h>
#include "modules/she_plugin.h"

#define SHE_SOV_MIGRATE_MAX_CORRIDORS 4

typedef struct {
    char src_enclave[32];
    char dst_enclave[32];
    uint64_t migration_us;
    char attestation_mode[24];
} she_sov_corridor_t;

typedef struct {
    char mesh_id[48];
    uint64_t total_migrations;
    uint64_t rejected_migrations;
    uint64_t last_migration_us;
    char last_src[32];
    char last_dst[32];
    she_sov_corridor_t corridors[SHE_SOV_MIGRATE_MAX_CORRIDORS];
} she_sov_migrate_state_t;

int she_sovereign_migrate(const char *src_enclave, const char *dst_enclave, uint64_t *out_migration_us);
she_plugin_t *mod_sovereign_migrate_plugin_init(void);

#endif
