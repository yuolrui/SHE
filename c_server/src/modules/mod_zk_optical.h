#ifndef MOD_ZK_OPTICAL_H
#define MOD_ZK_OPTICAL_H

#include <stdint.h>
#include <stddef.h>
#include "modules/she_plugin.h"

#define SHE_ZK_OPTICAL_MAX_LAMBDAS 4

typedef struct {
    uint32_t lambda_id;
    char band_nm[16];
    char policy_tag[32];
    uint32_t switch_ps;
    char proof_hex[65];
} she_zk_optical_lane_t;

typedef struct {
    char switch_id[48];
    uint64_t frames_proven;
    uint64_t proofs_rejected;
    uint32_t last_lambda_id;
    char last_policy_tag[32];
    char last_proof_hex[65];
    she_zk_optical_lane_t lanes[SHE_ZK_OPTICAL_MAX_LAMBDAS];
} she_zk_optical_state_t;

int she_zk_optical_route(uint32_t lambda_id, const char *policy_tag, char *out_proof_hex, size_t sz);
she_plugin_t *mod_zk_optical_plugin_init(void);

#endif
