#ifndef MOD_THRESHOLD_BFT_H
#define MOD_THRESHOLD_BFT_H

#include <stdint.h>
#include <stddef.h>
#include "modules/she_plugin.h"

#define SHE_THRESHOLD_BFT_MAX_POPS 4

typedef struct {
    char epoch_id[48];
    uint32_t quorum;
    char sig_hex[65];
} she_bft_checkpoint_t;

typedef struct {
    char suite_id[48];
    uint64_t checkpoints_sealed;
    uint64_t checkpoints_rejected;
    uint32_t last_quorum;
    char last_epoch_id[48];
    char last_sig_hex[65];
    she_bft_checkpoint_t checkpoints[SHE_THRESHOLD_BFT_MAX_POPS];
} she_threshold_bft_state_t;

int she_threshold_bft_seal(const char *epoch_id, uint32_t quorum, char *out_sig_hex, size_t sz);
she_plugin_t *mod_threshold_bft_plugin_init(void);

#endif /* MOD_THRESHOLD_BFT_H */
