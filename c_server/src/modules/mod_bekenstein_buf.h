#ifndef MOD_BEKENSTEIN_BUF_H
#define MOD_BEKENSTEIN_BUF_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_BEK_MAX_RINGS 4

typedef struct she_bekenstein_ring_s {
    uint32_t ring_id;
    uint32_t entropy_bits;
    uint64_t retained_pkts;
    char state[24];
} she_bekenstein_ring_t;

typedef struct she_bekenstein_buf_state_s {
    char buffer_id[48];
    uint64_t absorptions_total;
    uint64_t horizon_overflows;
    uint32_t last_ring_id;
    uint32_t last_entropy_bits;
    uint64_t last_retained_pkts;
    she_bekenstein_ring_t rings[SHE_BEK_MAX_RINGS];
} she_bekenstein_buf_state_t;

she_plugin_t *mod_bekenstein_buf_plugin_init(void);
int she_bekenstein_absorb(uint32_t ring_id, uint32_t entropy_bits, uint64_t *out_retained_pkts);

#endif /* MOD_BEKENSTEIN_BUF_H */
