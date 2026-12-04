#ifndef MOD_CXL_RDMA_H
#define MOD_CXL_RDMA_H

#include <stdint.h>
#include <stddef.h>
#include "modules/she_plugin.h"

#define SHE_CXL_RDMA_MAX_BRIDGES 4

typedef struct {
    uint32_t bridge_id;
    uint32_t src_pool;
    uint32_t remote_rack;
    uint64_t bytes_bridged;
    uint32_t rtt_ns;
    uint64_t coherent_rkey;
} she_cxl_rdma_bridge_t;

typedef struct {
    char bridge_fabric[40];
    uint32_t link_gbps;
    uint64_t total_transfers;
    uint64_t total_bytes_bridged;
    uint64_t last_rkey;
    she_cxl_rdma_bridge_t bridges[SHE_CXL_RDMA_MAX_BRIDGES];
} she_cxl_rdma_state_t;

int she_cxl_rdma_bridge_page(uint32_t src_pool, uint32_t remote_rack, uint64_t bytes, uint64_t *out_rdma_rkey, uint32_t *out_rtt_ns);
she_plugin_t *mod_cxl_rdma_plugin_init(void);

#endif /* MOD_CXL_RDMA_H */
