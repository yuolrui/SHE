#ifndef MOD_KELDYSH_BUF_H
#define MOD_KELDYSH_BUF_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_KELDYSH_MAX_CONTOURS 4

typedef struct she_keldysh_contour_s {
    uint32_t contour_id;
    uint32_t action_fj;
    uint64_t rate_mpps;
    char state[28];
} she_keldysh_contour_t;

typedef struct she_keldysh_buf_state_s {
    char buffer_id[48];
    uint64_t contours_buffered;
    uint64_t action_anomalies;
    uint32_t last_contour_id;
    uint32_t last_action_fj;
    uint64_t last_rate_mpps;
    she_keldysh_contour_t contours[SHE_KELDYSH_MAX_CONTOURS];
} she_keldysh_buf_state_t;

she_plugin_t *mod_keldysh_buf_plugin_init(void);
int she_keldysh_buffer(uint32_t contour_id, uint32_t action_fj, uint64_t *out_rate_mpps);

#endif /* MOD_KELDYSH_BUF_H */
