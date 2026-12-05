#ifndef MOD_OORT_LENS_H
#define MOD_OORT_LENS_H

#include <stdint.h>
#include "modules/she_plugin.h"

#define SHE_OORT_MAX_BEACONS 4

typedef struct she_oort_beacon_s {
    char beacon_id[32];
    uint32_t arcsec_offset;
    uint64_t snr_db;
    char state[24];
} she_oort_beacon_t;

typedef struct she_oort_lens_state_s {
    char tracker_id[48];
    uint64_t alignments_locked;
    uint64_t doppler_rejects;
    uint32_t last_arcsec_offset;
    uint64_t last_snr_db;
    char last_beacon_id[32];
    she_oort_beacon_t beacons[SHE_OORT_MAX_BEACONS];
} she_oort_lens_state_t;

she_plugin_t *mod_oort_lens_plugin_init(void);
int she_oort_lens_align(const char *beacon_id, uint32_t arcsec_offset, uint64_t *out_snr_db);

#endif /* MOD_OORT_LENS_H */
