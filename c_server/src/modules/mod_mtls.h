#ifndef MOD_MTLS_H
#define MOD_MTLS_H

#include <stddef.h>
#include <stdint.h>
#include "modules/she_plugin.h"

typedef struct {
    char trust_domain[128];
    char ca_subject[128];
    int require_client_cert;
    int ocsp_stapling_enabled;
    uint64_t certs_verified;
    uint64_t certs_rejected;
    char last_subject[128];
    char last_spiffe_id[128];
    char last_sha256_fp[65];
} she_mtls_state_t;

/* Plugin initialization */
she_plugin_t *mod_mtls_plugin_init(void);

/* Record a real OpenSSL mTLS handshake verification outcome */
void she_mtls_record_handshake(int verified, const char *subject,
                               const char *spiffe_id, const char *sha256_fp);

/* Verify a SPIFFE/X.509 client certificate identity using OpenSSL SHA-256 */
int she_ssl_verify_mtls_client_cert(const char *spiffe_id, char *out_fingerprint, size_t fp_buf_sz);

#endif /* MOD_MTLS_H */
