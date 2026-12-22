#ifndef MOD_FASTCGI_H
#define MOD_FASTCGI_H

#include "modules/she_plugin.h"
#include "core/she_buffer.h"
#include <stdint.h>
#include <stddef.h>
#include <time.h>

typedef struct she_server she_server_t;
typedef struct she_connection she_connection_t;

#define FCGI_VERSION_1           1
#define FCGI_BEGIN_REQUEST       1
#define FCGI_ABORT_REQUEST       2
#define FCGI_END_REQUEST         3
#define FCGI_PARAMS              4
#define FCGI_STDIN               5
#define FCGI_STDOUT              6
#define FCGI_STDERR              7
#define FCGI_DATA                8
#define FCGI_GET_VALUES          9
#define FCGI_GET_VALUES_RESULT  10
#define FCGI_UNKNOWN_TYPE       11

#define FCGI_RESPONDER           1
#define FCGI_AUTHORIZER          2
#define FCGI_FILTER              3

#define FCGI_REQUEST_COMPLETE    0
#define FCGI_CANT_MPX_CONN       1
#define FCGI_OVERLOADED          2
#define FCGI_UNKNOWN_ROLE        3

typedef struct {
    uint8_t version;
    uint8_t type;
    uint16_t requestId;
    uint16_t contentLength;
    uint8_t paddingLength;
    uint8_t reserved;
} __attribute__((packed)) fcgi_header_t;

typedef struct {
    uint16_t role;
    uint8_t flags;
    uint8_t reserved[5];
} __attribute__((packed)) fcgi_begin_request_body_t;

typedef struct {
    uint32_t appStatus;
    uint8_t protocolStatus;
    uint8_t reserved[3];
} __attribute__((packed)) fcgi_end_request_body_t;

she_plugin_t *mod_fastcgi_plugin_init(void);

void she_fastcgi_cleanup_connection(she_server_t *srv, she_connection_t *con);
int she_fastcgi_check_timeout(she_server_t *srv, she_connection_t *con, time_t now, int timeout_sec);

int she_fastcgi_encode_param(she_buffer_t *b, const char *name, const char *value);
int she_fastcgi_build_request_stream(const she_server_t *srv, const she_connection_t *con,
                                     uint16_t request_id, she_buffer_t *out_stream);
#define SHE_FCGI_MAX_BACKENDS 16

typedef struct {
    char host[128];
    char port[16];
    char addr[152];
} she_fcgi_backend_spec_t;

int she_fastcgi_parse_backend_list(const char *raw_list,
                                   she_fcgi_backend_spec_t *out, int max_out);

int she_fastcgi_parse_cgi_response(const char *raw, size_t len,
                                   int *status_out, char *reason_out, size_t reason_max,
                                   char *hdrs_out, size_t hdrs_max,
                                   const char **body_out, size_t *body_len_out);

#endif /* MOD_FASTCGI_H */
