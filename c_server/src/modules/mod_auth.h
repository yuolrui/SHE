#ifndef MOD_AUTH_H
#define MOD_AUTH_H

#include "modules/she_plugin.h"

she_plugin_t *mod_auth_plugin_init(void);
int mod_auth_verify_request(she_server_t *srv, she_connection_t *con);
void mod_auth_send_401(she_server_t *srv, she_connection_t *con);
int mod_auth_is_public_probe(const char *uri);

#endif /* MOD_AUTH_H */
