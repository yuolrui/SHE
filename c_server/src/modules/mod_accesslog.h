#ifndef MOD_ACCESSLOG_H
#define MOD_ACCESSLOG_H

#include "modules/she_plugin.h"

plugin_t *mod_accesslog_plugin_init(void);

/* Reopen access log file descriptor cleanly for zero-downtime SIGHUP logrotate */
int she_accesslog_reopen(void);

#endif /* MOD_ACCESSLOG_H */
