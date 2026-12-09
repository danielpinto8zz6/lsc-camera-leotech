#pragma once
#include <stddef.h>

int  ntp_start(void);
void ntp_stop(void);
int  ntp_is_synced(void);

int  ntp_valid_token(const char *s);
void ntp_set_server(const char *host); /* empty or "-" = built-in defaults */
void ntp_get_server(char *out, size_t cap);
void ntp_set_tz(const char *tz);       /* POSIX TZ string, e.g. "UTC0" */
void ntp_get_tz(char *out, size_t cap);
