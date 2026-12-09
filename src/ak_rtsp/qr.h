#pragma once
/* LEO build17: Wi-Fi setup by QR code (see qr.c) */
int         qr_wifi_start(int timeout_s);   /* 0 started, 1 already running, -1 error */
int         qr_apply_wifi_async(const char *ssid, const char *pass, int hidden); /* 0 started, 1 busy, <0 err */
void        qr_cancel(void);
int         qr_running(void);
const char *qr_status(void);
