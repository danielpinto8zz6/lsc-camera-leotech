#pragma once
/* Lightweight Wi-Fi / DHCP auto-recovery watchdog.
 *
 * Periodically checks wlan0 link, IPv4 address, and default-gateway
 * reachability (skipping whenever QR/web Wi-Fi setup is running). If offline
 * for ~2 minutes, renews DHCP first and escalates to restarting
 * wpa_supplicant + udhcpc with backoff. */

int  wifi_wd_start(void);
void wifi_wd_stop(void);
