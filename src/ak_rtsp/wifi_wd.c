#include "wifi_wd.h"
#include "qr.h"

#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#define WPA_CONF       "/etc/config/wpa_supplicant.conf"
#define WIFI_IFACE     "wlan0"
#define CHECK_INTERVAL 30
#define FAIL_THRESHOLD 4 /* ~2 minutes before first recovery action */

static pthread_t    g_tid;
static volatile int g_running = 0;

static void sleep_interruptible(int sec)
{
    for (int i = 0; i < sec && g_running; i++) sleep(1);
}

static int iface_has_link_and_ip(void)
{
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return 0;

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", WIFI_IFACE);

    int ok = 0;
    if (ioctl(s, SIOCGIFFLAGS, &ifr) == 0 &&
        (ifr.ifr_flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING)) {
        memset(&ifr, 0, sizeof(ifr));
        snprintf(ifr.ifr_name, IFNAMSIZ, "%s", WIFI_IFACE);
        if (ioctl(s, SIOCGIFADDR, &ifr) == 0) {
            struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_addr;
            if (sin->sin_addr.s_addr != 0) ok = 1;
        }
    }
    close(s);
    return ok;
}

static int read_default_gw(char *gw_out, size_t cap)
{
    FILE *f = fopen("/proc/net/route", "r");
    if (!f) return -1;

    char line[256];
    int found = -1;
    if (fgets(line, sizeof(line), f)) { /* skip header */
        while (fgets(line, sizeof(line), f)) {
            char iface[32];
            unsigned long dest = 0, gw = 0;
            if (sscanf(line, "%31s %lx %lx", iface, &dest, &gw) == 3) {
                if (strcmp(iface, WIFI_IFACE) == 0 && dest == 0 && gw != 0) {
                    struct in_addr a;
                    a.s_addr = (in_addr_t)gw;
                    if (inet_ntop(AF_INET, &a, gw_out, (socklen_t)cap)) {
                        found = 0;
                        break;
                    }
                }
            }
        }
    }
    fclose(f);
    return found;
}

static int arp_has_complete(const char *ip)
{
    FILE *f = fopen("/proc/net/arp", "r");
    if (!f) return 0;

    char line[256];
    int ok = 0;
    if (fgets(line, sizeof(line), f)) { /* skip header */
        while (fgets(line, sizeof(line), f)) {
            char aip[32], hw[32], dev[32];
            unsigned hwtype = 0, flags = 0;
            if (sscanf(line, "%31s 0x%x 0x%x %31s %*s %31s",
                       aip, &hwtype, &flags, hw, dev) == 5) {
                if (strcmp(aip, ip) == 0 && (flags & 0x2u)) {
                    ok = 1;
                    break;
                }
            }
        }
    }
    fclose(f);
    return ok;
}

static int gateway_reachable(const char *gw)
{
    /* Validate IPv4 text before passing to shell */
    struct in_addr tmp;
    if (inet_aton(gw, &tmp) == 0) return 0;

    char cmd[96];
    snprintf(cmd, sizeof(cmd), "ping -c 1 -W 2 %s >/dev/null 2>&1", gw);
    if (system(cmd) == 0) return 1;

    /* Even if a router drops ICMP echo, ping triggers ARP resolution on LAN */
    return arp_has_complete(gw);
}

static int wifi_is_healthy(void)
{
    if (!iface_has_link_and_ip()) return 0;
    char gw[32];
    if (read_default_gw(gw, sizeof(gw)) == 0)
        return gateway_reachable(gw);
    return 1;
}

static void recover_dhcp(void)
{
    printf("[wifi_wd] offline -> renewing DHCP on %s\n", WIFI_IFACE);
    int rc = system("killall udhcpc 2>/dev/null; sleep 1; "
                    "udhcpc -i " WIFI_IFACE " -x hostname:IPCamera >/dev/null 2>&1 &");
    (void)rc;
}

static void recover_wifi_full(void)
{
    printf("[wifi_wd] still offline -> restarting wpa_supplicant + udhcpc on %s\n", WIFI_IFACE);
    int rc = system("killall udhcpc 2>/dev/null; killall wpa_supplicant 2>/dev/null; sleep 2; "
                    "wpa_supplicant -Dnl80211 -i " WIFI_IFACE " -c " WPA_CONF " -B; "
                    "udhcpc -i " WIFI_IFACE " -x hostname:IPCamera >/dev/null 2>&1 &");
    (void)rc;
}

static void *wifi_wd_loop(void *arg)
{
    (void)arg;
    sleep_interruptible(60); /* allow initial boot association/DHCP */

    int fails    = 0;
    int restarts = 0;

    while (g_running) {
        if (qr_running() || access(WPA_CONF, F_OK) != 0) {
            fails = 0;
            restarts = 0;
            sleep_interruptible(CHECK_INTERVAL);
            continue;
        }

        if (wifi_is_healthy()) {
            if (fails > 0 || restarts > 0)
                printf("[wifi_wd] connectivity restored\n");
            fails = 0;
            restarts = 0;
            sleep_interruptible(CHECK_INTERVAL);
            continue;
        }

        fails++;
        if (fails >= FAIL_THRESHOLD) {
            if (restarts == 0) {
                recover_dhcp();
            } else {
                recover_wifi_full();
            }
            restarts++;
            fails = 0;

            int backoff = 60 << (restarts > 3 ? 3 : restarts); /* 120s, 240s, 480s */
            if (backoff > 600) backoff = 600;
            sleep_interruptible(backoff);
            continue;
        }

        sleep_interruptible(CHECK_INTERVAL);
    }

    return NULL;
}

int wifi_wd_start(void)
{
    if (g_running) return 0;
    g_running = 1;
    if (pthread_create(&g_tid, NULL, wifi_wd_loop, NULL) != 0) {
        g_running = 0;
        return -1;
    }
    printf("[wifi_wd] watchdog started\n");
    return 0;
}

void wifi_wd_stop(void)
{
    if (!g_running) return;
    g_running = 0;
    pthread_join(g_tid, NULL);
}
