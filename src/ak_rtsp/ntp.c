#include "ntp.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define NTP_EPOCH_OFFSET 2208988800ULL
#define MIN_VALID_TIME   1704067200ULL /* 2024-01-01 */

static pthread_mutex_t g_cfg_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_t       g_tid;
static volatile int    g_running  = 0;
static volatile int    g_synced   = 0;
static volatile int    g_resync   = 0;
static char            g_server[64] = "";
static char            g_tz[64]     = "UTC0";

int ntp_valid_token(const char *s)
{
    if (!s || !s[0]) return 0;
    size_t len = strlen(s);
    if (len >= 64) return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c <= 0x20 || c >= 0x7f) return 0;
    }
    return 1;
}

void ntp_set_server(const char *host)
{
    pthread_mutex_lock(&g_cfg_lock);
    if (!host || !host[0] || strcmp(host, "-") == 0)
        g_server[0] = '\0';
    else
        snprintf(g_server, sizeof(g_server), "%s", host);
    g_resync = 1;
    pthread_mutex_unlock(&g_cfg_lock);
}

void ntp_get_server(char *out, size_t cap)
{
    if (!out || !cap) return;
    pthread_mutex_lock(&g_cfg_lock);
    snprintf(out, cap, "%s", g_server);
    pthread_mutex_unlock(&g_cfg_lock);
}

void ntp_set_tz(const char *tz)
{
    pthread_mutex_lock(&g_cfg_lock);
    if (!tz || !tz[0] || strcmp(tz, "-") == 0)
        snprintf(g_tz, sizeof(g_tz), "UTC0");
    else
        snprintf(g_tz, sizeof(g_tz), "%s", tz);
    setenv("TZ", g_tz, 1);
    tzset();
    pthread_mutex_unlock(&g_cfg_lock);
}

void ntp_get_tz(char *out, size_t cap)
{
    if (!out || !cap) return;
    pthread_mutex_lock(&g_cfg_lock);
    snprintf(out, cap, "%s", g_tz);
    pthread_mutex_unlock(&g_cfg_lock);
}

static int ntp_query_once(const char *host)
{
    if (!host || !host[0]) return -1;

    struct addrinfo hints = { 0 }, *res = NULL;
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(host, "123", &hints, &res) != 0 || !res)
        return -1;

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { freeaddrinfo(res); return -1; }

    struct timeval tv = { 3, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    uint8_t pkt[48];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0x23; /* LI=0, VN=4, Mode=3 (client) */

    int ok = -1;
    if (sendto(fd, pkt, sizeof(pkt), 0, res->ai_addr, res->ai_addrlen) == sizeof(pkt)) {
        ssize_t n = recv(fd, pkt, sizeof(pkt), 0);
        if (n >= 48) {
            uint8_t li      = (pkt[0] >> 6) & 0x03;
            uint8_t mode    = pkt[0] & 0x07;
            uint8_t stratum = pkt[1];
            uint32_t sec_be, frac_be;
            memcpy(&sec_be,  pkt + 40, 4);
            memcpy(&frac_be, pkt + 44, 4);
            uint64_t ntp_sec  = (uint64_t)ntohl(sec_be);
            uint64_t ntp_frac = (uint64_t)ntohl(frac_be);

            if (li != 3 && mode == 4 && stratum >= 1 && stratum <= 15 &&
                ntp_sec > NTP_EPOCH_OFFSET) {
                uint64_t unix_sec = ntp_sec - NTP_EPOCH_OFFSET;
                if (unix_sec >= MIN_VALID_TIME) {
                    long nsec = (long)((ntp_frac * 1000000000ULL) >> 32);
                    struct timespec ts = { .tv_sec = (time_t)unix_sec, .tv_nsec = nsec };
                    if (clock_settime(CLOCK_REALTIME, &ts) == 0) {
                        g_synced = 1;
                        ok = 0;
                        struct tm tm;
                        gmtime_r(&ts.tv_sec, &tm);
                        printf("[ntp] synced from %s (stratum=%u) UTC %04d-%02d-%02d %02d:%02d:%02d\n",
                               host, stratum,
                               tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                               tm.tm_hour, tm.tm_min, tm.tm_sec);
                    }
                }
            }
        }
    }

    close(fd);
    freeaddrinfo(res);
    return ok;
}

static void *ntp_loop(void *arg)
{
    (void)arg;
    static const char *defaults[] = { "pool.ntp.org", "time.google.com", "time.cloudflare.com" };
    int idx = 0;

    while (g_running) {
        g_resync = 0;
        char custom[64];
        ntp_get_server(custom, sizeof(custom));

        int synced = 0;
        if (custom[0] && ntp_query_once(custom) == 0) {
            synced = 1;
        } else if (ntp_query_once(defaults[idx]) == 0) {
            synced = 1;
        }

        if (synced) {
            for (int i = 0; i < 21600 && g_running && !g_resync; i++) sleep(1); /* 6h */
        } else {
            idx = (idx + 1) % 3;
            for (int i = 0; i < 15 && g_running && !g_resync; i++) sleep(1);    /* 15s */
        }
    }
    return NULL;
}

int ntp_start(void)
{
    if (g_running) return 0;
    ntp_set_tz(g_tz);
    g_running = 1;
    if (pthread_create(&g_tid, NULL, ntp_loop, NULL) != 0) {
        g_running = 0;
        return -1;
    }
    return 0;
}

void ntp_stop(void)
{
    if (!g_running) return;
    g_running = 0;
    pthread_join(g_tid, NULL);
}

int ntp_is_synced(void)
{
    return g_synced || (uint64_t)time(NULL) >= MIN_VALID_TIME;
}
