#include "ntp.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define NTP_EPOCH_OFFSET 2208988800ULL
#define MIN_VALID_TIME   1704067200ULL /* 2024-01-01 */

static pthread_t    g_tid;
static volatile int g_running = 0;
static volatile int g_synced  = 0;

static int ntp_query_once(const char *host)
{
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
            uint32_t sec_be;
            memcpy(&sec_be, pkt + 40, 4);
            uint64_t ntp_sec = (uint64_t)ntohl(sec_be);
            if (ntp_sec > NTP_EPOCH_OFFSET) {
                uint64_t unix_sec = ntp_sec - NTP_EPOCH_OFFSET;
                if (unix_sec >= MIN_VALID_TIME) {
                    struct timespec ts = { .tv_sec = (time_t)unix_sec, .tv_nsec = 0 };
                    if (clock_settime(CLOCK_REALTIME, &ts) == 0) {
                        g_synced = 1;
                        ok = 0;
                        struct tm tm;
                        gmtime_r(&ts.tv_sec, &tm);
                        printf("[ntp] synced UTC %04d-%02d-%02d %02d:%02d:%02d\n",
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
    static const char *servers[] = { "pool.ntp.org", "time.google.com", "time.cloudflare.com" };
    int idx = 0;

    while (g_running) {
        if (ntp_query_once(servers[idx]) == 0) {
            for (int i = 0; i < 21600 && g_running; i++) sleep(1); /* 6h */
        } else {
            idx = (idx + 1) % 3;
            for (int i = 0; i < 15 && g_running; i++) sleep(1);    /* 15s */
        }
    }
    return NULL;
}

int ntp_start(void)
{
    if (g_running) return 0;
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
