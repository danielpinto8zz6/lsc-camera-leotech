#include "motion.h"
#include "ak_rtsp.h"
#include "night.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* Use the 640x360 sub-channel Y plane (g_vi_sub_bufs[0]), which is proven
 * active by /api/frame and qr.c. Divide into a 16x9 grid of 40x40 blocks,
 * subsampled every 4th pixel (10x10 = 100 samples per block). */
#define SUB_W       640
#define SUB_H       360
#define BLOCK_W     40
#define BLOCK_H     40
#define GRID_W      (SUB_W / BLOCK_W)  /* 16 */
#define GRID_H      (SUB_H / BLOCK_H)  /* 9  */
#define N_BLOCKS    (GRID_W * GRID_H)  /* 144 */
#define POLL_US     200000             /* 5 Hz */

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_t       g_tid;
static volatile int    g_running     = 0;
static volatile int    g_detected    = 0;

static int       g_enabled           = 1;
static int       g_sensitivity       = 50;
static int       g_hold_sec          = 10;
static long long g_suppress_until_ms = 0;

static long long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

static void compute_blocks(const uint8_t *y, uint8_t out[N_BLOCKS])
{
    for (int gy = 0; gy < GRID_H; gy++) {
        int y0 = gy * BLOCK_H;
        for (int gx = 0; gx < GRID_W; gx++) {
            int x0 = gx * BLOCK_W;
            uint32_t sum = 0;
            for (int py = 0; py < BLOCK_H; py += 4) {
                const uint8_t *row = y + (y0 + py) * SUB_W + x0;
                for (int px = 0; px < BLOCK_W; px += 4)
                    sum += row[px];
            }
            out[gy * GRID_W + gx] = (uint8_t)(sum / 100u);
        }
    }
}

static void *motion_loop(void *arg)
{
    (void)arg;
    uint8_t  bg[N_BLOCKS];
    uint8_t  cur[N_BLOCKS];
    uint8_t  active[N_BLOCKS];
    int      have_bg       = 0;
    int      consec        = 0;
    long long last_mot_ms  = 0;

    printf("[motion] detector started (640x360 sub channel, 16x9 grid)\n");

    while (g_running) {
        usleep(POLL_US);

        pthread_mutex_lock(&g_lock);
        int       en       = g_enabled;
        int       sens     = g_sensitivity;
        int       hold     = g_hold_sec;
        long long sup_end  = g_suppress_until_ms;
        pthread_mutex_unlock(&g_lock);

        if (!en || !g_vi_sub_bufs[0] ||
            g_vi_sub_buf_sizes[0] < (uint32_t)(SUB_W * SUB_H)) {
            have_bg = 0;
            consec  = 0;
            if (g_detected) {
                g_detected = 0;
                printf("[motion] cleared (disabled)\n");
            }
            continue;
        }

        long long now = now_ms();
        if (now < sup_end) {
            have_bg = 0;
            consec  = 0;
            if (g_detected && now - last_mot_ms >= (long long)hold * 1000LL) {
                g_detected = 0;
                printf("[motion] cleared\n");
            }
            continue;
        }

        compute_blocks((const uint8_t *)g_vi_sub_bufs[0], cur);

        if (!have_bg) {
            memcpy(bg, cur, sizeof(bg));
            have_bg = 1;
            continue;
        }

        /* Compute global mean luma shift so AE steps / AC flicker / IR shifts
         * cancel out and only local changes remain. */
        int sum_delta = 0;
        for (int i = 0; i < N_BLOCKS; i++)
            sum_delta += (int)cur[i] - (int)bg[i];
        int mean_delta = sum_delta / N_BLOCKS;

        /* Thresholds scaled by sensitivity (1..100). */
        int diff_thresh = 50 - (sens * 38) / 100; /* sens=50 -> 31, sens=100 -> 12 */
        int min_blocks  = 14 - (sens * 11) / 100; /* sens=50 -> 8,  sens=100 -> 3  */
        if (diff_thresh < 10) diff_thresh = 10;
        if (min_blocks < 3)   min_blocks  = 3;

        /* Night / IR mode has higher sensor gain and luma noise; raise
         * thresholds so static dark scenes don't keep re-triggering. */
        int is_night = night_is_night();
        if (is_night) {
            diff_thresh += 12;
            min_blocks  += 2;
        }

        /* Reject massive global scene changes (e.g. light switch, day/night) */
        if (abs(mean_delta) > 25) {
            memcpy(bg, cur, sizeof(bg));
            consec = 0;
            continue;
        }

        int max_diff = 0;
        memset(active, 0, sizeof(active));
        for (int i = 0; i < N_BLOCKS; i++) {
            int d = abs(((int)cur[i] - (int)bg[i]) - mean_delta);
            if (d > max_diff) max_diff = d;
            if (d > diff_thresh)
                active[i] = 1;
        }

        /* Require spatial clustering: count only blocks with at least one
         * changed 4-neighbor, filtering isolated single-block sensor noise. */
        int clustered = 0;
        for (int gy = 0; gy < GRID_H; gy++) {
            for (int gx = 0; gx < GRID_W; gx++) {
                int idx = gy * GRID_W + gx;
                if (!active[idx]) continue;
                int nb = (gx > 0 && active[idx - 1]) ||
                         (gx + 1 < GRID_W && active[idx + 1]) ||
                         (gy > 0 && active[idx - GRID_W]) ||
                         (gy + 1 < GRID_H && active[idx + GRID_W]);
                if (nb) clustered++;
            }
        }

        /* Adapt background toward current frame (rounded to avoid truncation bias) */
        for (int i = 0; i < N_BLOCKS; i++)
            bg[i] = (uint8_t)(((int)bg[i] * 3 + (int)cur[i] + 2) / 4);

        if (clustered >= min_blocks) {
            if (++consec >= 4) {
                last_mot_ms = now;
                if (!g_detected) {
                    g_detected = 1;
                    printf("[motion] detected (clustered=%d/%d max_diff=%d mean_d=%d night=%d sens=%d)\n",
                           clustered, N_BLOCKS, max_diff, mean_delta, is_night, sens);
                }
            }
        } else {
            consec = 0;
            if (g_detected && now - last_mot_ms >= (long long)hold * 1000LL) {
                g_detected = 0;
                printf("[motion] cleared\n");
            }
        }
    }

    printf("[motion] detector stopped\n");
    return NULL;
}

int motion_start(void)
{
    if (g_running) return 0;
    g_running = 1;
    if (pthread_create(&g_tid, NULL, motion_loop, NULL) != 0) {
        perror("[motion] pthread_create");
        g_running = 0;
        return -1;
    }
    return 0;
}

void motion_stop(void)
{
    if (!g_running) return;
    g_running = 0;
    pthread_join(g_tid, NULL);
}

int motion_is_detected(void)
{
    return g_detected;
}

void motion_set_enabled(int en)
{
    pthread_mutex_lock(&g_lock);
    g_enabled = en ? 1 : 0;
    if (!g_enabled) g_detected = 0;
    pthread_mutex_unlock(&g_lock);
}

int motion_get_enabled(void)
{
    pthread_mutex_lock(&g_lock);
    int v = g_enabled;
    pthread_mutex_unlock(&g_lock);
    return v;
}

void motion_set_sensitivity(int sens)
{
    if (sens < 1) sens = 1;
    if (sens > 100) sens = 100;
    pthread_mutex_lock(&g_lock);
    g_sensitivity = sens;
    pthread_mutex_unlock(&g_lock);
}

int motion_get_sensitivity(void)
{
    pthread_mutex_lock(&g_lock);
    int v = g_sensitivity;
    pthread_mutex_unlock(&g_lock);
    return v;
}

void motion_set_hold_sec(int sec)
{
    if (sec < 3) sec = 3;
    if (sec > 300) sec = 300;
    pthread_mutex_lock(&g_lock);
    g_hold_sec = sec;
    pthread_mutex_unlock(&g_lock);
}

int motion_get_hold_sec(void)
{
    pthread_mutex_lock(&g_lock);
    int v = g_hold_sec;
    pthread_mutex_unlock(&g_lock);
    return v;
}

void motion_suppress_ms(int ms)
{
    if (ms <= 0) return;
    long long until = now_ms() + (long long)ms;
    pthread_mutex_lock(&g_lock);
    if (until > g_suppress_until_ms)
        g_suppress_until_ms = until;
    pthread_mutex_unlock(&g_lock);
}
