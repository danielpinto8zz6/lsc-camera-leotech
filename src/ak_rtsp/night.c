#include <stdio.h>
#include <stdint.h>
#include <pthread.h>
#include <unistd.h>
#include <time.h>

#include "ak_ioctls.h"
#include "isp.h"
#include "ircut.h"
#include "ae.h"
#include "night.h"
#include "motion.h"

/* -------------------------------------------------------------------------
 * Auto day/night mode.
 *
 * Ghidra reverse-engineering of stock anyka_ipc (night_mode_check @
 * 0x0012583c, day_mode_check @ 0x00124aa0, driven by ht_night_mode_auto_th
 * @ 0x000d5abc) found it computes a synthetic "EV" from AE state
 * (ak_vpss_get_ev(): roughly gain_r/g/b * exposure_time) and compares
 * against config-driven thresholds from _ht_hw_settings.ini [night_mode]:
 *   ps_soft_day_to_night_lum   = 6,300,000  (day->night trigger)
 *   ps_soft_night_to_day_lum   = 2,000,000  (night->day trigger)
 *   ps_soft_day/night_check_frame_num = 10  (consecutive confirming samples)
 *   ps_soft_auto_lock_time_ms  = 60,000     (anti-flap lock after a switch)
 *
 * We don't reproduce ak_vpss_get_ev()'s exact formula/units, so reusing
 * anyka_ipc's literal threshold numbers would be meaningless here. Instead
 * this uses hw_exp directly as the EV proxy (gain stayed 1.0x in every
 * ak_rtsp AE capture so far, so hw_exp is already the dominant brightness
 * driver) — thresholds below are picked relative to each frame-rate
 * config's VTS ceiling (2284 day / 3426 night) and NEED HARDWARE
 * CALIBRATION, unlike the AE dead-band tuning which had ground truth to
 * reverse from. The debounce/hysteresis/lock-timer *structure* mirrors
 * stock; the numbers are a starting point, not a confirmed match.
 *
 * Fresh isp_hook capture confirmed the coordinated switch stock performs:
 * IR-cut solenoid + WB table +
 * AK_ISP_set_frame_rate({15,2284,8,15} day <-> {10,3426,8,10} night) all
 * change together.
 * ------------------------------------------------------------------------- */

#define DAY_FPS            15
#define DAY_VTS          2284
#define NIGHT_FPS          10
#define NIGHT_VTS        3426

/* hw_exp proxy thresholds — NEEDS CALIBRATION (see header comment above). */
#define NIGHT_TRIGGER_HW_EXP   3000  /* day, EV above this -> switch to night (approaching day VTS ceiling) */
#define DAY_TRIGGER_HW_EXP      800  /* night, EV below this -> switch to day */

#define CONFIRM_SAMPLES    10        /* matches stock's ps_soft_day/night_check_frame_num */
#define LOCK_MS         60000        /* matches stock's ps_soft_auto_lock_time_ms */
#define POLL_US        100000        /* 100ms, matches stock's ht_night_mode_auto_th cadence */

static volatile int g_night_running;
static pthread_t    g_night_tid;

/* Live-tunable thresholds + manual override, exposed for control.c. Same
 * whole-struct-copy convention as ae.c's g_tuning — see that file's comment
 * for why a mutex isn't used here. */
static night_tuning_t g_tuning = {
    .trigger_hw_exp  = NIGHT_TRIGGER_HW_EXP,
    .day_hw_exp      = DAY_TRIGGER_HW_EXP,
    .confirm_samples = CONFIRM_SAMPLES,
    .lock_ms         = LOCK_MS,
    .override        = NIGHT_MODE_AUTO,
};
/* control.c updates g_tuning from a different pthread than night_loop().
 * Protect the multi-field tuning snapshot and use a generation counter so a
 * manual DAY/NIGHT/AUTO change invalidates stale debounce/lock state. */
static pthread_mutex_t g_night_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned        g_mode_generation = 0;
static volatile int g_is_night = 0;  /* current actual state, boot = day */

static unsigned night_get_snapshot(night_tuning_t *out)
{
    unsigned generation;
    pthread_mutex_lock(&g_night_lock);
    *out = g_tuning;
    generation = g_mode_generation;
    pthread_mutex_unlock(&g_night_lock);
    return generation;
}

void night_get_tuning(night_tuning_t *out)
{
    (void)night_get_snapshot(out);
}
void night_set_tuning(const night_tuning_t *in)
{
    pthread_mutex_lock(&g_night_lock);
    if (g_tuning.override != in->override)
        ++g_mode_generation;
    g_tuning = *in;
    pthread_mutex_unlock(&g_night_lock);
}
int  night_is_night(void) { return g_is_night; }

static uint32_t compute_ev(uint32_t hw_exp, uint32_t hw_sgain, uint32_t hw_isp)
{
    uint32_t sgain = hw_sgain >= 256 ? hw_sgain : 256;
    uint32_t isp   = hw_isp   >= 256 ? hw_isp   : 256;
    uint64_t ev    = ((uint64_t)hw_exp * sgain * isp) >> 16;
    return ev > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uint32_t)ev;
}

static long long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void set_frame_rate(int fps, int vts)
{
    uint32_t frame_rate[4] = { (uint32_t)fps, (uint32_t)vts, 8, (uint32_t)fps };
    isp_tunnel(ISP_INNER_SET_FRAME_RATE, frame_rate);
    uint32_t sensor_fps[4] = { (uint32_t)fps, 0, 0, (uint32_t)fps };
    isp_tunnel(ISP_INNER_SET_SENSOR_FPS, sensor_fps);

    /* SET_FRAME_RATE appears to reset the exposure attr's dead-band/speed
     * fields (exp_stable_range/exp_hold_range/exp_speed) back to their
     * sensor_isp.conf hardware defaults (4/5/16) — the same narrow/fast
     * values that caused the original bistable AE hunting before that fix.
     * Symptom without this: AE hunts normally after a night<->day switch
     * even though ae.c's tuning is unchanged, because the on-chip values
     * were silently reverted underneath it. Re-apply whatever is currently
     * configured (default or live-tuned via control.c) so it survives the
     * frame-rate reconfiguration. */
    ae_tuning_t t;
    ae_get_tuning(&t);
    ae_set_tuning(&t);
}

static void switch_to_night(void)
{
    printf("[night] hw_exp sustained high -> switching to NIGHT mode\n");
    motion_suppress_ms(4000);
    ircut_switch(1);
    set_frame_rate(NIGHT_FPS, NIGHT_VTS);
    /* Full night ISP calibration (2026-07-05) — replaces the old
     * isp_set_wb_manual(256,256,256)-only approach. That was a reasonable
     * guess before this was found, but it actively fights the real night
     * subfile's own WB config now: isp_pipeline_init_night() reloads all 24
     * modules (WDR/NR/gamma/CCM/sharpness/WB/etc — a real, separate
     * calibration found concatenated in sensor_isp.conf, not just a WB
     * tweak), so a manual WB override afterward would silently undo part of
     * it. See isp.c's isp_pipeline_init_night() for the full discovery
     * trail. If this subfile isn't present on some other unit/firmware,
     * isp_pipeline_init_night() logs and returns -1 without sending
     * anything — falls back to whatever calibration was already active
     * rather than risk sending garbage. */
    if (isp_pipeline_init_night() != 0) {
        fprintf(stderr, "[night] falling back: night ISP calibration unavailable, "
                        "day calibration + IR-cut/frame-rate switch only\n");
    } else {
        isp_reset_picture_baselines();
    }
    /* The pipeline reload just re-sent module 0x14 (AE), which includes its
     * own EXPOSURE sub-block — the exact same "reset the dead-band/exp_max
     * fields back to sensor_isp.conf's raw defaults" risk set_frame_rate()'s
     * own comment already documents for SET_FRAME_RATE, now happening AFTER
     * that reapplication instead of before it. Re-apply once more so
     * whatever AE tuning is currently configured survives the full reload,
     * not just the frame-rate call. */
    {
        ae_tuning_t t;
        ae_get_tuning(&t);
        ae_set_tuning(&t);
    }
}

static void switch_to_day(void)
{
    printf("[night] hw_exp sustained low -> switching to DAY mode\n");
    motion_suppress_ms(4000);
    ircut_switch(0);
    set_frame_rate(DAY_FPS, DAY_VTS);
    /* Restore the day ISP calibration (see switch_to_night()'s comment) —
     * replaces the old isp_set_wb_manual(460,256,504)-only restore. */
    if (isp_pipeline_init() != 0) {
        fprintf(stderr, "[night] day ISP calibration reload failed\n");
    } else {
        isp_reset_picture_baselines();
    }
    /* See switch_to_night()'s matching comment — the reload can reset AE
     * dead-band/exp_max fields, re-apply current tuning to be safe. */
    {
        ae_tuning_t t;
        ae_get_tuning(&t);
        ae_set_tuning(&t);
    }
}

static void *night_loop(void *arg)
{
    (void)arg;
    int       confirm              = 0;
    long long last_switch_ms       = 0;
    unsigned  seen_mode_generation = 0;
    int       have_mode_generation = 0;

    printf("[night] auto day/night monitor started (poll=%dms)\n", POLL_US / 1000);

    while (g_night_running) {
        usleep(POLL_US);

        night_tuning_t t;
        unsigned mode_generation = night_get_snapshot(&t);

        if (!have_mode_generation) {
            seen_mode_generation = mode_generation;
            have_mode_generation = 1;
        } else if (mode_generation != seen_mode_generation) {
            seen_mode_generation = mode_generation;
            confirm = 0;
            last_switch_ms = 0;
            printf("[night] mode changed -> reset confirm/lock\n");
        }

        if (t.override == NIGHT_MODE_FORCE_DAY) {
            if (g_is_night) {
                switch_to_day();
                g_is_night = 0;
            }
            confirm = 0;
            last_switch_ms = 0;
            continue;
        }

        if (t.override == NIGHT_MODE_FORCE_NIGHT) {
            if (!g_is_night) {
                switch_to_night();
                g_is_night = 1;
            }
            confirm = 0;
            last_switch_ms = 0;
            continue;
        }

        long long now = now_ms();

        if (last_switch_ms != 0 && t.lock_ms > 0 &&
            now - last_switch_ms < (long long)t.lock_ms) {
            confirm = 0;
            continue;
        }

        int      lum;
        uint32_t hw_exp, hw_sgain, hw_isp;
        if (ae_get_last_stats(&lum, &hw_exp, &hw_sgain, &hw_isp) != 0)
            continue;

        uint32_t ev = compute_ev(hw_exp, hw_sgain, hw_isp);
        int desired_night = g_is_night;

        if (g_is_night) {
            if (ev < t.day_hw_exp)
                desired_night = 0;
        } else {
            if (ev > t.trigger_hw_exp)
                desired_night = 1;
        }

        if (desired_night == g_is_night) {
            confirm = 0;
            continue;
        }

        int needed = t.confirm_samples > 0 ? t.confirm_samples : 1;
        if (++confirm < needed)
            continue;

        /* Anti-oscillation check: if we are in NIGHT mode with IR LED on,
         * our own IR illumination can push EV below day_hw_exp even in a
         * dark room. Briefly turn off the IR LED to measure true ambient
         * light before clicking the solenoid and switching to DAY mode. */
        if (!desired_night && g_is_night &&
            ircut_get_ir_led_mode() == IR_LED_AUTO && ircut_ir_led_is_on()) {
            motion_suppress_ms(4000);
            ircut_ir_led_probe_off(1);
            for (int i = 0; i < 12 && g_night_running; i++)
                usleep(100000);
            if (!g_night_running) {
                ircut_ir_led_probe_off(0);
                break;
            }
            if (ae_get_last_stats(&lum, &hw_exp, &hw_sgain, &hw_isp) == 0) {
                uint32_t probe_ev = compute_ev(hw_exp, hw_sgain, hw_isp);
                if (probe_ev >= t.day_hw_exp) {
                    motion_suppress_ms(3000);
                    ircut_ir_led_probe_off(0);
                    confirm = 0;
                    last_switch_ms = now_ms();
                    printf("[night] IR-off probe: ev=%u >= day_hw_exp=%u (IR self-illumination) -> staying NIGHT\n",
                           probe_ev, t.day_hw_exp);
                    continue;
                }
            }
            motion_suppress_ms(3000);
            ircut_ir_led_probe_off(0);
        }

        if (desired_night)
            switch_to_night();
        else
            switch_to_day();

        g_is_night = desired_night;
        confirm = 0;
        last_switch_ms = now_ms();

        printf("[night] transition complete -> state=%s lock=%dms\n",
               g_is_night ? "night" : "day", t.lock_ms);
    }

    printf("[night] auto day/night monitor stopped\n");
    return NULL;
}

int night_start(void)
{
    g_night_running = 1;
    if (pthread_create(&g_night_tid, NULL, night_loop, NULL) != 0) {
        perror("[night] pthread_create");
        g_night_running = 0;
        return -1;
    }
    return 0;
}

void night_stop(void)
{
    g_night_running = 0;
    pthread_join(g_night_tid, NULL);
}
