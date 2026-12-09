/*
 * On-camera acoustic smoke/fire alarm detector using fixed-point Goertzel DSP.
 *
 * Input: 8000 Hz, 16-bit signed mono PCM in 256-sample (32 ms) periods.
 * Target: narrowband piezo alarm tones in 2812.5 Hz .. 3593.75 Hz
 *         (DFT bins k = 90 .. 115, spacing 31.25 Hz).
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <pthread.h>
#include <time.h>

#include "smoke_alarm.h"
#include "audio.h"
#include "speaker.h"

#define SA_N              256
#define SA_BIN_MIN        90   /* 2812.5 Hz */
#define SA_BIN_MAX        115  /* 3593.75 Hz */
#define SA_NUM_BINS       (SA_BIN_MAX - SA_BIN_MIN + 1) /* 26 bins */

/* Rolling 4.0-second history window (125 * 32 ms = 4.0 s).
 * Covers one full ISO 8201 / UL 217 Temporal-3 cycle (3 x 0.5s ON + pauses). */
#define SA_HIST_LEN       125
#define SA_MIN_BURST      4    /* >= 128 ms continuous tone before counting */
#define SA_TRIGGER_HITS   30   /* ~0.96 s of consistent tone within 4.0 s */
#define SA_HOLD_MS        15000LL

/* Precomputed Q15 Goertzel coefficients: round(2 * cos(2*pi*k/256) * 32768)
 * for k = 90 .. 115 (2812.5 Hz .. 3593.75 Hz). */
static const int32_t g_coeff_q15[SA_NUM_BINS] = {
    -39040, -40320, -41576, -42806, -44011, -45190, -46341, -47464,
    -48559, -49624, -50660, -51665, -52639, -53581, -54491, -55368,
    -56212, -57022, -57798, -58538, -59244, -59914, -60547, -61145,
    -61705, -62228
};

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_enabled     = 1;   /* enabled by default */
static int g_sensitivity = 50;  /* 1..100 */
static int g_detected    = 0;
static long long g_hold_until_ms = 0;

static int g_last_freq_hz   = 0;
static int g_last_rms       = 0;
static int g_last_ratio_pct = 0;

/* Ring buffer of recent frame detections (0 = no hit, else bin index k) */
static uint8_t  g_hist_bin[SA_HIST_LEN];
static int      g_hist_pos = 0;

/* Current contiguous tonal burst tracking */
static int      g_run_len = 0;
static int      g_run_bin = 0;
static uint8_t  g_run_buf[SA_MIN_BURST];

/* Partial-frame accumulation buffer in case read() returns != 256 samples */
static int16_t  g_acc[SA_N];
static size_t   g_acc_len = 0;

static long long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

static uint32_t isqrt64(uint64_t v)
{
    uint64_t r = 0, bit = 1ULL << 62;
    while (bit > v) bit >>= 2;
    while (bit != 0) {
        if (v >= r + bit) {
            v -= r + bit;
            r = (r >> 1) + bit;
        } else {
            r >>= 1;
        }
        bit >>= 2;
    }
    return (uint32_t)r;
}

static void reset_state_locked(void)
{
    memset(g_hist_bin, 0, sizeof(g_hist_bin));
    g_hist_pos = 0;
    g_run_len = 0;
    g_run_bin = 0;
    g_acc_len = 0;
    g_detected = 0;
    g_hold_until_ms = 0;
}

void smoke_alarm_init(void)
{
    pthread_mutex_lock(&g_lock);
    reset_state_locked();
    pthread_mutex_unlock(&g_lock);
}

/* Compute fixed-point Goertzel power |X[k]|^2 for bin index bi (0..SA_NUM_BINS-1)
 * on DC-removed samples centered around `mean`. Uses Q8 internal state for
 * low rounding error over 256 samples with pure integer math (fast on ARM9). */
static uint64_t goertzel_power(const int16_t *x, int32_t mean, int bi)
{
    int64_t coeff = g_coeff_q15[bi];
    int64_t s1 = 0, s2 = 0;
    for (int n = 0; n < SA_N; n++) {
        int64_t in = (int64_t)((int32_t)x[n] - mean) << 8;
        int64_t s = in + ((coeff * s1 + 16384) >> 15) - s2;
        s2 = s1;
        s1 = s;
    }
    /* Scale Q8 state down by >> 11 (net >> 3 relative to Q0, factor 64 in power)
     * so squaring stays comfortably inside int64_t even at full scale. */
    int64_t a = s1 >> 11;
    int64_t b = s2 >> 11;
    int64_t p = a * a + b * b - ((coeff * a + 16384) >> 15) * b;
    return p > 0 ? (uint64_t)p : 0ULL;
}

static void process_frame(const int16_t *frame)
{
    pthread_mutex_lock(&g_lock);
    int enabled = g_enabled;
    int sens    = g_sensitivity;
    pthread_mutex_unlock(&g_lock);

    if (!enabled) return;

    /* Ignore frames while the camera's own speaker is playing */
    if (speaker_is_playing()) {
        pthread_mutex_lock(&g_lock);
        g_hist_bin[g_hist_pos] = 0;
        g_hist_pos = (g_hist_pos + 1) % SA_HIST_LEN;
        g_run_len = 0;
        if (g_detected && now_ms() >= g_hold_until_ms) {
            g_detected = 0;
            printf("[smoke_alarm] cleared\n");
        }
        pthread_mutex_unlock(&g_lock);
        return;
    }

    /* Sensitivity 1..100 maps to:
     *   rms_thresh:   1 -> 2200,  50 -> 900,  100 -> 250
     *   ratio_thresh: 1 -> 60%,   50 -> 45%,  100 -> 30%
     *   min_hits:     1 -> 44,    50 -> 30,   100 -> 18 */
    int rms_thresh;
    if (sens <= 50)
        rms_thresh = 2200 - ((sens - 1) * (2200 - 900)) / 49;
    else
        rms_thresh = 900 - ((sens - 50) * (900 - 250)) / 50;
    int ratio_thresh = 60 - ((sens - 1) * 30) / 99;
    int min_hits     = 44 - ((sens - 1) * 26) / 99;

    /* Step 1: fast DC removal + total AC energy */
    int64_t sum = 0;
    for (int i = 0; i < SA_N; i++) sum += frame[i];
    int32_t mean = (int32_t)(sum / SA_N);

    uint64_t e_tot = 0;
    for (int i = 0; i < SA_N; i++) {
        int32_t d = (int32_t)frame[i] - mean;
        e_tot += (uint64_t)((int64_t)d * (int64_t)d);
    }
    uint32_t rms = isqrt64(e_tot / SA_N);

    uint8_t hit_bin = 0;
    int peak_freq = 0;
    int ratio_pct = 0;

    /* Step 2: run Goertzel bank only when frame is loud enough */
    if ((int)rms >= rms_thresh && e_tot > 0) {
        uint64_t powers[SA_NUM_BINS];
        uint64_t best_p = 0;
        int best_i = 0;
        for (int bi = 0; bi < SA_NUM_BINS; bi++) {
            powers[bi] = goertzel_power(frame, mean, bi);
            if (powers[bi] > best_p) {
                best_p = powers[bi];
                best_i = bi;
            }
        }

        /* Sum peak bin + immediate neighbors to capture energy when tone sits
         * between two 31.25 Hz DFT bins. */
        uint64_t band_p = powers[best_i];
        if (best_i > 0)               band_p += powers[best_i - 1];
        if (best_i + 1 < SA_NUM_BINS) band_p += powers[best_i + 1];

        /* Parseval normalization:
         * goertzel_power scaled s by >>3 (factor 64 in power), and one-sided
         * DFT energy is (2/N) * |X[k]|^2 = (2/256) * (64 * band_p) = band_p / 2.
         * Therefore: ratio_pct = (100 * band_p) / (2 * e_tot). */
        uint64_t pct = (band_p * 50ULL) / e_tot;
        if (pct > 100ULL) pct = 100ULL;
        ratio_pct = (int)pct;

        if (ratio_pct >= ratio_thresh) {
            hit_bin = (uint8_t)(SA_BIN_MIN + best_i);
            peak_freq = (int)(((uint32_t)hit_bin * AUDIO_SAMPLE_RATE + SA_N / 2) / SA_N);
        }
    }

    long long now = now_ms();
    pthread_mutex_lock(&g_lock);

    /* Burst filter: require SA_MIN_BURST consecutive tonal frames at ~same bin
     * before committing them to the 4-second rolling window. */
    if (hit_bin != 0) {
        if (g_run_len == 0 || (hit_bin >= g_run_bin - 2 && hit_bin <= g_run_bin + 2)) {
            if (g_run_len < SA_MIN_BURST) {
                g_run_buf[g_run_len] = hit_bin;
            }
            g_run_len++;
            g_run_bin = hit_bin;
        } else {
            g_run_buf[0] = hit_bin;
            g_run_len = 1;
            g_run_bin = hit_bin;
        }

        if (g_run_len == SA_MIN_BURST) {
            /* Backfill the preceding SA_MIN_BURST-1 slots + current slot */
            for (int k = 0; k < SA_MIN_BURST; k++) {
                int idx = (g_hist_pos - (SA_MIN_BURST - 1) + k + SA_HIST_LEN) % SA_HIST_LEN;
                g_hist_bin[idx] = g_run_buf[k];
            }
            g_hist_pos = (g_hist_pos + 1) % SA_HIST_LEN;
        } else if (g_run_len > SA_MIN_BURST) {
            g_hist_bin[g_hist_pos] = hit_bin;
            g_hist_pos = (g_hist_pos + 1) % SA_HIST_LEN;
        } else {
            g_hist_bin[g_hist_pos] = 0;
            g_hist_pos = (g_hist_pos + 1) % SA_HIST_LEN;
        }

        g_last_freq_hz   = peak_freq;
        g_last_rms       = (int)rms;
        g_last_ratio_pct = ratio_pct;
    } else {
        g_run_len = 0;
        g_hist_bin[g_hist_pos] = 0;
        g_hist_pos = (g_hist_pos + 1) % SA_HIST_LEN;
    }

    /* Count valid hits in the rolling 4.0 s window that cluster within +-2 bins
     * of the strongest bin (rejects frequency sweeps / birds / random squeals). */
    int counts[SA_NUM_BINS];
    memset(counts, 0, sizeof(counts));
    for (int i = 0; i < SA_HIST_LEN; i++) {
        uint8_t b = g_hist_bin[i];
        if (b >= SA_BIN_MIN && b <= SA_BIN_MAX)
            counts[b - SA_BIN_MIN]++;
    }

    int best_cluster = 0;
    int best_center  = 0;
    for (int bi = 0; bi < SA_NUM_BINS; bi++) {
        int c = counts[bi];
        if (bi > 0)                   c += counts[bi - 1];
        if (bi > 1)                   c += counts[bi - 2];
        if (bi + 1 < SA_NUM_BINS)     c += counts[bi + 1];
        if (bi + 2 < SA_NUM_BINS)     c += counts[bi + 2];
        if (c > best_cluster) {
            best_cluster = c;
            best_center  = SA_BIN_MIN + bi;
        }
    }

    if (best_cluster >= min_hits) {
        g_hold_until_ms = now + SA_HOLD_MS;
        if (!g_detected) {
            g_detected = 1;
            int cf = (int)(((uint32_t)best_center * AUDIO_SAMPLE_RATE + SA_N / 2) / SA_N);
            printf("[smoke_alarm] ALARM DETECTED! freq~%d Hz (bin %d, hits=%d/%d, rms=%u, ratio=%d%%)\n",
                   cf, best_center, best_cluster, min_hits, rms, ratio_pct);
        }
    } else if (g_detected && now >= g_hold_until_ms) {
        g_detected = 0;
        printf("[smoke_alarm] cleared\n");
    }

    pthread_mutex_unlock(&g_lock);
}

void smoke_alarm_feed(const int16_t *samples, size_t n_samples)
{
    if (!samples || n_samples == 0) return;

    /* Fast path: exact 256-sample periods from audio_capture_loop */
    if (g_acc_len == 0 && n_samples == SA_N) {
        process_frame(samples);
        return;
    }

    size_t off = 0;
    while (off < n_samples) {
        size_t take = SA_N - g_acc_len;
        if (take > n_samples - off) take = n_samples - off;
        memcpy(g_acc + g_acc_len, samples + off, take * sizeof(int16_t));
        g_acc_len += take;
        off += take;
        if (g_acc_len == SA_N) {
            process_frame(g_acc);
            g_acc_len = 0;
        }
    }
}

int smoke_alarm_is_detected(void)
{
    pthread_mutex_lock(&g_lock);
    int d = g_detected;
    if (d && now_ms() >= g_hold_until_ms) {
        g_detected = 0;
        d = 0;
    }
    pthread_mutex_unlock(&g_lock);
    return d;
}

void smoke_alarm_set_enabled(int en)
{
    pthread_mutex_lock(&g_lock);
    int v = en ? 1 : 0;
    if (v != g_enabled) {
        g_enabled = v;
        if (!g_enabled) reset_state_locked();
        printf("[smoke_alarm] %s\n", g_enabled ? "enabled" : "disabled");
    }
    pthread_mutex_unlock(&g_lock);
}

int smoke_alarm_get_enabled(void)
{
    pthread_mutex_lock(&g_lock);
    int v = g_enabled;
    pthread_mutex_unlock(&g_lock);
    return v;
}

void smoke_alarm_set_sensitivity(int sens)
{
    if (sens < 1) sens = 1;
    if (sens > 100) sens = 100;
    pthread_mutex_lock(&g_lock);
    g_sensitivity = sens;
    pthread_mutex_unlock(&g_lock);
}

int smoke_alarm_get_sensitivity(void)
{
    pthread_mutex_lock(&g_lock);
    int v = g_sensitivity;
    pthread_mutex_unlock(&g_lock);
    return v;
}

int smoke_alarm_last_freq_hz(void)
{
    pthread_mutex_lock(&g_lock);
    int v = g_last_freq_hz;
    pthread_mutex_unlock(&g_lock);
    return v;
}

int smoke_alarm_last_rms(void)
{
    pthread_mutex_lock(&g_lock);
    int v = g_last_rms;
    pthread_mutex_unlock(&g_lock);
    return v;
}

int smoke_alarm_last_ratio_pct(void)
{
    pthread_mutex_lock(&g_lock);
    int v = g_last_ratio_pct;
    pthread_mutex_unlock(&g_lock);
    return v;
}
