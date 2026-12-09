#pragma once
/* SD card video+audio recorder (RIFF AVI: H.264 + L16 PCM 8kHz mono).
 *
 * Writes segmented .avi files to /mnt/records/ (auto-mounting /dev/mmcblk0p1
 * or /dev/mmcblk0 to /mnt when needed). A background writer thread consumes
 * frames from an internal ring buffer so SD card I/O stalls never block
 * VENC/RTSP streaming. */

#include <stddef.h>
#include <stdint.h>

#define RECORD_DIR "/mnt/records"

typedef enum {
    REC_STATE_OFF = 0,
    REC_STATE_WAITING_SD,
    REC_STATE_RECORDING,
    REC_STATE_FULL,
    REC_STATE_ERROR,
} rec_state_t;

int  recorder_start(void);
void recorder_stop(void);

/* Fast non-blocking frame pushers (safe to call from VENC/RTSP loop). */
int  recorder_is_active(void);
void recorder_push_video(const uint8_t *data, size_t len, uint32_t ts_ms, int is_keyframe);
void recorder_push_audio(const int16_t *pcm, size_t n_samples);

/* Thread-safe configuration & status accessors. */
void        recorder_set_enabled(int en);
int         recorder_get_enabled(void);
void        recorder_set_segment_sec(int sec);
int         recorder_get_segment_sec(void);
void        recorder_set_loop(int loop);
int         recorder_get_loop(void);
void        recorder_set_min_free_mb(int mb);
int         recorder_get_min_free_mb(void);
void        recorder_set_on_motion(int on);
int         recorder_get_on_motion(void);

rec_state_t recorder_get_state(void);
const char *recorder_state_name(rec_state_t s);
void        recorder_get_current_file(char *out, size_t cap);
uint64_t    recorder_get_current_bytes(void);

/* SD card mount / status helpers. */
int  recorder_sd_mounted(void);
int  recorder_sd_mount(void);
int  recorder_sd_unmount(void);
void recorder_sd_space(uint64_t *total_mb, uint64_t *free_mb);
