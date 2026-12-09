#include "recorder.h"
#include "ak_rtsp.h"
#include "audio.h"
#include "motion.h"
#include "smoke_alarm.h"

static inline int rec_trigger_active(void)
{
    return motion_is_detected() || smoke_alarm_is_detected();
}

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <time.h>
#include <unistd.h>

#define REC_RING_SIZE     (512 * 1024)
#define REC_FILE_BUFSIZE  (32 * 1024)
#define REC_IDX_BUFSIZE   (16 * 1024)
#define REC_IDX_TMP_PATH  RECORD_DIR "/.idx.tmp"
#define REC_PKT_MAGIC     0x52454330u /* 'REC0' */

#define PKT_SKIP  0
#define PKT_VIDEO 1
#define PKT_AUDIO 2

typedef struct {
    uint32_t magic;
    uint8_t  type;
    uint8_t  keyframe;
    uint16_t reserved;
    uint32_t ts_ms;
    uint32_t len;
} rec_pkt_hdr_t;

/* -------------------------------------------------------------------------
 * Shared state (protected by g_lock)
 * ------------------------------------------------------------------------- */
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_cond;
static int             g_cond_inited = 0;
static pthread_t       g_thread;
static int             g_started = 0;
static int             g_quit    = 0;

static long long mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

static void cond_timedwait_ms(long ms)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    ts.tv_sec  += ms / 1000;
    ts.tv_nsec += (ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec++;
        ts.tv_nsec -= 1000000000L;
    }
    pthread_cond_timedwait(&g_cond, &g_lock, &ts);
}

/* Config */
static int g_enabled     = 0;
static int g_segment_sec = 300;
static int g_loop        = 1;
static int g_min_free_mb = 200;
static int g_on_motion   = 0;

/* Status */
static rec_state_t  g_state = REC_STATE_OFF;
static char         g_cur_file[128] = "";
static uint64_t     g_cur_bytes     = 0;
static volatile int g_user_unmounted = 0;

/* Ring buffer */
static uint8_t *g_ring       = NULL;
static size_t   g_ring_head  = 0;
static size_t   g_ring_tail  = 0;
static int      g_drop_wait_kf = 1;

/* -------------------------------------------------------------------------
 * SD card mount & space helpers
 * ------------------------------------------------------------------------- */
int recorder_sd_mounted(void)
{
    FILE *f = fopen("/proc/mounts", "r");
    if (!f) return 0;

    char line[512];
    int mounted = 0;
    while (fgets(line, sizeof(line), f)) {
        char dev[128], mnt[128], fs[64];
        if (sscanf(line, "%127s %127s %63s", dev, mnt, fs) == 3) {
            if (strcmp(mnt, "/mnt") == 0 &&
                strcmp(fs, "rootfs") != 0 &&
                strcmp(fs, "tmpfs") != 0 &&
                strcmp(fs, "squashfs") != 0) {
                mounted = 1;
                break;
            }
        }
    }
    fclose(f);
    return mounted;
}

int recorder_sd_mount(void)
{
    g_user_unmounted = 0;
    if (recorder_sd_mounted()) return 0;

    if (access("/dev/mmcblk0", F_OK) != 0) {
        int rc = system(
            "insmod /usr/modules/mmc_core.ko 2>/dev/null; "
            "insmod /usr/modules/mmc_block.ko 2>/dev/null; "
            "insmod /usr/modules/ak_mci.ko 2>/dev/null; "
            "insmod /usr/modules/exfat.ko 2>/dev/null");
        (void)rc;
        usleep(800000);
    }

    static const char *devs[] = { "/dev/mmcblk0p1", "/dev/mmcblk0", NULL };
    static const char *fss[]  = { "vfat", "exfat", NULL };

    for (int d = 0; devs[d]; d++) {
        if (access(devs[d], F_OK) != 0) continue;
        for (int t = 0; fss[t]; t++) {
            if (mount(devs[d], "/mnt", fss[t], MS_NOATIME, NULL) == 0) {
                printf("[recorder] mounted %s (%s) on /mnt\n", devs[d], fss[t]);
                return 0;
            }
        }
    }
    return -1;
}

int recorder_sd_unmount(void)
{
    g_user_unmounted = 1;
    recorder_set_enabled(0);
    /* Wait briefly for writer thread to close active file */
    for (int i = 0; i < 30; i++) {
        pthread_mutex_lock(&g_lock);
        rec_state_t st = g_state;
        pthread_mutex_unlock(&g_lock);
        if (st == REC_STATE_OFF) break;
        usleep(100000);
    }
    sync();
    if (!recorder_sd_mounted()) return 0;
    if (umount("/mnt") == 0) {
        printf("[recorder] unmounted /mnt\n");
        return 0;
    }
    return -1;
}

void recorder_sd_space(uint64_t *total_mb, uint64_t *free_mb)
{
    if (total_mb) *total_mb = 0;
    if (free_mb)  *free_mb  = 0;
    if (!recorder_sd_mounted()) return;

    struct statvfs st;
    if (statvfs("/mnt", &st) != 0) return;

    uint64_t bsize = st.f_frsize ? (uint64_t)st.f_frsize : (uint64_t)st.f_bsize;
    if (total_mb) *total_mb = ((uint64_t)st.f_blocks * bsize) / (1024ULL * 1024ULL);
    if (free_mb)  *free_mb  = ((uint64_t)st.f_bavail * bsize) / (1024ULL * 1024ULL);
}

/* -------------------------------------------------------------------------
 * Loop cleanup: delete oldest .avi in RECORD_DIR until free >= min_free_mb
 * ------------------------------------------------------------------------- */
static void find_oldest_avi(const char *active_name, char *oldest_rel, size_t cap)
{
    oldest_rel[0] = '\0';
    time_t oldest_mtime = 0;

    DIR *d = opendir(RECORD_DIR);
    if (!d) return;

    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        char full[384];
        snprintf(full, sizeof(full), "%s/%s", RECORD_DIR, ent->d_name);
        struct stat sb;
        if (stat(full, &sb) != 0) continue;

        if (S_ISDIR(sb.st_mode)) {
            DIR *sub = opendir(full);
            if (!sub) continue;
            struct dirent *sent;
            while ((sent = readdir(sub)) != NULL) {
                size_t len = strlen(sent->d_name);
                if (len < 5 || strcmp(sent->d_name + len - 4, ".avi") != 0) continue;
                char rel[256], sfull[512];
                snprintf(rel, sizeof(rel), "%s/%s", ent->d_name, sent->d_name);
                if (active_name && strcmp(rel, active_name) == 0) continue;
                snprintf(sfull, sizeof(sfull), "%s/%s", RECORD_DIR, rel);
                struct stat ssb;
                if (stat(sfull, &ssb) != 0) continue;
                if (oldest_rel[0] == '\0' || ssb.st_mtime < oldest_mtime) {
                    oldest_mtime = ssb.st_mtime;
                    snprintf(oldest_rel, cap, "%s", rel);
                }
            }
            closedir(sub);
        } else {
            size_t len = strlen(ent->d_name);
            if (len < 5 || strcmp(ent->d_name + len - 4, ".avi") != 0) continue;
            if (active_name && strcmp(ent->d_name, active_name) == 0) continue;
            if (oldest_rel[0] == '\0' || sb.st_mtime < oldest_mtime) {
                oldest_mtime = sb.st_mtime;
                snprintf(oldest_rel, cap, "%s", ent->d_name);
            }
        }
    }
    closedir(d);
}

static int ensure_free_space(int min_free_mb, int allow_loop, const char *active_name)
{
    uint64_t total_mb = 0, free_mb = 0;
    recorder_sd_space(&total_mb, &free_mb);
    if (total_mb == 0) return -1;
    if (free_mb >= (uint64_t)min_free_mb) return 0;
    if (!allow_loop) return 1; /* full */

    while (free_mb < (uint64_t)min_free_mb) {
        char oldest_rel[256];
        find_oldest_avi(active_name, oldest_rel, sizeof(oldest_rel));
        if (oldest_rel[0] == '\0') break;

        char full[384];
        snprintf(full, sizeof(full), "%s/%s", RECORD_DIR, oldest_rel);
        if (unlink(full) != 0) break;
        printf("[recorder] loop cleanup: removed %s\n", oldest_rel);

        /* Remove empty date folder if applicable */
        char *sl = strchr(oldest_rel, '/');
        if (sl) {
            *sl = '\0';
            char dirpath[384];
            snprintf(dirpath, sizeof(dirpath), "%s/%s", RECORD_DIR, oldest_rel);
            rmdir(dirpath);
        }

        recorder_sd_space(&total_mb, &free_mb);
    }

    return (free_mb >= (uint64_t)min_free_mb) ? 0 : 1;
}

/* -------------------------------------------------------------------------
 * RIFF AVI writer
 * ------------------------------------------------------------------------- */
typedef struct {
    FILE     *fp;
    FILE     *idx_fp;
    char      filename[128];
    char      fullpath[256];
    long      riff_size_off;
    long      avih_usec_off;
    long      avih_frames_off;
    long      vids_rate_off;
    long      vids_len_off;
    long      auds_len_off;
    long      movi_list_off;
    long      movi_size_off;
    uint32_t  video_frames;
    uint32_t  audio_samples;
    uint32_t  idx_entries;
    uint64_t  bytes_written;
    long long start_mono_ms;
    uint32_t  first_ts_ms;
    uint32_t  last_ts_ms;
    int       has_first_ts;
} avi_writer_t;

static void put_le16(FILE *f, uint16_t v)
{
    uint8_t b[2] = { (uint8_t)(v & 0xff), (uint8_t)((v >> 8) & 0xff) };
    fwrite(b, 1, 2, f);
}

static void put_le32(FILE *f, uint32_t v)
{
    uint8_t b[4] = {
        (uint8_t)(v & 0xff),
        (uint8_t)((v >> 8) & 0xff),
        (uint8_t)((v >> 16) & 0xff),
        (uint8_t)((v >> 24) & 0xff)
    };
    fwrite(b, 1, 4, f);
}

static void put_fcc(FILE *f, const char *fcc)
{
    fwrite(fcc, 1, 4, f);
}

static void patch_le32(FILE *f, long off, uint32_t v)
{
    if (off >= 0 && fseek(f, off, SEEK_SET) == 0)
        put_le32(f, v);
}

static void make_filename(char *name_out, size_t cap)
{
    time_t now = time(NULL);
    if (now >= 1577836800) { /* >= 2020-01-01 */
        struct tm tm;
        localtime_r(&now, &tm);
        char dir[256];
        snprintf(dir, sizeof(dir), "%s/%04d-%02d-%02d",
                 RECORD_DIR, tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday);
        mkdir(dir, 0755);

        snprintf(name_out, cap, "%04d-%02d-%02d/%02d%02d%02d.avi",
                 tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                 tm.tm_hour, tm.tm_min, tm.tm_sec);
        char path[256];
        snprintf(path, sizeof(path), "%s/%s", RECORD_DIR, name_out);
        if (access(path, F_OK) != 0) return;
        for (unsigned idx = 1; idx < 1000; idx++) {
            snprintf(name_out, cap, "%04d-%02d-%02d/%02d%02d%02d_%u.avi",
                     tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                     tm.tm_hour, tm.tm_min, tm.tm_sec, idx);
            snprintf(path, sizeof(path), "%s/%s", RECORD_DIR, name_out);
            if (access(path, F_OK) != 0) return;
        }
        return;
    }

    static unsigned seq = 0;
    for (;;) {
        seq++;
        snprintf(name_out, cap, "rec_%06u.avi", seq);
        char path[256];
        snprintf(path, sizeof(path), "%s/%s", RECORD_DIR, name_out);
        if (access(path, F_OK) != 0) break;
    }
}

static int avi_open(avi_writer_t *w)
{
    memset(w, 0, sizeof(*w));
    mkdir(RECORD_DIR, 0755);

    make_filename(w->filename, sizeof(w->filename));
    snprintf(w->fullpath, sizeof(w->fullpath), "%s/%s", RECORD_DIR, w->filename);

    w->fp = fopen(w->fullpath, "wb");
    if (!w->fp) return -1;
    setvbuf(w->fp, NULL, _IOFBF, REC_FILE_BUFSIZE);

    w->idx_fp = fopen(REC_IDX_TMP_PATH, "w+b");
    if (w->idx_fp) setvbuf(w->idx_fp, NULL, _IOFBF, REC_IDX_BUFSIZE);

    /* RIFF header */
    put_fcc(w->fp, "RIFF");
    w->riff_size_off = ftell(w->fp);
    put_le32(w->fp, 0);
    put_fcc(w->fp, "AVI ");

    /* LIST 'hdrl' */
    put_fcc(w->fp, "LIST");
    long hdrl_size_off = ftell(w->fp);
    put_le32(w->fp, 0);
    long hdrl_start = ftell(w->fp);
    put_fcc(w->fp, "hdrl");

    /* 'avih' (56 bytes) */
    put_fcc(w->fp, "avih");
    put_le32(w->fp, 56);
    w->avih_usec_off = ftell(w->fp);
    put_le32(w->fp, 1000000 / ENC_FPS); /* dwMicroSecPerFrame */
    put_le32(w->fp, 250000);            /* dwMaxBytesPerSec */
    put_le32(w->fp, 0);                 /* dwPaddingGranularity */
    put_le32(w->fp, 0x00000110);        /* AVIF_HASINDEX | AVIF_ISINTERLEAVED */
    w->avih_frames_off = ftell(w->fp);
    put_le32(w->fp, 0);                 /* dwTotalFrames */
    put_le32(w->fp, 0);                 /* dwInitialFrames */
    put_le32(w->fp, 2);                 /* dwStreams: video + audio */
    put_le32(w->fp, 1048576);           /* dwSuggestedBufferSize */
    put_le32(w->fp, ENC_WIDTH);
    put_le32(w->fp, ENC_HEIGHT);
    put_le32(w->fp, 0); put_le32(w->fp, 0); put_le32(w->fp, 0); put_le32(w->fp, 0);

    /* Stream 0: Video LIST 'strl' */
    put_fcc(w->fp, "LIST");
    long strl0_size_off = ftell(w->fp);
    put_le32(w->fp, 0);
    long strl0_start = ftell(w->fp);
    put_fcc(w->fp, "strl");

    put_fcc(w->fp, "strh");
    put_le32(w->fp, 56);
    put_fcc(w->fp, "vids");
    put_fcc(w->fp, "H264");
    put_le32(w->fp, 0); put_le32(w->fp, 0); put_le32(w->fp, 0);
    put_le32(w->fp, 1000);              /* dwScale */
    w->vids_rate_off = ftell(w->fp);
    put_le32(w->fp, ENC_FPS * 1000);    /* dwRate */
    put_le32(w->fp, 0);                 /* dwStart */
    w->vids_len_off = ftell(w->fp);
    put_le32(w->fp, 0);                 /* dwLength */
    put_le32(w->fp, 1048576);           /* dwSuggestedBufferSize */
    put_le32(w->fp, 0xFFFFFFFFu);       /* dwQuality */
    put_le32(w->fp, 0);                 /* dwSampleSize */
    put_le16(w->fp, 0); put_le16(w->fp, 0);
    put_le16(w->fp, ENC_WIDTH); put_le16(w->fp, ENC_HEIGHT);

    put_fcc(w->fp, "strf");
    put_le32(w->fp, 40);
    put_le32(w->fp, 40);                /* biSize */
    put_le32(w->fp, ENC_WIDTH);
    put_le32(w->fp, ENC_HEIGHT);
    put_le16(w->fp, 1);                 /* biPlanes */
    put_le16(w->fp, 24);                /* biBitCount */
    put_fcc(w->fp, "H264");             /* biCompression */
    put_le32(w->fp, ENC_WIDTH * ENC_HEIGHT * 3);
    put_le32(w->fp, 0); put_le32(w->fp, 0); put_le32(w->fp, 0); put_le32(w->fp, 0);

    long strl0_end = ftell(w->fp);
    patch_le32(w->fp, strl0_size_off, (uint32_t)(strl0_end - strl0_start));
    fseek(w->fp, strl0_end, SEEK_SET);

    /* Stream 1: Audio LIST 'strl' */
    put_fcc(w->fp, "LIST");
    long strl1_size_off = ftell(w->fp);
    put_le32(w->fp, 0);
    long strl1_start = ftell(w->fp);
    put_fcc(w->fp, "strl");

    put_fcc(w->fp, "strh");
    put_le32(w->fp, 56);
    put_fcc(w->fp, "auds");
    put_le32(w->fp, 1);                 /* PCM */
    put_le32(w->fp, 0); put_le32(w->fp, 0); put_le32(w->fp, 0);
    put_le32(w->fp, 1);                 /* dwScale */
    put_le32(w->fp, AUDIO_SAMPLE_RATE); /* dwRate */
    put_le32(w->fp, 0);                 /* dwStart */
    w->auds_len_off = ftell(w->fp);
    put_le32(w->fp, 0);                 /* dwLength (in samples) */
    put_le32(w->fp, 4096);
    put_le32(w->fp, 0xFFFFFFFFu);
    put_le32(w->fp, AUDIO_CHANNELS * (AUDIO_BITS / 8)); /* dwSampleSize */
    put_le16(w->fp, 0); put_le16(w->fp, 0); put_le16(w->fp, 0); put_le16(w->fp, 0);

    put_fcc(w->fp, "strf");
    put_le32(w->fp, 18);
    put_le16(w->fp, 1);                 /* WAVE_FORMAT_PCM */
    put_le16(w->fp, AUDIO_CHANNELS);
    put_le32(w->fp, AUDIO_SAMPLE_RATE);
    put_le32(w->fp, AUDIO_SAMPLE_RATE * AUDIO_CHANNELS * (AUDIO_BITS / 8));
    put_le16(w->fp, AUDIO_CHANNELS * (AUDIO_BITS / 8));
    put_le16(w->fp, AUDIO_BITS);
    put_le16(w->fp, 0);

    long strl1_end = ftell(w->fp);
    patch_le32(w->fp, strl1_size_off, (uint32_t)(strl1_end - strl1_start));
    fseek(w->fp, strl1_end, SEEK_SET);

    long hdrl_end = ftell(w->fp);
    patch_le32(w->fp, hdrl_size_off, (uint32_t)(hdrl_end - hdrl_start));
    fseek(w->fp, hdrl_end, SEEK_SET);

    /* LIST 'movi' */
    put_fcc(w->fp, "LIST");
    w->movi_size_off = ftell(w->fp);
    put_le32(w->fp, 0);
    w->movi_list_off = ftell(w->fp); /* points to 'movi' tag */
    put_fcc(w->fp, "movi");

    w->start_mono_ms = mono_ms();
    w->bytes_written = (uint64_t)ftell(w->fp);
    if (ferror(w->fp)) {
        fclose(w->fp);
        w->fp = NULL;
        if (w->idx_fp) { fclose(w->idx_fp); w->idx_fp = NULL; }
        unlink(REC_IDX_TMP_PATH);
        return -1;
    }
    printf("[recorder] opened %s\n", w->fullpath);
    return 0;
}

static int avi_write_chunk(avi_writer_t *w, const char *fcc, const void *data,
                           uint32_t len, uint32_t idx_flags)
{
    long chunk_pos = ftell(w->fp);
    if (chunk_pos < 0) return -1;

    put_fcc(w->fp, fcc);
    put_le32(w->fp, len);
    if (len > 0 && fwrite(data, 1, len, w->fp) != len) return -1;
    if (len & 1) {
        uint8_t pad = 0;
        if (fwrite(&pad, 1, 1, w->fp) != 1) return -1;
    }

    if (w->idx_fp) {
        uint32_t rel_off = (uint32_t)(chunk_pos - w->movi_list_off);
        put_fcc(w->idx_fp, fcc);
        put_le32(w->idx_fp, idx_flags);
        put_le32(w->idx_fp, rel_off);
        put_le32(w->idx_fp, len);
        w->idx_entries++;
    }

    w->bytes_written += 8 + len + (len & 1);
    return 0;
}

static void avi_patch_headers(avi_writer_t *w, long movi_end, long file_end)
{
    if (movi_end > w->movi_list_off)
        patch_le32(w->fp, w->movi_size_off, (uint32_t)(movi_end - w->movi_list_off));
    if (file_end > 8)
        patch_le32(w->fp, w->riff_size_off, (uint32_t)(file_end - 8));
    if (w->video_frames >= 2 && w->has_first_ts) {
        uint32_t span_ms = w->last_ts_ms - w->first_ts_ms;
        if (span_ms >= 500) {
            uint64_t rate_m = ((uint64_t)(w->video_frames - 1) * 1000000ULL + span_ms / 2) / span_ms;
            if (rate_m < 1000)  rate_m = 1000;
            if (rate_m > 60000) rate_m = 60000;
            uint32_t usec = (uint32_t)((1000000000ULL + rate_m / 2) / rate_m);
            patch_le32(w->fp, w->avih_usec_off, usec);
            patch_le32(w->fp, w->vids_rate_off, (uint32_t)rate_m);
        }
    }
    patch_le32(w->fp, w->avih_frames_off, w->video_frames);
    patch_le32(w->fp, w->vids_len_off, w->video_frames);
    patch_le32(w->fp, w->auds_len_off, w->audio_samples);
}

/* Flush and patch RIFF/movi/stream headers in place so that an abrupt power
 * cut still leaves a valid, playable AVI up to the latest checkpoint. */
static void avi_checkpoint(avi_writer_t *w)
{
    if (!w->fp || w->video_frames == 0) return;
    fflush(w->fp);
    long cur = ftell(w->fp);
    if (cur <= w->movi_list_off) return;
    avi_patch_headers(w, cur, cur);
    fseek(w->fp, cur, SEEK_SET);
    fflush(w->fp);
    fsync(fileno(w->fp));
}

static void avi_close(avi_writer_t *w)
{
    if (!w->fp) return;

    long movi_end = ftell(w->fp);
    if (movi_end > w->movi_list_off)
        patch_le32(w->fp, w->movi_size_off, (uint32_t)(movi_end - w->movi_list_off));
    fseek(w->fp, movi_end, SEEK_SET);

    if (w->idx_fp && w->idx_entries > 0) {
        fflush(w->idx_fp);
        rewind(w->idx_fp);
        put_fcc(w->fp, "idx1");
        put_le32(w->fp, w->idx_entries * 16u);
        uint8_t buf[4096];
        size_t n;
        while ((n = fread(buf, 1, sizeof(buf), w->idx_fp)) > 0)
            fwrite(buf, 1, n, w->fp);
    }

    long file_end = ftell(w->fp);
    avi_patch_headers(w, movi_end, file_end);

    fflush(w->fp);
    fsync(fileno(w->fp));
    fclose(w->fp);
    w->fp = NULL;

    if (w->idx_fp) {
        fclose(w->idx_fp);
        w->idx_fp = NULL;
    }
    unlink(REC_IDX_TMP_PATH);

    printf("[recorder] closed %s (%u video frames, %u audio samples, %llu bytes)\n",
           w->filename, w->video_frames, w->audio_samples,
           (unsigned long long)w->bytes_written);
}

/* -------------------------------------------------------------------------
 * Ring buffer producer / consumer
 * ------------------------------------------------------------------------- */
static size_t ring_used(void)
{
    if (g_ring_head >= g_ring_tail) return g_ring_head - g_ring_tail;
    return REC_RING_SIZE - g_ring_tail + g_ring_head;
}

static size_t ring_free(void)
{
    return REC_RING_SIZE - 1 - ring_used();
}

static void ring_drop_oldest_to_keyframe(size_t need_free)
{
    while (ring_free() < need_free && g_ring_head != g_ring_tail) {
        if (REC_RING_SIZE - g_ring_tail < sizeof(rec_pkt_hdr_t)) {
            g_ring_tail = 0;
            continue;
        }
        rec_pkt_hdr_t h;
        memcpy(&h, g_ring + g_ring_tail, sizeof(h));
        if (h.magic != REC_PKT_MAGIC || h.type == PKT_SKIP) {
            g_ring_tail = 0;
            continue;
        }
        g_ring_tail += sizeof(h) + h.len;
        if (g_ring_tail >= REC_RING_SIZE) g_ring_tail = 0;
    }
    /* Advance tail to the next video keyframe so playback/muxing starts cleanly */
    while (g_ring_head != g_ring_tail) {
        if (REC_RING_SIZE - g_ring_tail < sizeof(rec_pkt_hdr_t)) {
            g_ring_tail = 0;
            continue;
        }
        rec_pkt_hdr_t h;
        memcpy(&h, g_ring + g_ring_tail, sizeof(h));
        if (h.magic != REC_PKT_MAGIC || h.type == PKT_SKIP) {
            g_ring_tail = 0;
            continue;
        }
        if (h.type == PKT_VIDEO && h.keyframe) break;
        g_ring_tail += sizeof(h) + h.len;
        if (g_ring_tail >= REC_RING_SIZE) g_ring_tail = 0;
    }
}

static void ring_push(uint8_t type, uint8_t keyframe, uint32_t ts_ms,
                      const void *data, size_t len)
{
    if (!g_ring || len == 0 || len > REC_RING_SIZE / 2) return;

    size_t need = sizeof(rec_pkt_hdr_t) + len;
    if (ring_free() < need) {
        if (g_on_motion && !rec_trigger_active()) {
            ring_drop_oldest_to_keyframe(need + 65536);
        } else {
            if (type == PKT_VIDEO) g_drop_wait_kf = 1;
            return;
        }
        if (ring_free() < need) return;
    }

    if (type == PKT_VIDEO) {
        if (g_drop_wait_kf && !keyframe) return;
        g_drop_wait_kf = 0;
    }

    /* Handle wrap-around cleanly so every packet is contiguous */
    if (g_ring_head + need > REC_RING_SIZE) {
        size_t rem = REC_RING_SIZE - g_ring_head;
        if (ring_free() < rem + need) {
            if (g_on_motion && !rec_trigger_active()) {
                ring_drop_oldest_to_keyframe(rem + need + 65536);
            } else {
                if (type == PKT_VIDEO) g_drop_wait_kf = 1;
                return;
            }
            if (ring_free() < rem + need) return;
        }
        if (rem >= sizeof(rec_pkt_hdr_t)) {
            rec_pkt_hdr_t skip = { REC_PKT_MAGIC, PKT_SKIP, 0, 0, 0, 0 };
            memcpy(g_ring + g_ring_head, &skip, sizeof(skip));
        }
        g_ring_head = 0;
    }

    rec_pkt_hdr_t hdr = { REC_PKT_MAGIC, type, keyframe, 0, ts_ms, (uint32_t)len };
    memcpy(g_ring + g_ring_head, &hdr, sizeof(hdr));
    memcpy(g_ring + g_ring_head + sizeof(hdr), data, len);
    g_ring_head += need;
    if (g_ring_head >= REC_RING_SIZE) g_ring_head = 0;
}

int recorder_is_active(void)
{
    return g_enabled && g_started && !g_quit;
}

void recorder_push_video(const uint8_t *data, size_t len, uint32_t ts_ms, int is_keyframe)
{
    if (!recorder_is_active() || !data || len == 0) return;
    pthread_mutex_lock(&g_lock);
    if (g_enabled && g_ring) {
        ring_push(PKT_VIDEO, (uint8_t)(is_keyframe ? 1 : 0), ts_ms, data, len);
        if (!g_on_motion || rec_trigger_active())
            pthread_cond_signal(&g_cond);
    }
    pthread_mutex_unlock(&g_lock);
}

void recorder_push_audio(const int16_t *pcm, size_t n_samples)
{
    if (!recorder_is_active() || !pcm || n_samples == 0) return;
    pthread_mutex_lock(&g_lock);
    if (g_enabled && g_ring) {
        ring_push(PKT_AUDIO, 1, 0, pcm, n_samples * sizeof(int16_t));
        if (!g_on_motion || rec_trigger_active())
            pthread_cond_signal(&g_cond);
    }
    pthread_mutex_unlock(&g_lock);
}

/* -------------------------------------------------------------------------
 * Writer thread
 * ------------------------------------------------------------------------- */
static void *recorder_thread(void *arg)
{
    (void)arg;
    avi_writer_t avi;
    memset(&avi, 0, sizeof(avi));
    uint8_t *pkt_buf = malloc(REC_RING_SIZE / 2);
    long long last_sd_check_ms = 0;
    long long last_space_check_ms = 0;

    /* Auto-mount SD card at startup if present and not explicitly unmounted */
    if (!g_user_unmounted && !recorder_sd_mounted() && access("/dev/mmcblk0", F_OK) == 0) {
        recorder_sd_mount();
        last_sd_check_ms = mono_ms();
    }

    for (;;) {
        pthread_mutex_lock(&g_lock);
        while (!g_quit) {
            int want = g_enabled && (!g_on_motion || rec_trigger_active());
            if (!want && avi.fp != NULL) break;
            if (want && (g_ring_head != g_ring_tail)) break;
            if (!want) {
                g_state = REC_STATE_OFF;
                g_cur_file[0] = '\0';
                g_cur_bytes = 0;
            }
            int poll_ms = (g_enabled && g_on_motion) ? 200 : 3000;
            cond_timedwait_ms(poll_ms);

            /* While idle (e.g. recording off or waiting for motion), still
             * auto-mount an inserted SD card unless user safely unmounted it. */
            if (!g_quit && !avi.fp) {
                long long now_idle = mono_ms();
                if (now_idle - last_sd_check_ms >= 3000) {
                    last_sd_check_ms = now_idle;
                    pthread_mutex_unlock(&g_lock);
                    int dev_present = (access("/dev/mmcblk0", F_OK) == 0);
                    if (g_user_unmounted) {
                        if (!dev_present) g_user_unmounted = 0; /* card pulled -> re-arm auto-mount */
                    } else if (dev_present && !recorder_sd_mounted()) {
                        recorder_sd_mount();
                    }
                    pthread_mutex_lock(&g_lock);
                }
            }
        }

        int want_rec = !g_quit && g_enabled && (!g_on_motion || rec_trigger_active());
        if (!want_rec) {
            pthread_mutex_unlock(&g_lock);
            if (avi.fp) {
                avi_close(&avi);
                pthread_mutex_lock(&g_lock);
                g_cur_file[0] = '\0';
                g_cur_bytes = 0;
                g_state = REC_STATE_OFF;
                pthread_mutex_unlock(&g_lock);
            }
            if (g_quit) break;
            continue;
        }

        /* Pop one packet if available */
        rec_pkt_hdr_t hdr;
        int have_pkt = 0;
        while (g_ring_head != g_ring_tail) {
            if (REC_RING_SIZE - g_ring_tail < sizeof(rec_pkt_hdr_t)) {
                g_ring_tail = 0;
                continue;
            }
            memcpy(&hdr, g_ring + g_ring_tail, sizeof(hdr));
            if (hdr.magic != REC_PKT_MAGIC || hdr.type == PKT_SKIP) {
                g_ring_tail = 0;
                continue;
            }
            size_t total = sizeof(hdr) + hdr.len;
            if (hdr.len <= REC_RING_SIZE / 2 && g_ring_tail + total <= REC_RING_SIZE && pkt_buf) {
                memcpy(pkt_buf, g_ring + g_ring_tail + sizeof(hdr), hdr.len);
                have_pkt = 1;
            }
            g_ring_tail += total;
            if (g_ring_tail >= REC_RING_SIZE) g_ring_tail = 0;
            break;
        }

        int seg_sec     = g_segment_sec;
        int allow_loop  = g_loop;
        int min_free_mb = g_min_free_mb;
        if (!have_pkt) {
            cond_timedwait_ms(50);
            pthread_mutex_unlock(&g_lock);
            continue;
        }
        pthread_mutex_unlock(&g_lock);

        long long now_m = mono_ms();

        /* Ensure SD card is mounted */
        if (!recorder_sd_mounted()) {
            if (last_sd_check_ms == 0 || now_m - last_sd_check_ms >= 3000) {
                last_sd_check_ms = now_m;
                if (recorder_sd_mount() != 0) {
                    pthread_mutex_lock(&g_lock);
                    g_state = REC_STATE_WAITING_SD;
                    pthread_mutex_unlock(&g_lock);
                    continue;
                }
            } else {
                pthread_mutex_lock(&g_lock);
                g_state = REC_STATE_WAITING_SD;
                pthread_mutex_unlock(&g_lock);
                continue;
            }
        }

        /* Periodic free-space check & power-loss header checkpoint during recording */
        if (avi.fp && now_m - last_space_check_ms >= 10000) {
            last_space_check_ms = now_m;
            avi_checkpoint(&avi);
            int sp = ensure_free_space(min_free_mb, allow_loop, avi.filename);
            if (sp == 1) {
                avi_close(&avi);
                pthread_mutex_lock(&g_lock);
                g_state = REC_STATE_FULL;
                g_cur_file[0] = '\0';
                g_cur_bytes = 0;
                pthread_mutex_unlock(&g_lock);
                continue;
            }
        }

        /* Rotate segment on keyframe when segment duration elapsed */
        if (avi.fp && hdr.type == PKT_VIDEO && hdr.keyframe) {
            if (now_m - avi.start_mono_ms >= (long long)seg_sec * 1000LL) {
                avi_close(&avi);
            }
        }

        /* Open new segment on keyframe */
        if (!avi.fp) {
            if (hdr.type != PKT_VIDEO || !hdr.keyframe) continue;

            int sp = ensure_free_space(min_free_mb, allow_loop, NULL);
            if (sp == 1) {
                pthread_mutex_lock(&g_lock);
                g_state = REC_STATE_FULL;
                g_cur_file[0] = '\0';
                g_cur_bytes = 0;
                pthread_mutex_unlock(&g_lock);
                continue;
            } else if (sp < 0 || avi_open(&avi) < 0) {
                pthread_mutex_lock(&g_lock);
                g_state = REC_STATE_ERROR;
                g_cur_file[0] = '\0';
                g_cur_bytes = 0;
                pthread_mutex_unlock(&g_lock);
                continue;
            }
            pthread_mutex_lock(&g_lock);
            g_state = REC_STATE_RECORDING;
            snprintf(g_cur_file, sizeof(g_cur_file), "%s", avi.filename);
            g_cur_bytes = avi.bytes_written;
            pthread_mutex_unlock(&g_lock);
            last_space_check_ms = now_m;
        }

        /* Write chunk */
        int wr_err = 0;
        if (hdr.type == PKT_VIDEO) {
            if (avi_write_chunk(&avi, "00dc", pkt_buf, hdr.len,
                                hdr.keyframe ? 0x10u : 0u) < 0)
                wr_err = 1;
            else {
                if (!avi.has_first_ts) {
                    avi.first_ts_ms  = hdr.ts_ms;
                    avi.has_first_ts = 1;
                }
                avi.last_ts_ms = hdr.ts_ms;
                avi.video_frames++;
            }
        } else if (hdr.type == PKT_AUDIO) {
            if (avi_write_chunk(&avi, "01wb", pkt_buf, hdr.len, 0x10u) < 0)
                wr_err = 1;
            else
                avi.audio_samples += hdr.len / (AUDIO_CHANNELS * (AUDIO_BITS / 8));
        }

        if (wr_err) {
            printf("[recorder] write error on %s, closing segment\n", avi.filename);
            avi_close(&avi);
            if (allow_loop) ensure_free_space(min_free_mb, 1, NULL);
            pthread_mutex_lock(&g_lock);
            g_state = REC_STATE_ERROR;
            g_cur_file[0] = '\0';
            g_cur_bytes = 0;
            pthread_mutex_unlock(&g_lock);
        } else {
            pthread_mutex_lock(&g_lock);
            g_state = REC_STATE_RECORDING;
            g_cur_bytes = avi.bytes_written;
            pthread_mutex_unlock(&g_lock);
        }
    }

    if (avi.fp) avi_close(&avi);
    free(pkt_buf);
    return NULL;
}

/* -------------------------------------------------------------------------
 * Public lifecycle & config
 * ------------------------------------------------------------------------- */
int recorder_start(void)
{
    pthread_mutex_lock(&g_lock);
    if (g_started) {
        pthread_mutex_unlock(&g_lock);
        return 0;
    }
    if (!g_cond_inited) {
        pthread_condattr_t cattr;
        pthread_condattr_init(&cattr);
        pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
        pthread_cond_init(&g_cond, &cattr);
        pthread_condattr_destroy(&cattr);
        g_cond_inited = 1;
    }
    g_ring = malloc(REC_RING_SIZE);
    if (!g_ring) {
        pthread_mutex_unlock(&g_lock);
        return -1;
    }
    g_ring_head = 0;
    g_ring_tail = 0;
    g_quit      = 0;
    g_started   = 1;
    pthread_mutex_unlock(&g_lock);

    if (pthread_create(&g_thread, NULL, recorder_thread, NULL) != 0) {
        pthread_mutex_lock(&g_lock);
        free(g_ring);
        g_ring    = NULL;
        g_started = 0;
        pthread_mutex_unlock(&g_lock);
        return -1;
    }
    printf("[recorder] initialized (dir=%s)\n", RECORD_DIR);
    return 0;
}

void recorder_stop(void)
{
    pthread_mutex_lock(&g_lock);
    if (!g_started) {
        pthread_mutex_unlock(&g_lock);
        return;
    }
    g_quit = 1;
    pthread_cond_broadcast(&g_cond);
    pthread_mutex_unlock(&g_lock);

    pthread_join(g_thread, NULL);

    pthread_mutex_lock(&g_lock);
    free(g_ring);
    g_ring    = NULL;
    g_started = 0;
    g_state   = REC_STATE_OFF;
    pthread_mutex_unlock(&g_lock);
}

void recorder_set_enabled(int en)
{
    pthread_mutex_lock(&g_lock);
    int new_en = en ? 1 : 0;
    if (new_en != g_enabled) {
        g_enabled = new_en;
        if (new_en) {
            g_user_unmounted = 0;
            g_ring_head = g_ring_tail = 0;
            g_drop_wait_kf = 1;
        }
        pthread_cond_broadcast(&g_cond);
    }
    pthread_mutex_unlock(&g_lock);
}

int recorder_get_enabled(void)
{
    pthread_mutex_lock(&g_lock);
    int v = g_enabled;
    pthread_mutex_unlock(&g_lock);
    return v;
}

void recorder_set_segment_sec(int sec)
{
    if (sec < 30) sec = 30;
    if (sec > 3600) sec = 3600;
    pthread_mutex_lock(&g_lock);
    g_segment_sec = sec;
    pthread_mutex_unlock(&g_lock);
}

int recorder_get_segment_sec(void)
{
    pthread_mutex_lock(&g_lock);
    int v = g_segment_sec;
    pthread_mutex_unlock(&g_lock);
    return v;
}

void recorder_set_loop(int loop)
{
    pthread_mutex_lock(&g_lock);
    g_loop = loop ? 1 : 0;
    pthread_mutex_unlock(&g_lock);
}

int recorder_get_loop(void)
{
    pthread_mutex_lock(&g_lock);
    int v = g_loop;
    pthread_mutex_unlock(&g_lock);
    return v;
}

void recorder_set_min_free_mb(int mb)
{
    if (mb < 50) mb = 50;
    if (mb > 4096) mb = 4096;
    pthread_mutex_lock(&g_lock);
    g_min_free_mb = mb;
    pthread_mutex_unlock(&g_lock);
}

int recorder_get_min_free_mb(void)
{
    pthread_mutex_lock(&g_lock);
    int v = g_min_free_mb;
    pthread_mutex_unlock(&g_lock);
    return v;
}

void recorder_set_on_motion(int on)
{
    pthread_mutex_lock(&g_lock);
    g_on_motion = on ? 1 : 0;
    pthread_cond_broadcast(&g_cond);
    pthread_mutex_unlock(&g_lock);
}

int recorder_get_on_motion(void)
{
    pthread_mutex_lock(&g_lock);
    int v = g_on_motion;
    pthread_mutex_unlock(&g_lock);
    return v;
}

rec_state_t recorder_get_state(void)
{
    pthread_mutex_lock(&g_lock);
    rec_state_t s = g_state;
    pthread_mutex_unlock(&g_lock);
    return s;
}

const char *recorder_state_name(rec_state_t s)
{
    switch (s) {
    case REC_STATE_OFF:        return "off";
    case REC_STATE_WAITING_SD: return "waiting_sd";
    case REC_STATE_RECORDING:  return "recording";
    case REC_STATE_FULL:       return "full";
    case REC_STATE_ERROR:      return "error";
    default:                   return "unknown";
    }
}

void recorder_get_current_file(char *out, size_t cap)
{
    if (!out || cap == 0) return;
    pthread_mutex_lock(&g_lock);
    snprintf(out, cap, "%s", g_cur_file[0] ? g_cur_file : "none");
    pthread_mutex_unlock(&g_lock);
}

uint64_t recorder_get_current_bytes(void)
{
    pthread_mutex_lock(&g_lock);
    uint64_t b = g_cur_bytes;
    pthread_mutex_unlock(&g_lock);
    return b;
}
