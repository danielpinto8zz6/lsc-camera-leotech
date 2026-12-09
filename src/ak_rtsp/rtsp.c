#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <stdint.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <smolrtsp.h>
#include <smolrtsp/types/rtcp.h>
#include <interface99.h>
#include <datatype99.h>

#include "ak_rtsp.h"
#include "ak_ioctls.h"
#include "audio.h"
#include "md5.h"
#include "recorder.h"
#include "rtsp.h"

#define MAX_RTSP_CLIENTS   4
#define MEDIA_VIDEO_SLOTS  32
#define MEDIA_VIDEO_ARENA  (768 * 1024)
#define MEDIA_AUDIO_SLOTS  64

/* -------------------------------------------------------------------------
 * Optional RTSP authentication (RFC 2617 Digest MD5 + Basic fallback)
 * ------------------------------------------------------------------------- */
#define RTSP_AUTH_REALM "ak_rtsp"

static pthread_mutex_t g_auth_lock = PTHREAD_MUTEX_INITIALIZER;
static char g_rtsp_user[48] = "";
static char g_rtsp_pass[48] = "";

int rtsp_auth_valid_token(const char *s)
{
    if (!s || !s[0]) return 0;
    size_t len = strlen(s);
    if (len >= 48) return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c <= 0x20 || c >= 0x7f || c == ':' || c == '"' || c == '\\')
            return 0;
    }
    return 1;
}

void rtsp_set_auth(const char *user, const char *pass)
{
    pthread_mutex_lock(&g_auth_lock);
    snprintf(g_rtsp_user, sizeof(g_rtsp_user), "%s", user ? user : "");
    snprintf(g_rtsp_pass, sizeof(g_rtsp_pass), "%s", pass ? pass : "");
    pthread_mutex_unlock(&g_auth_lock);
}

void rtsp_get_auth(char *user, size_t ucap, char *pass, size_t pcap)
{
    pthread_mutex_lock(&g_auth_lock);
    if (user && ucap) snprintf(user, ucap, "%s", g_rtsp_user);
    if (pass && pcap) snprintf(pass, pcap, "%s", g_rtsp_pass);
    pthread_mutex_unlock(&g_auth_lock);
}

static void md5_hex(const char *s, char out[33])
{
    md5_ctx c;
    uint8_t d[16];
    md5_init(&c);
    md5_update(&c, s, strlen(s));
    md5_final(&c, d);
    for (int i = 0; i < 16; i++)
        sprintf(out + i * 2, "%02x", d[i]);
}

static void gen_nonce_hex(char out[33])
{
    uint8_t b[16];
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0 || read(fd, b, sizeof(b)) != (ssize_t)sizeof(b)) {
        for (size_t i = 0; i < sizeof(b); i++) b[i] = (uint8_t)rand();
    }
    if (fd >= 0) close(fd);
    for (size_t i = 0; i < sizeof(b); i++)
        sprintf(out + i * 2, "%02x", b[i]);
}

static int ct_str_eq(const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b);
    if (la != lb) return 0;
    unsigned char diff = 0;
    for (size_t i = 0; i < la; i++)
        diff |= (unsigned char)(a[i] ^ b[i]);
    return diff == 0;
}

static int ct_str_eq_ci(const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b);
    if (la != lb) return 0;
    unsigned char diff = 0;
    for (size_t i = 0; i < la; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        diff |= (unsigned char)(ca ^ cb);
    }
    return diff == 0;
}

static bool find_header_ci(const SmolRTSP_HeaderMap *map, const char *key,
                           CharSlice99 *out)
{
    size_t klen = strlen(key);
    for (size_t i = 0; i < map->len; i++) {
        if (map->headers[i].key.len == klen &&
            strncasecmp(map->headers[i].key.ptr, key, klen) == 0) {
            if (out) *out = map->headers[i].value;
            return true;
        }
    }
    return false;
}

static int digest_param(const char *src, const char *key, char *out, size_t cap)
{
    size_t klen = strlen(key);
    const char *p = src;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == ',') p++;
        if (!*p) break;
        const char *kstart = p;
        while (*p && *p != '=' && *p != ',' && *p != ' ' && *p != '\t') p++;
        size_t len = (size_t)(p - kstart);
        while (*p == ' ' || *p == '\t') p++;
        if (*p != '=') {
            while (*p && *p != ',') p++;
            continue;
        }
        p++;
        while (*p == ' ' || *p == '\t') p++;
        const char *vstart;
        size_t vlen = 0;
        if (*p == '"') {
            p++;
            vstart = p;
            while (*p && *p != '"') p++;
            vlen = (size_t)(p - vstart);
            if (*p == '"') p++;
        } else {
            vstart = p;
            while (*p && *p != ',' && *p != ' ' && *p != '\t') p++;
            vlen = (size_t)(p - vstart);
        }
        if (len == klen && strncasecmp(kstart, key, klen) == 0) {
            if (vlen >= cap) vlen = cap - 1;
            memcpy(out, vstart, vlen);
            out[vlen] = '\0';
            return 0;
        }
    }
    out[0] = '\0';
    return -1;
}

static size_t b64_encode(const uint8_t *in, size_t len, char *out, size_t cap)
{
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (size_t i = 0; i < len && o + 4 < cap; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < len) v |= (uint32_t)in[i + 1] << 8;
        if (i + 2 < len) v |= (uint32_t)in[i + 2];
        out[o++] = tbl[(v >> 18) & 0x3F];
        out[o++] = tbl[(v >> 12) & 0x3F];
        out[o++] = (i + 1 < len) ? tbl[(v >> 6) & 0x3F] : '=';
        out[o++] = (i + 2 < len) ? tbl[v & 0x3F] : '=';
    }
    out[o] = '\0';
    return o;
}

static int check_rtsp_auth(const char *auth_str, const char *method,
                           const char *user, const char *pass, const char *nonce)
{
    if (!auth_str) return 0;
    if (strncasecmp(auth_str, "Digest ", 7) == 0) {
        const char *params = auth_str + 7;
        char d_user[64], d_realm[64], d_nonce[64], d_uri[256], d_resp[64];
        char d_qop[32], d_nc[32], d_cnonce[64];
        if (digest_param(params, "username", d_user, sizeof(d_user)) != 0 ||
            digest_param(params, "realm",    d_realm, sizeof(d_realm)) != 0 ||
            digest_param(params, "nonce",    d_nonce, sizeof(d_nonce)) != 0 ||
            digest_param(params, "uri",      d_uri, sizeof(d_uri)) != 0 ||
            digest_param(params, "response", d_resp, sizeof(d_resp)) != 0)
            return 0;
        if (!ct_str_eq(d_user, user) ||
            strcmp(d_realm, RTSP_AUTH_REALM) != 0 ||
            !ct_str_eq(d_nonce, nonce))
            return 0;

        char a1[192], ha1[33], a2[320], ha2[33], buf[320], expected[33];
        snprintf(a1, sizeof(a1), "%s:%s:%s", user, RTSP_AUTH_REALM, pass);
        md5_hex(a1, ha1);
        snprintf(a2, sizeof(a2), "%s:%s", method, d_uri);
        md5_hex(a2, ha2);

        if (digest_param(params, "qop", d_qop, sizeof(d_qop)) == 0 && d_qop[0]) {
            if (digest_param(params, "nc", d_nc, sizeof(d_nc)) != 0 ||
                digest_param(params, "cnonce", d_cnonce, sizeof(d_cnonce)) != 0)
                return 0;
            snprintf(buf, sizeof(buf), "%s:%s:%s:%s:%s:%s",
                     ha1, nonce, d_nc, d_cnonce, d_qop, ha2);
        } else {
            snprintf(buf, sizeof(buf), "%s:%s:%s", ha1, nonce, ha2);
        }
        md5_hex(buf, expected);
        return ct_str_eq_ci(d_resp, expected);
    }

    if (strncasecmp(auth_str, "Basic ", 6) == 0) {
        char creds[100], b64[160];
        int cl = snprintf(creds, sizeof(creds), "%s:%s", user, pass);
        b64_encode((const uint8_t *)creds, (size_t)cl, b64, sizeof(b64));
        return ct_str_eq(auth_str + 6, b64);
    }
    return 0;
}

/* -------------------------------------------------------------------------
 * Shared media ring (single VENC/audio producer -> recorder + N RTSP clients)
 * ------------------------------------------------------------------------- */
typedef struct {
    uint64_t seq;
    size_t   off;
    size_t   len;
    uint32_t ts_ms;
    uint8_t  is_kf;
} vslot_t;

typedef struct {
    uint64_t seq;
    size_t   n_samples;
    int16_t  pcm[AUDIO_PERIOD_SAMPLES];
} aslot_t;

static pthread_mutex_t g_media_lock     = PTHREAD_MUTEX_INITIALIZER;
static pthread_t       g_media_tid;
static volatile int    g_media_run      = 0;
static volatile int    g_active_clients = 0;

static uint8_t *g_varena      = NULL;
static size_t   g_vwrite_off  = 0;
static vslot_t  g_vslots[MEDIA_VIDEO_SLOTS];
static uint64_t g_vseq        = 1;
static uint64_t g_voldest_seq = 1;

static aslot_t  g_aslots[MEDIA_AUDIO_SLOTS];
static uint64_t g_aseq        = 1;

static int ranges_overlap(size_t a0, size_t a1, size_t b0, size_t b1)
{
    return a0 < b1 && b0 < a1;
}

static void media_push_video(const uint8_t *data, size_t len, uint32_t ts_ms, int is_kf)
{
    if (!g_varena || len == 0 || len > MEDIA_VIDEO_ARENA) return;

    pthread_mutex_lock(&g_media_lock);
    size_t off = g_vwrite_off;
    if (off + len > MEDIA_VIDEO_ARENA) off = 0;

    /* Evict oldest slots whose slot index or byte range would be overwritten */
    while (g_voldest_seq < g_vseq) {
        if (g_vseq - g_voldest_seq >= MEDIA_VIDEO_SLOTS) {
            g_voldest_seq++;
            continue;
        }
        vslot_t *old = &g_vslots[g_voldest_seq % MEDIA_VIDEO_SLOTS];
        if (ranges_overlap(off, off + len, old->off, old->off + old->len)) {
            g_voldest_seq++;
            continue;
        }
        break;
    }

    memcpy(g_varena + off, data, len);
    vslot_t *s = &g_vslots[g_vseq % MEDIA_VIDEO_SLOTS];
    s->seq   = g_vseq;
    s->off   = off;
    s->len   = len;
    s->ts_ms = ts_ms;
    s->is_kf = (uint8_t)(is_kf ? 1 : 0);

    g_vwrite_off = off + len;
    if (g_vwrite_off >= MEDIA_VIDEO_ARENA) g_vwrite_off = 0;
    g_vseq++;
    pthread_mutex_unlock(&g_media_lock);
}

static void media_push_audio(const int16_t *pcm, size_t n_samples)
{
    if (n_samples == 0 || n_samples > AUDIO_PERIOD_SAMPLES) return;
    pthread_mutex_lock(&g_media_lock);
    aslot_t *s = &g_aslots[g_aseq % MEDIA_AUDIO_SLOTS];
    s->seq       = g_aseq;
    s->n_samples = n_samples;
    memcpy(s->pcm, pcm, n_samples * sizeof(int16_t));
    g_aseq++;
    pthread_mutex_unlock(&g_media_lock);
}

/* Pick initial video sequence: latest keyframe in ring for instant playback,
 * or current head (wait for next keyframe) if none is cached. */
static uint64_t media_pick_start_vseq(bool *wait_kf)
{
    pthread_mutex_lock(&g_media_lock);
    uint64_t start = g_vseq;
    *wait_kf = true;
    for (uint64_t q = g_vseq; q > g_voldest_seq; q--) {
        vslot_t *s = &g_vslots[(q - 1) % MEDIA_VIDEO_SLOTS];
        if (s->seq == q - 1 && s->is_kf) {
            start = s->seq;
            *wait_kf = false;
            break;
        }
    }
    pthread_mutex_unlock(&g_media_lock);
    return start;
}

static uint64_t media_current_aseq(void)
{
    pthread_mutex_lock(&g_media_lock);
    uint64_t a = g_aseq;
    pthread_mutex_unlock(&g_media_lock);
    return a;
}

/* Returns 1 if a frame was copied into *buf_io (growing it if needed), 0 if none ready. */
static int media_pop_video(uint64_t *next_seq, bool *wait_kf,
                           uint8_t **buf_io, size_t *cap_io,
                           size_t *out_len, uint32_t *out_ts_ms)
{
    pthread_mutex_lock(&g_media_lock);
    if (*next_seq < g_voldest_seq) {
        *next_seq = g_voldest_seq;
        *wait_kf = true;
    }

    while (*next_seq < g_vseq) {
        vslot_t *s = &g_vslots[*next_seq % MEDIA_VIDEO_SLOTS];
        if (s->seq != *next_seq) {
            *next_seq = g_voldest_seq;
            *wait_kf = true;
            continue;
        }
        if (*wait_kf && !s->is_kf) {
            (*next_seq)++;
            continue;
        }
        *wait_kf = false;
        if (s->len > *cap_io) {
            uint8_t *nb = realloc(*buf_io, s->len);
            if (!nb) {
                pthread_mutex_unlock(&g_media_lock);
                return 0;
            }
            *buf_io = nb;
            *cap_io = s->len;
        }
        memcpy(*buf_io, g_varena + s->off, s->len);
        *out_len   = s->len;
        *out_ts_ms = s->ts_ms;
        (*next_seq)++;
        pthread_mutex_unlock(&g_media_lock);
        return 1;
    }
    pthread_mutex_unlock(&g_media_lock);
    return 0;
}

static int media_pop_audio(uint64_t *next_seq, int16_t *out_pcm, size_t *out_samples)
{
    pthread_mutex_lock(&g_media_lock);
    uint64_t oldest = g_aseq > MEDIA_AUDIO_SLOTS ? g_aseq - MEDIA_AUDIO_SLOTS : 1;
    if (*next_seq < oldest) *next_seq = oldest;
    if (*next_seq >= g_aseq) {
        pthread_mutex_unlock(&g_media_lock);
        return 0;
    }
    aslot_t *s = &g_aslots[*next_seq % MEDIA_AUDIO_SLOTS];
    *out_samples = s->n_samples;
    memcpy(out_pcm, s->pcm, s->n_samples * sizeof(int16_t));
    (*next_seq)++;
    pthread_mutex_unlock(&g_media_lock);
    return 1;
}

static void *media_producer_loop(void *arg)
{
    (void)arg;
    int max_len = venc_max_frame_size(ENC_WIDTH, ENC_HEIGHT);
    int frame_count = 0;
    uint64_t bitrate_window_start_ms = 0;
    uint64_t bitrate_window_bytes    = 0;
    int      bitrate_window_frames   = 0;
    const uint64_t bitrate_window_target_ms = (uint64_t)(ENC_GOP * 2) * 1000 / ENC_FPS;

    printf("[ak_rtsp] media producer started\n");

    while (g_media_run) {
        struct venc_stream_req req;
        memset(&req, 0, sizeof(req));
        req.chn_id = 0;
        req.len    = max_len;

        int got_video = 0;
        if (ioctl(g_chn0_fd, VENC_IOCTL_GET_STREAM, &req) == 0) {
            got_video = 1;
            void *data = (char *)g_venc_virt + (req.frame_offset - g_venc_phys);
            uint64_t ms_ts = (uint64_t)req.ts_hi << 32 | (uint64_t)(uint32_t)req.ts_lo;
            int is_kf = (req.frame_type_raw == FRAME_TYPE_I);

            if (g_active_clients > 0) {
                uint32_t rtp_ts = (uint32_t)(ms_ts * 90);
                if (is_kf || frame_count % 150 == 0)
                    printf("[ak_rtsp] frame#%d type=%s len=%d ts=%u clients=%d\n",
                           frame_count,
                           is_kf ? "I" : req.frame_type_raw == FRAME_TYPE_P ? "P" : "B",
                           req.len, rtp_ts, g_active_clients);
                frame_count++;

                if (bitrate_window_start_ms == 0) bitrate_window_start_ms = ms_ts;
                bitrate_window_bytes += (uint64_t)req.len;
                bitrate_window_frames++;
                uint64_t elapsed = ms_ts - bitrate_window_start_ms;
                if (elapsed >= bitrate_window_target_ms) {
                    double kbps = (double)(bitrate_window_bytes * 8) / (double)elapsed;
                    printf("[ak_rtsp] bitrate: %.0f kbps (%d frames, %llu bytes over %llums, ~2 GOPs)\n",
                           kbps, bitrate_window_frames,
                           (unsigned long long)bitrate_window_bytes,
                           (unsigned long long)elapsed);
                    bitrate_window_start_ms = ms_ts;
                    bitrate_window_bytes    = 0;
                    bitrate_window_frames   = 0;
                }
            }

            if (recorder_is_active()) {
                recorder_push_video((const uint8_t *)data, (size_t)req.len,
                                    (uint32_t)ms_ts, is_kf);
            }
            if (g_active_clients > 0) {
                media_push_video((const uint8_t *)data, (size_t)req.len,
                                 (uint32_t)ms_ts, is_kf);
            }

            if (ioctl(g_chn0_fd, VENC_IOCTL_RELEASE_STREAM, &req) < 0)
                perror("VENC_IOCTL_RELEASE_STREAM");
        } else if (errno != EAGAIN && errno != EFAULT && errno != EINTR) {
            perror("VENC_IOCTL_GET_STREAM");
            usleep(10000);
        }

        int16_t pcm[AUDIO_PERIOD_SAMPLES];
        size_t n_samples = 0;
        int got_audio = 0;
        for (int i = 0; i < 8; i++) {
            if (audio_get_frame(pcm, AUDIO_PERIOD_SAMPLES, &n_samples) <= 0) break;
            got_audio = 1;
            if (recorder_is_active())
                recorder_push_audio(pcm, n_samples);
            if (g_active_clients > 0)
                media_push_audio(pcm, n_samples);
        }

        if (!got_video && !got_audio)
            usleep(2000);
    }

    printf("[ak_rtsp] media producer stopped\n");
    return NULL;
}

int rtsp_media_start(void)
{
    if (g_media_run) return 0;
    g_varena = malloc(MEDIA_VIDEO_ARENA);
    if (!g_varena) return -1;
    memset(g_vslots, 0, sizeof(g_vslots));
    memset(g_aslots, 0, sizeof(g_aslots));
    g_vwrite_off  = 0;
    g_vseq        = 1;
    g_voldest_seq = 1;
    g_aseq        = 1;
    g_media_run   = 1;
    if (pthread_create(&g_media_tid, NULL, media_producer_loop, NULL) != 0) {
        perror("[ak_rtsp] media pthread_create");
        free(g_varena);
        g_varena = NULL;
        g_media_run = 0;
        return -1;
    }
    return 0;
}

void rtsp_media_stop(void)
{
    if (!g_media_run) return;
    g_media_run = 0;
    pthread_join(g_media_tid, NULL);
    /* Wait briefly for detached client threads to notice !g_media_run */
    for (int i = 0; i < 30; i++) {
        pthread_mutex_lock(&g_media_lock);
        int left = g_active_clients;
        pthread_mutex_unlock(&g_media_lock);
        if (left == 0) break;
        usleep(50000);
    }
    free(g_varena);
    g_varena = NULL;
}

/* -------------------------------------------------------------------------
 * Client connection context conforming to SmolRTSP_Controller interface
 * ------------------------------------------------------------------------- */
typedef struct {
    int socket_fd;
    struct sockaddr_storage addr;
    socklen_t addr_len;

    uint64_t session_id;
    bool is_playing;
    bool teardown;

    /* Per-track transport state (video and audio tracked independently so
     * TCP interleaved RTCP channels don't clobber each other). */
    bool    video_is_tcp;
    uint8_t video_rtp_channel;
    uint8_t video_rtcp_channel;
    int     rtp_udp_fd;
    int     rtcp_udp_fd;

    SmolRTSP_RtpTransport *rtp_transport;
    SmolRTSP_NalTransport *nal_transport;

    bool    audio_is_tcp;
    uint8_t audio_rtp_channel;
    uint8_t audio_rtcp_channel;
    int     audio_rtp_udp_fd;
    int     audio_rtcp_udp_fd;
    SmolRTSP_RtpTransport *audio_rtp_transport;

    /* Per-client stream cursors and audio RTP timestamp */
    uint64_t next_vseq;
    bool     wait_kf;
    uint64_t next_aseq;
    uint32_t audio_rtp_ts;
    bool     audio_rtp_ts_init;

    /* Next scheduled RTCP Sender Report (CLOCK_MONOTONIC seconds) */
    time_t next_rtcp_sr_sec;

    /* Per-connection Digest authentication nonce */
    char auth_nonce[33];
} Client;

declImpl(SmolRTSP_Controller, Client);

static void Client_drop(VSelf) {
    VSELF(Client);
    if (self->nal_transport) {
        VTABLE(SmolRTSP_NalTransport, SmolRTSP_Droppable).drop(self->nal_transport);
    } else if (self->rtp_transport) {
        VTABLE(SmolRTSP_RtpTransport, SmolRTSP_Droppable).drop(self->rtp_transport);
    }
    /* Note: smolrtsp_transport_udp takes ownership of the RTP UDP fd and
     * closes it in drop(); only close RTCP UDP fds (and RTP fd if transport
     * was never constructed). */
    if (self->rtcp_udp_fd >= 0) close(self->rtcp_udp_fd);

    if (self->audio_rtp_transport)
        VTABLE(SmolRTSP_RtpTransport, SmolRTSP_Droppable).drop(self->audio_rtp_transport);
    if (self->audio_rtcp_udp_fd >= 0) close(self->audio_rtcp_udp_fd);
}

impl(SmolRTSP_Droppable, Client);

static int setup_rtp_transport(Client *self, SmolRTSP_Context *ctx, const SmolRTSP_Request *req,
                                uint8_t payload_ty, uint32_t clock_rate,
                                SmolRTSP_RtpTransport **out_transport,
                                int *out_rtp_fd, int *out_rtcp_fd,
                                bool *out_is_tcp, uint8_t *out_rtp_ch, uint8_t *out_rtcp_ch) {
    CharSlice99 transport_val;
    if (!SmolRTSP_HeaderMap_find(&req->header_map, SMOLRTSP_HEADER_TRANSPORT, &transport_val)) {
        smolrtsp_respond(ctx, SMOLRTSP_STATUS_BAD_REQUEST, "Transport not present");
        return -1;
    }

    SmolRTSP_TransportConfig config;
    if (smolrtsp_parse_transport(&config, transport_val) == -1) {
        smolrtsp_respond(ctx, SMOLRTSP_STATUS_BAD_REQUEST, "Malformed Transport");
        return -1;
    }

    if (config.lower == SmolRTSP_LowerTransport_TCP) {
        ifLet(config.interleaved, SmolRTSP_ChannelPair_Some, interleaved) {
            *out_is_tcp  = true;
            *out_rtp_ch  = interleaved->rtp_channel;
            *out_rtcp_ch = interleaved->rtcp_channel;

            printf("[ak_rtsp] Transport: TCP interleaved (RTP ch %d, RTCP ch %d)\n",
                   (int)interleaved->rtp_channel, (int)interleaved->rtcp_channel);

            SmolRTSP_Transport t = smolrtsp_transport_tcp(
                SmolRTSP_Context_get_writer(ctx), interleaved->rtp_channel, 0);

            *out_transport = SmolRTSP_RtpTransport_new(t, payload_ty, clock_rate);

            smolrtsp_header(ctx, SMOLRTSP_HEADER_TRANSPORT,
                "RTP/AVP/TCP;unicast;interleaved=%d-%d",
                (int)interleaved->rtp_channel, (int)interleaved->rtcp_channel);
            return 0;
        }
        smolrtsp_respond(ctx, SMOLRTSP_STATUS_BAD_REQUEST, "interleaved not found");
        return -1;
    } else {
        ifLet(config.client_port, SmolRTSP_PortPair_Some, client_port) {
            *out_is_tcp = false;

            char ip_str[64] = "unknown";
            if (self->addr.ss_family == AF_INET) {
                inet_ntop(AF_INET, &((struct sockaddr_in *)&self->addr)->sin_addr,
                          ip_str, sizeof(ip_str));
            }
            printf("[ak_rtsp] Transport: UDP client %s RTP:%u RTCP:%u\n",
                   ip_str, client_port->rtp_port, client_port->rtcp_port);

            void *ip = smolrtsp_sockaddr_ip((struct sockaddr *)&self->addr);
            *out_rtp_fd = smolrtsp_dgram_socket(self->addr.ss_family, ip,
                                                 client_port->rtp_port);
            if (*out_rtp_fd < 0) {
                printf("[ak_rtsp] Failed to create UDP RTP socket\n");
                smolrtsp_respond_internal_error(ctx);
                return -1;
            }

            *out_rtcp_fd = smolrtsp_dgram_socket(self->addr.ss_family, ip,
                                                  client_port->rtcp_port);

            struct sockaddr_storage local_addr;
            socklen_t local_len = sizeof(local_addr);
            uint16_t local_rtp_port = 0, local_rtcp_port = 0;

            if (getsockname(*out_rtp_fd, (struct sockaddr *)&local_addr, &local_len) == 0)
                local_rtp_port = ntohs(((struct sockaddr_in *)&local_addr)->sin_port);
            if (*out_rtcp_fd >= 0 &&
                getsockname(*out_rtcp_fd, (struct sockaddr *)&local_addr, &local_len) == 0)
                local_rtcp_port = ntohs(((struct sockaddr_in *)&local_addr)->sin_port);

            printf("[ak_rtsp] Local UDP: RTP:%u RTCP:%u\n", local_rtp_port, local_rtcp_port);

            SmolRTSP_Transport t = smolrtsp_transport_udp(*out_rtp_fd);
            *out_transport = SmolRTSP_RtpTransport_new(t, payload_ty, clock_rate);

            smolrtsp_header(ctx, SMOLRTSP_HEADER_TRANSPORT,
                "RTP/AVP/UDP;unicast;client_port=%u-%u;server_port=%u-%u",
                client_port->rtp_port, client_port->rtcp_port,
                local_rtp_port, local_rtcp_port);
            return 0;
        }
        smolrtsp_respond(ctx, SMOLRTSP_STATUS_BAD_REQUEST, "client_port not found");
        return -1;
    }
}

static int setup_video_transport(Client *self, SmolRTSP_Context *ctx, const SmolRTSP_Request *req) {
    if (self->nal_transport) {
        VTABLE(SmolRTSP_NalTransport, SmolRTSP_Droppable).drop(self->nal_transport);
        self->nal_transport = NULL;
        self->rtp_transport = NULL;
    } else if (self->rtp_transport) {
        VTABLE(SmolRTSP_RtpTransport, SmolRTSP_Droppable).drop(self->rtp_transport);
        self->rtp_transport = NULL;
    }
    if (self->rtcp_udp_fd >= 0) { close(self->rtcp_udp_fd); self->rtcp_udp_fd = -1; }
    self->rtp_udp_fd = -1;
    if (setup_rtp_transport(self, ctx, req, 96, 90000,
                             &self->rtp_transport, &self->rtp_udp_fd, &self->rtcp_udp_fd,
                             &self->video_is_tcp, &self->video_rtp_channel, &self->video_rtcp_channel) < 0)
        return -1;
    self->nal_transport = SmolRTSP_NalTransport_new(self->rtp_transport);
    return 0;
}

static int setup_audio_transport(Client *self, SmolRTSP_Context *ctx, const SmolRTSP_Request *req) {
    if (self->audio_rtp_transport) {
        VTABLE(SmolRTSP_RtpTransport, SmolRTSP_Droppable).drop(self->audio_rtp_transport);
        self->audio_rtp_transport = NULL;
    }
    if (self->audio_rtcp_udp_fd >= 0) { close(self->audio_rtcp_udp_fd); self->audio_rtcp_udp_fd = -1; }
    self->audio_rtp_udp_fd = -1;
    return setup_rtp_transport(self, ctx, req, 97, AUDIO_SAMPLE_RATE,
                                &self->audio_rtp_transport,
                                &self->audio_rtp_udp_fd, &self->audio_rtcp_udp_fd,
                                &self->audio_is_tcp, &self->audio_rtp_channel, &self->audio_rtcp_channel);
}

static void Client_options(VSelf, SmolRTSP_Context *ctx, const SmolRTSP_Request *req) {
    VSELF(Client);
    (void)self; (void)req;
    smolrtsp_header(ctx, SMOLRTSP_HEADER_PUBLIC, "DESCRIBE, SETUP, PLAY, TEARDOWN");
    smolrtsp_respond_ok(ctx);
}

static void Client_describe(VSelf, SmolRTSP_Context *ctx, const SmolRTSP_Request *req) {
    VSELF(Client);
    (void)self; (void)req;
    char sdp_buf[768];
    snprintf(sdp_buf, sizeof(sdp_buf),
        "v=0\r\n"
        "o=- %llu %llu IN IP4 0.0.0.0\r\n"
        "s=ak_rtsp\r\n"
        "t=0 0\r\n"
        "m=video 0 RTP/AVP 96\r\n"
        "c=IN IP4 0.0.0.0\r\n"
        "a=rtpmap:96 H264/90000\r\n"
        "a=fmtp:96 packetization-mode=1\r\n"
        "a=control:streamid=0\r\n"
        "m=audio 0 RTP/AVP 97\r\n"
        "c=IN IP4 0.0.0.0\r\n"
        "a=rtpmap:97 L16/%d/%d\r\n"
        "a=control:streamid=1\r\n",
        (unsigned long long)time(NULL), (unsigned long long)time(NULL),
        AUDIO_SAMPLE_RATE, AUDIO_CHANNELS);

    smolrtsp_header(ctx, SMOLRTSP_HEADER_CONTENT_TYPE, "application/sdp");
    smolrtsp_body(ctx, CharSlice99_from_str(sdp_buf));
    smolrtsp_respond_ok(ctx);
}

static void Client_setup(VSelf, SmolRTSP_Context *ctx, const SmolRTSP_Request *req) {
    VSELF(Client);

    const char *uri = CharSlice99_alloca_c_str(req->start_line.uri);
    bool is_audio = strstr(uri, "streamid=1") != NULL;

    if (is_audio) {
        if (setup_audio_transport(self, ctx, req) < 0) return;
    } else {
        if (setup_video_transport(self, ctx, req) < 0) return;
    }

    if (self->session_id == 0) self->session_id = (uint64_t)rand();
    smolrtsp_header(ctx, SMOLRTSP_HEADER_SESSION, "%llu", (unsigned long long)self->session_id);
    smolrtsp_respond_ok(ctx);
}

static void Client_play(VSelf, SmolRTSP_Context *ctx, const SmolRTSP_Request *req) {
    VSELF(Client);
    (void)req;
    self->next_vseq  = media_pick_start_vseq(&self->wait_kf);
    self->next_aseq  = media_current_aseq();
    self->is_playing = true;
    smolrtsp_header(ctx, SMOLRTSP_HEADER_RANGE, "npt=now-");
    smolrtsp_respond_ok(ctx);
}

static void Client_teardown(VSelf, SmolRTSP_Context *ctx, const SmolRTSP_Request *req) {
    VSELF(Client);
    (void)req;
    self->is_playing = false;
    self->teardown   = true;
    smolrtsp_respond_ok(ctx);
}

static void Client_unknown(VSelf, SmolRTSP_Context *ctx, const SmolRTSP_Request *req) {
    VSELF(Client);
    (void)self; (void)req;
    smolrtsp_respond(ctx, SMOLRTSP_STATUS_METHOD_NOT_ALLOWED, "Method Not Allowed");
}

static SmolRTSP_ControlFlow Client_before(VSelf, SmolRTSP_Context *ctx,
                                           const SmolRTSP_Request *req) {
    VSELF(Client);
    const char *method = CharSlice99_alloca_c_str(req->start_line.method);
    printf("[ak_rtsp] %s %s CSeq=%u\n",
           method,
           CharSlice99_alloca_c_str(req->start_line.uri),
           req->cseq);

    char user[48], pass[48];
    rtsp_get_auth(user, sizeof(user), pass, sizeof(pass));
    if (user[0] && pass[0] && strcmp(method, "OPTIONS") != 0) {
        CharSlice99 auth_hdr;
        bool found = find_header_ci(&req->header_map, "Authorization", &auth_hdr);
        const char *auth_str = found ? CharSlice99_alloca_c_str(auth_hdr) : NULL;
        if (!check_rtsp_auth(auth_str, method, user, pass, self->auth_nonce)) {
            smolrtsp_header(ctx, CharSlice99_from_str("WWW-Authenticate"),
                            "Digest realm=\"" RTSP_AUTH_REALM "\", nonce=\"%s\", algorithm=MD5",
                            self->auth_nonce);
            smolrtsp_header(ctx, CharSlice99_from_str("WWW-Authenticate"),
                            "Basic realm=\"" RTSP_AUTH_REALM "\"");
            smolrtsp_respond(ctx, SMOLRTSP_STATUS_UNAUTHORIZED, "Unauthorized");
            return SmolRTSP_ControlFlow_Break;
        }
    }
    return SmolRTSP_ControlFlow_Continue;
}

static void Client_after(VSelf, ssize_t ret, SmolRTSP_Context *ctx,
                          const SmolRTSP_Request *req) {
    VSELF(Client);
    (void)self; (void)ctx; (void)req;
    if (ret < 0) printf("[ak_rtsp] Failed to respond to client\n");
}

impl(SmolRTSP_Controller, Client);

/* -------------------------------------------------------------------------
 * Per-client H.264 / L16 / RTCP transmission
 * ------------------------------------------------------------------------- */
static int send_frame_nalus(Client *client, uint8_t *data, size_t len,
                            uint32_t timestamp)
{
    if (!client->nal_transport) return 0;
    size_t i = 0;
    while (i + 3 < len) {
        size_t start_code_len = 0;
        if (data[i] == 0x00 && data[i+1] == 0x00 &&
            data[i+2] == 0x00 && data[i+3] == 0x01)
            start_code_len = 4;
        else if (data[i] == 0x00 && data[i+1] == 0x00 && data[i+2] == 0x01)
            start_code_len = 3;

        if (start_code_len > 0) {
            size_t nalu_start = i + start_code_len;
            size_t next_nalu_start = len;
            size_t j = nalu_start;
            while (j + 2 < len) {
                if (data[j] == 0x00 && data[j+1] == 0x00 && data[j+2] == 0x01) {
                    next_nalu_start = (j > 0 && data[j-1] == 0x00) ? j - 1 : j;
                    break;
                }
                j++;
            }

            size_t nalu_len = next_nalu_start - nalu_start;
            if (nalu_len > 0) {
                uint8_t nalu_type = data[nalu_start] & 0x1F;
                SmolRTSP_H264NalHeader h264_hdr =
                    SmolRTSP_H264NalHeader_parse(data[nalu_start]);
                SmolRTSP_NalUnit nalu = {
                    .header  = SmolRTSP_NalHeader_H264(h264_hdr),
                    .payload = U8Slice99_new(data + nalu_start + 1, nalu_len - 1),
                };
                bool is_vcl = (nalu_type >= 1 && nalu_type <= 5);
                if (SmolRTSP_NalTransport_send_packet(
                        client->nal_transport,
                        SmolRTSP_RtpTimestamp_Raw(timestamp),
                        is_vcl, nalu) == -1) {
                    perror("send RTP/NAL");
                    return -1;
                }
            }
            i = next_nalu_start;
        } else {
            i++;
        }
    }
    return 0;
}

static int send_audio_frames(Client *client)
{
    if (!client->audio_rtp_transport) return 0;

    int16_t  pcm[AUDIO_PERIOD_SAMPLES];
    uint16_t net_pcm[AUDIO_PERIOD_SAMPLES];
    size_t   n_samples = 0;
    int      sent = 0;

    while (sent < 8 && media_pop_audio(&client->next_aseq, pcm, &n_samples)) {
        for (size_t i = 0; i < n_samples; i++)
            net_pcm[i] = htons((uint16_t)pcm[i]);

        if (!client->audio_rtp_ts_init) {
            client->audio_rtp_ts = (uint32_t)rand();
            client->audio_rtp_ts_init = true;
        }

        U8Slice99 payload = U8Slice99_new((uint8_t *)net_pcm, n_samples * sizeof(uint16_t));
        if (SmolRTSP_RtpTransport_send_packet(
                client->audio_rtp_transport, SmolRTSP_RtpTimestamp_Raw(client->audio_rtp_ts),
                true, U8Slice99_empty(), payload) == -1) {
            perror("send RTP/audio");
            return -1;
        }

        client->audio_rtp_ts += (uint32_t)n_samples;
        sent++;
    }
    return sent;
}

#define RTCP_SR_INTERVAL_SEC 5

static int send_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    while (len > 0) {
        ssize_t n = send(fd, p, len, MSG_NOSIGNAL);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return -1;
        }
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

static int send_one_rtcp_sr(Client *client, SmolRTSP_RtpTransport *transport,
                            bool is_tcp, uint8_t rtcp_ch, int rtcp_fd)
{
    if (!transport) return 0;

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    uint32_t ntp_sec  = (uint32_t)ts.tv_sec + 2208988800u;
    uint32_t ntp_frac = (uint32_t)(((uint64_t)ts.tv_nsec << 32) / 1000000000ull);

    SmolRTSP_RtcpSr sr = {
        .padding     = false,
        .rc          = 0,
        .ssrc        = SmolRTSP_RtpTransport_ssrc(transport),
        .ntp_sec     = htonl(ntp_sec),
        .ntp_frac    = htonl(ntp_frac),
        .rtp_ts      = htonl(SmolRTSP_RtpTransport_last_rtp_ts(transport)),
        .pkt_count   = htonl(SmolRTSP_RtpTransport_pkt_count(transport)),
        .octet_count = htonl(SmolRTSP_RtpTransport_octet_count(transport)),
    };

    if (is_tcp) {
        uint8_t frame[4 + SMOLRTSP_RTCP_SR_SIZE_BASE];
        frame[0] = '$';
        frame[1] = rtcp_ch;
        frame[2] = (uint8_t)(SMOLRTSP_RTCP_SR_SIZE_BASE >> 8);
        frame[3] = (uint8_t)(SMOLRTSP_RTCP_SR_SIZE_BASE & 0xFF);
        uint8_t *ser = SmolRTSP_RtcpSr_serialize(sr, frame + 4);
        (void)ser;
        if (send_all(client->socket_fd, frame, sizeof(frame)) < 0) {
            perror("send TCP RTCP SR");
            return -1;
        }
    } else if (rtcp_fd >= 0) {
        uint8_t buf[SMOLRTSP_RTCP_SR_SIZE_BASE];
        if (write(rtcp_fd, SmolRTSP_RtcpSr_serialize(sr, buf), sizeof(buf)) < 0)
            perror("send UDP RTCP SR");
    }
    return 0;
}

static int send_rtcp_reports(Client *client)
{
    struct timespec mono;
    clock_gettime(CLOCK_MONOTONIC, &mono);
    if (mono.tv_sec < client->next_rtcp_sr_sec) return 0;
    client->next_rtcp_sr_sec = mono.tv_sec + RTCP_SR_INTERVAL_SEC;

    if (send_one_rtcp_sr(client, client->rtp_transport,
                         client->video_is_tcp, client->video_rtcp_channel,
                         client->rtcp_udp_fd) < 0)
        return -1;
    if (send_one_rtcp_sr(client, client->audio_rtp_transport,
                         client->audio_is_tcp, client->audio_rtcp_channel,
                         client->audio_rtcp_udp_fd) < 0)
        return -1;
    return 0;
}

/* -------------------------------------------------------------------------
 * Per-client thread
 * ------------------------------------------------------------------------- */
typedef struct {
    int client_fd;
    struct sockaddr_storage addr;
    socklen_t addr_len;
} client_arg_t;

/* Strip interleaved RTCP/RTP binary packets ($<ch><len><data>) that TCP
 * clients may send on the RTSP control socket before feeding SmolRTSP. */
static size_t strip_interleaved_packets(char *buf, size_t buf_len)
{
    while (buf_len >= 4 && buf[0] == '$') {
        uint16_t plen = (uint16_t)(((uint8_t)buf[2] << 8) | (uint8_t)buf[3]);
        size_t total = 4u + (size_t)plen;
        if (buf_len < total) break;
        memmove(buf, buf + total, buf_len - total);
        buf_len -= total;
    }
    return buf_len;
}

static void *client_thread(void *arg)
{
    client_arg_t *ca = (client_arg_t *)arg;
    int client_fd = ca->client_fd;

    struct timeval tv = { 5, 0 };
    setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    int one = 1;
    setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    Client client;
    memset(&client, 0, sizeof(client));
    client.socket_fd = client_fd;
    memcpy(&client.addr, &ca->addr, ca->addr_len);
    client.addr_len = ca->addr_len;
    client.rtp_udp_fd = -1;
    client.rtcp_udp_fd = -1;
    client.audio_rtp_udp_fd = -1;
    client.audio_rtcp_udp_fd = -1;
    gen_nonce_hex(client.auth_nonce);
    free(ca);

    SmolRTSP_Controller controller = DYN(Client, SmolRTSP_Controller, &client);
    SmolRTSP_Writer writer = smolrtsp_fd_writer(&client_fd);

    char buf[4096];
    size_t buf_len = 0;

    uint8_t *vbuf = NULL;
    size_t   vcap = 0;

    struct timespec mono_start;
    clock_gettime(CLOCK_MONOTONIC, &mono_start);
    time_t last_rx_sec = mono_start.tv_sec;

    printf("[ak_rtsp] Client connected (active=%d)\n", g_active_clients);

    while (g_media_run && !client.teardown) {
        int timeout_ms = client.is_playing ? 0 : 250;

        struct pollfd pfd;
        pfd.fd = client_fd;
        pfd.events = POLLIN;
        int poll_ret = poll(&pfd, 1, timeout_ms);

        if (poll_ret < 0) {
            if (errno == EINTR) continue;
            perror("poll");
            break;
        }

        if (poll_ret > 0) {
            ssize_t n = recv(client_fd, buf + buf_len, sizeof(buf) - buf_len - 1, 0);
            if (n < 0) {
                if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    perror("recv");
                    break;
                }
            } else if (n == 0) {
                printf("[ak_rtsp] Client disconnected\n");
                break;
            } else {
                struct timespec m;
                clock_gettime(CLOCK_MONOTONIC, &m);
                last_rx_sec = m.tv_sec;
                buf_len += (size_t)n;
                buf_len = strip_interleaved_packets(buf, buf_len);
                buf[buf_len] = '\0';

                while (buf_len > 0 && buf[0] != '$') {
                    SmolRTSP_Request req = SmolRTSP_Request_uninit();
                    CharSlice99 input = CharSlice99_new(buf, buf_len);
                    SmolRTSP_ParseResult res = SmolRTSP_Request_parse(&req, input);

                    bool should_consume = false;
                    size_t bytes_to_consume = 0;

                    match(res) {
                        of(SmolRTSP_ParseResult_Success, status) {
                            match(*status) {
                                of(SmolRTSP_ParseStatus_Complete, offset) {
                                    should_consume = true;
                                    bytes_to_consume = *offset;
                                }
                                otherwise {}
                            }
                        }
                        of(SmolRTSP_ParseResult_Failure, err) {
                            (void)err;
                            printf("[ak_rtsp] Request parse failed (%zu bytes buffered)\n",
                                   buf_len);
                            buf_len = 0;
                        }
                    }

                    if (!should_consume) break;

                    smolrtsp_dispatch(writer, controller, &req);
                    if (bytes_to_consume < buf_len) {
                        memmove(buf, buf + bytes_to_consume, buf_len - bytes_to_consume);
                        buf_len -= bytes_to_consume;
                    } else {
                        buf_len = 0;
                    }
                    buf_len = strip_interleaved_packets(buf, buf_len);
                    buf[buf_len] = '\0';
                }
            }
        } else if (!client.is_playing) {
            struct timespec m;
            clock_gettime(CLOCK_MONOTONIC, &m);
            if (m.tv_sec - last_rx_sec >= 30) {
                printf("[ak_rtsp] Idle client timed out\n");
                break;
            }
        }

        if (client.is_playing) {
            size_t   vlen  = 0;
            uint32_t ts_ms = 0;
            int sent_any = 0;

            if (media_pop_video(&client.next_vseq, &client.wait_kf,
                                &vbuf, &vcap, &vlen, &ts_ms)) {
                uint32_t rtp_ts = (uint32_t)((uint64_t)ts_ms * 90u);
                if (send_frame_nalus(&client, vbuf, vlen, rtp_ts) < 0) {
                    printf("[ak_rtsp] Video send error, closing client\n");
                    break;
                }
                sent_any = 1;
            }

            int aud = send_audio_frames(&client);
            if (aud < 0) {
                printf("[ak_rtsp] Audio send error, closing client\n");
                break;
            }
            if (aud > 0) sent_any = 1;

            if (send_rtcp_reports(&client) < 0) {
                printf("[ak_rtsp] RTCP send error, closing client\n");
                break;
            }

            if (!sent_any) {
                /* Wait briefly for incoming RTSP commands or next frame */
                poll(&pfd, 1, 10);
            }
        }
    }

    free(vbuf);
    VCALL(DYN(Client, SmolRTSP_Droppable, &client), drop);
    close(client_fd);

    pthread_mutex_lock(&g_media_lock);
    g_active_clients--;
    int left = g_active_clients;
    pthread_mutex_unlock(&g_media_lock);
    printf("[ak_rtsp] Client connection closed (active=%d)\n", left);
    return NULL;
}

int rtsp_spawn_client(int client_fd, const struct sockaddr_storage *client_addr,
                      socklen_t addr_len)
{
    pthread_mutex_lock(&g_media_lock);
    if (g_active_clients >= MAX_RTSP_CLIENTS) {
        pthread_mutex_unlock(&g_media_lock);
        printf("[ak_rtsp] Max clients (%d) reached, rejecting connection\n", MAX_RTSP_CLIENTS);
        close(client_fd);
        return -1;
    }
    g_active_clients++;
    pthread_mutex_unlock(&g_media_lock);

    client_arg_t *ca = malloc(sizeof(*ca));
    if (!ca) {
        pthread_mutex_lock(&g_media_lock);
        g_active_clients--;
        pthread_mutex_unlock(&g_media_lock);
        close(client_fd);
        return -1;
    }
    ca->client_fd = client_fd;
    memcpy(&ca->addr, client_addr, addr_len);
    ca->addr_len = addr_len;

    pthread_t tid;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 128 * 1024);
    int rc = pthread_create(&tid, &attr, client_thread, ca);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        free(ca);
        pthread_mutex_lock(&g_media_lock);
        g_active_clients--;
        pthread_mutex_unlock(&g_media_lock);
        close(client_fd);
        return -1;
    }
    return 0;
}
