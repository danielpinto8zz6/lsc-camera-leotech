/* LEO 2026-11-24: speaker output - see speaker.h */
#include <stdio.h>
#include "leo_time.h"
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <pthread.h>
#include <poll.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include "speaker.h"

#define SPK_RING_SAMPLES (8000 * 30)   /* 30 s buffer */
#define SPK_AMP_GPIO     69
#define SPK_AMP_OFF_MS   800

static int16_t         g_ring[SPK_RING_SAMPLES];
static size_t          g_head = 0, g_count = 0;          /* read pos, samples queued */
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_space;
static int             g_space_inited = 0;

static void space_cond_init(void)
{
    if (g_space_inited) return;
    pthread_condattr_t a;
    pthread_condattr_init(&a);
    pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
    pthread_cond_init(&g_space, &a);
    pthread_condattr_destroy(&a);
    g_space_inited = 1;
}
static volatile int    g_volume = 70;                     /* percent */
static volatile int    g_stream_enabled = 0;              /* port 8093 off by default */
static volatile int    g_amp_on = 0;
static long long       g_last_audio_ms = 0;
static volatile unsigned g_generation = 0;               /* bumps on STOP to abort streams */

static long long now_ms(void) { return leo_mono_ms(); }

static void gpio_write(const char *path, const char *val)
{
    int fd = open(path, O_WRONLY); if (fd < 0) return;
    (void)!write(fd, val, strlen(val)); close(fd);
}

extern int audio_speaker_amp(int on);
static void amp_set(int on)
{
    if (g_amp_on == on) return;
    g_amp_on = on;
    audio_speaker_amp(on);
}

void speaker_set_volume(int v) { if (v < 0) v = 0; if (v > 200) v = 200; g_volume = v; }
int  speaker_get_volume(void)  { return g_volume; }
void speaker_set_stream_enabled(int en) { g_stream_enabled = en ? 1 : 0; }
int  speaker_get_stream_enabled(void)   { return g_stream_enabled; }
int  speaker_is_playing(void)  { return g_count > 0; }

/* enqueue samples; block=1 waits for space (stream), block=0 drops overflow */
static size_t speaker_enqueue(const int16_t *s, size_t n, int block, unsigned gen)
{
    size_t done = 0;
    pthread_mutex_lock(&g_lock);
    space_cond_init();
    while (done < n) {
        if (gen != g_generation) break;
        size_t space = SPK_RING_SAMPLES - g_count;
        if (space == 0) {
            if (!block) break;
            struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); ts.tv_sec += 1;
            pthread_cond_timedwait(&g_space, &g_lock, &ts);
            continue;
        }
        size_t tail = (g_head + g_count) % SPK_RING_SAMPLES;
        size_t chunk = n - done;
        if (chunk > space) chunk = space;
        if (chunk > SPK_RING_SAMPLES - tail) chunk = SPK_RING_SAMPLES - tail;
        memcpy(&g_ring[tail], s + done, chunk * sizeof(int16_t));
        g_count += chunk; done += chunk;
    }
    pthread_mutex_unlock(&g_lock);
    return done;
}

void speaker_fill(int16_t *out, size_t n)
{
    size_t got = 0;
    pthread_mutex_lock(&g_lock);
    while (got < n && g_count > 0) {
        size_t chunk = n - got;
        if (chunk > g_count) chunk = g_count;
        if (chunk > SPK_RING_SAMPLES - g_head) chunk = SPK_RING_SAMPLES - g_head;
        memcpy(out + got, &g_ring[g_head], chunk * sizeof(int16_t));
        g_head = (g_head + chunk) % SPK_RING_SAMPLES;
        g_count -= chunk; got += chunk;
    }
    if (got && g_space_inited) pthread_cond_broadcast(&g_space);
    pthread_mutex_unlock(&g_lock);

    if (got < n) memset(out + got, 0, (n - got) * sizeof(int16_t));
    if (got) {
        int vol = g_volume;
        for (size_t i = 0; i < got; i++) {
            int v = (int)out[i] * vol / 100;
            if (v > 32767) v = 32767; else if (v < -32768) v = -32768;
            out[i] = (int16_t)v;
        }
        g_last_audio_ms = now_ms();
        amp_set(1);
    } else if (g_amp_on && now_ms() - g_last_audio_ms > SPK_AMP_OFF_MS) {
        amp_set(0);
    }
}

void speaker_stop(void)
{
    pthread_mutex_lock(&g_lock);
    g_generation++;
    g_head = 0; g_count = 0;
    if (g_space_inited) pthread_cond_broadcast(&g_space);
    pthread_mutex_unlock(&g_lock);
}

static int valid_name(const char *n)
{
    if (!*n || strlen(n) > 40) return 0;
    for (const char *p = n; *p; p++)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') || *p == '_' || *p == '-')) return 0;
    return 1;
}

#include "speaker_user.inc"

/* LEO build17: system voice prompts in SPEAKER_SOUND_DIR/sys (not listed, not deletable) */
int speaker_play_sys(const char *name)
{
    if (!valid_name(name)) return -1;
    char path[112]; snprintf(path, sizeof path, SPEAKER_SOUND_DIR "/sys/%s.adp", name);
    if (access(path, F_OK) == 0) return play_adp_path(path, name);   /* bilingual prompts, ADPCM */
    snprintf(path, sizeof path, SPEAKER_SOUND_DIR "/sys/%s.s16", name);
    int fd = open(path, O_RDONLY); if (fd < 0) return -1;
    unsigned gen = g_generation; int16_t buf[1024]; ssize_t r;
    while ((r = read(fd, buf, sizeof buf)) > 0)
        if (speaker_enqueue(buf, (size_t)r / 2, 0, gen) < (size_t)r / 2) break;
    close(fd);
    return 0;
}

/* LEO build24: speak the camera's IP address, English then Czech */
void net_ip_copy(char *out, size_t cap);
static void spk_gap(int ms)
{
    static const int16_t z[400] = { 0 };
    int n = 8 * ms;
    while (n > 0) { int c = n > 400 ? 400 : n; speaker_enqueue(z, (size_t)c, 0, g_generation); n -= c; }
}
static void say_ip_lang(const char *ip, const char *lang)
{
    char nm[24];
    snprintf(nm, sizeof nm, "ip_%s_intro", lang); speaker_play_sys(nm); spk_gap(180);
    for (const char *c = ip; *c; c++) {
        if (*c >= '0' && *c <= '9') snprintf(nm, sizeof nm, "ip_%s_%c", lang, *c);
        else if (*c == '.') snprintf(nm, sizeof nm, "ip_%s_dot", lang);
        else continue;
        speaker_play_sys(nm); spk_gap(70);
    }
}
void speaker_say_ip(int interrupt)
{
    char ip[20];
    net_ip_copy(ip, sizeof ip);
    if (interrupt) speaker_stop();
    if (!ip[0] || ip[0] == '?' || !strncmp(ip, "0.", 2)) { speaker_play_sys("ip_none"); return; }
    printf("[speaker] saying IP %s\n", ip);
    say_ip_lang(ip, "en"); spk_gap(450); say_ip_lang(ip, "cz");
}

/* LEO build25: boot announcements
 *  - first start of a new firmware version (after SD install / OTA): fw_ready
 *    ("The camera is now running the custom firmware.") - remembered in /etc/config/leo_fw_seen
 *  - no network 60 s after start: wifi_none (how to connect by QR code), repeated 2x every 5 min */
#include <pthread.h>
#include "qr.h"
const char *build_version_string(void);
#define LEO_FW_SEEN "/etc/config/leo_fw_seen"
static int net_ok(void)
{
    char ip[20];
    net_ip_copy(ip, sizeof ip);
    return ip[0] && ip[0] != '?' && strncmp(ip, "0.", 2);
}
static void *boot_announce(void *arg)
{
    (void)arg;
    sleep(10);
    const char *ver = build_version_string();
    char old[160] = { 0 };
    FILE *f = fopen(LEO_FW_SEEN, "r");
    if (f) { if (!fgets(old, sizeof old, f)) old[0] = 0; fclose(f); }
    old[strcspn(old, "\r\n")] = 0;
    if (strcmp(old, ver)) {
        printf("[speaker] first start of %s - announcing\n", ver);
        speaker_play_sys("fw_ready");
        f = fopen(LEO_FW_SEEN ".tmp", "w");
        if (f) { fprintf(f, "%s\n", ver); fclose(f); rename(LEO_FW_SEEN ".tmp", LEO_FW_SEEN); sync(); }
    }
    sleep(50);
    for (int n = 0; n < 3; n++) {
        if (net_ok()) break;
        if (!qr_running() && !speaker_is_playing()) {
            printf("[speaker] no network - Wi-Fi help prompt\n");
            speaker_play_sys("wifi_none");
        }
        for (int s = 0; s < 300 && !net_ok(); s++) sleep(1);
    }
    return NULL;
}
void speaker_boot_announce_start(void)
{
    pthread_t t;
    if (pthread_create(&t, NULL, boot_announce, NULL) == 0) pthread_detach(t);
}

int speaker_play(const char *name)
{
    if (!valid_name(name)) return -1;
    if (speaker_builtin_hidden(name)) return -1;   /* LEO build15 */
    char path[96]; snprintf(path, sizeof path, SPEAKER_SOUND_DIR "/%s.s16", name);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return play_user(name);   /* LEO build13: user sounds */
    unsigned gen = g_generation;
    int16_t buf[1024]; ssize_t r;
    while ((r = read(fd, buf, sizeof buf)) > 0)
        if (speaker_enqueue(buf, (size_t)r / 2, 0, gen) < (size_t)r / 2) break;  /* full: drop rest */
    close(fd);
    printf("[speaker] play %s\n", name);
    return 0;
}

int speaker_list(char *out, size_t cap)
{
    out[0] = 0;
    DIR *d = opendir(SPEAKER_SOUND_DIR); if (!d) return 0;
    struct dirent *e; int n = 0; size_t len = 0;
    while ((e = readdir(d))) {
        size_t l = strlen(e->d_name);
        if (l < 5 || strcmp(e->d_name + l - 4, ".s16")) continue;
        { char nm[64]; if (l - 4 < sizeof nm) { memcpy(nm, e->d_name, l - 4); nm[l - 4] = 0; if (speaker_builtin_hidden(nm)) continue; } }
        if (len + l + 1 >= cap) break;
        if (len) out[len++] = ' ';
        memcpy(out + len, e->d_name, l - 4); len += l - 4; out[len] = 0; n++;
    }
    closedir(d);
    return n;
}

/* ---- network stream: TCP 8093 ---- */
static ssize_t recv_exact(int fd, void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < len) {
        ssize_t r = recv(fd, p + got, len - got, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return (got > 0) ? (ssize_t)got : r;
        got += (size_t)r;
    }
    return (ssize_t)got;
}

static void handle_stream(int fd)
{
    unsigned gen = g_generation;
    uint8_t carry_byte = 0;
    int     have_carry = 0;

    uint8_t hdr[12];
    ssize_t h = recv_exact(fd, hdr, sizeof hdr);
    if (h <= 0) return;

    if (h == 12 && !memcmp(hdr, "RIFF", 4) && !memcmp(hdr + 8, "WAVE", 4)) {
        /* Scan RIFF subchunks until "data" so LIST/INFO/JUNK chunks aren't played as noise */
        for (int chunks = 0; chunks < 32; chunks++) {
            uint8_t chdr[8];
            if (recv_exact(fd, chdr, 8) != 8) return;
            uint32_t clen = (uint32_t)chdr[4] | ((uint32_t)chdr[5] << 8) |
                            ((uint32_t)chdr[6] << 16) | ((uint32_t)chdr[7] << 24);
            if (!memcmp(chdr, "data", 4)) break;
            if (!memcmp(chdr, "fmt ", 4) && clen >= 16 && clen <= 128) {
                uint8_t fmt[128];
                if (recv_exact(fd, fmt, clen) != (ssize_t)clen) return;
                unsigned ch   = (unsigned)fmt[2] | ((unsigned)fmt[3] << 8);
                unsigned rate = (unsigned)fmt[4] | ((unsigned)fmt[5] << 8) |
                                ((unsigned)fmt[6] << 16) | ((unsigned)fmt[7] << 24);
                unsigned bits = (unsigned)fmt[14] | ((unsigned)fmt[15] << 8);
                if (ch != 1 || rate != 8000 || bits != 16)
                    printf("[speaker] WARN wav %u ch %u Hz %u bit - expected mono 8000 Hz 16 bit\n", ch, rate, bits);
            } else {
                uint32_t skip = clen + (clen & 1u);
                if (skip > 65536) return;
                uint8_t tmp[512];
                while (skip > 0) {
                    size_t want = skip > sizeof(tmp) ? sizeof(tmp) : skip;
                    if (recv_exact(fd, tmp, want) != (ssize_t)want) return;
                    skip -= (uint32_t)want;
                }
                continue;
            }
            if (clen & 1u) {
                uint8_t pad;
                if (recv_exact(fd, &pad, 1) != 1) return;
            }
        }
    } else {
        /* Raw s16le stream: enqueue the initial bytes with odd-byte carry */
        size_t ns = (size_t)h / 2;
        if (ns > 0) speaker_enqueue((const int16_t *)hdr, ns, 1, gen);
        if (h & 1) { carry_byte = hdr[h - 1]; have_carry = 1; }
    }

    printf("[speaker] stream started\n");
    uint8_t raw[4096];
    int16_t pcm[2048];
    while (g_stream_enabled) {
        size_t off = 0;
        if (have_carry) { raw[0] = carry_byte; off = 1; have_carry = 0; }
        ssize_t r = recv(fd, raw + off, sizeof(raw) - off, 0);
        if (r < 0 && errno == EINTR) { have_carry = (int)off; continue; }
        if (r <= 0) break;
        size_t total = off + (size_t)r;
        if (total & 1u) {
            carry_byte = raw[total - 1];
            have_carry = 1;
            total--;
        }
        size_t ns = total / 2;
        if (ns > 0) {
            memcpy(pcm, raw, total);
            if (speaker_enqueue(pcm, ns, 1, gen) < ns) break; /* STOP */
        }
    }
    printf("[speaker] stream ended\n");
}

static void *stream_loop(void *arg)
{
    (void)arg;
    int s = -1;
    for (;;) {
        if (!g_stream_enabled) {
            if (s >= 0) {
                close(s);
                s = -1;
                printf("[speaker] stream server closed (port %d)\n", SPEAKER_STREAM_PORT);
            }
            usleep(500000);
            continue;
        }
        if (s < 0) {
            s = socket(AF_INET, SOCK_STREAM, 0);
            if (s < 0) { sleep(1); continue; }
            int opt = 1; setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof opt);
            struct sockaddr_in a; memset(&a, 0, sizeof a);
            a.sin_family = AF_INET; a.sin_addr.s_addr = INADDR_ANY; a.sin_port = htons(SPEAKER_STREAM_PORT);
            if (bind(s, (struct sockaddr *)&a, sizeof a) < 0 || listen(s, 1) < 0) {
                perror("[speaker] bind"); close(s); s = -1; sleep(2); continue;
            }
            printf("[speaker] stream server listening on port %d\n", SPEAKER_STREAM_PORT);
        }
        struct pollfd pfd = { .fd = s, .events = POLLIN };
        int pr = poll(&pfd, 1, 500);
        if (pr <= 0) continue;
        int fd = accept(s, NULL, NULL);
        if (fd < 0) { if (errno != EINTR) usleep(200000); continue; }
        struct timeval tv = { 10, 0 }; setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        if (g_stream_enabled) handle_stream(fd);
        close(fd);
    }
    return NULL;
}

int speaker_start(void)
{
    pthread_mutex_lock(&g_lock);
    space_cond_init();
    pthread_mutex_unlock(&g_lock);
    g_amp_on = 0;   /* amp = ak_pcm speak-gpios via audio_speaker_amp() */
    pthread_t t;
    if (pthread_create(&t, NULL, stream_loop, NULL) != 0) return -1;
    pthread_detach(t);
    return 0;
}
