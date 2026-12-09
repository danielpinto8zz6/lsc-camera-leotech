/* LEO build13: web configuration page on port 80.
 *
 * Auth: password (salted MD5) in /etc/config/web.conf, session cookie.
 * No password set -> page shows first-time setup.  Reset button held 5 s
 * clears the password (button.c).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/sysinfo.h>
#include <dirent.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "web.h"
#include "mqtt.h"
#include "control.h"
#include "recorder.h"
#include "rtsp.h"
#include "jpeg_enc.h"
#include "speaker.h"
#include "ota.h"
#include "md5.h"
#include "sha1.h"
#include "qr.h"
#include "ak_rtsp.h"
#include "web_html.h"

const char *build_version_string(void);

#define MAX_SESS        6
#define MAX_WEB_CONNS   8
#define MAX_MJPEG_CONNS 2
static char            g_sess[MAX_SESS][33];
static int             g_sess_next = 0;
static pthread_mutex_t g_web_lock = PTHREAD_MUTEX_INITIALIZER;
static int             g_web_conns = 0;
static int             g_mjpeg_conns = 0;
static int             g_fail_count = 0;
static time_t          g_fail_until = 0;

/* ---------------- password ---------------- */
#define WEB_PBKDF2_ITERS 8192

static int ct_eq(const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b);
    if (la != lb) return 0;
    unsigned char diff = 0;
    for (size_t i = 0; i < la; i++) diff |= (unsigned char)(a[i] ^ b[i]);
    return diff == 0;
}

static void md5hex(const char *s, char out[33])
{
    md5_ctx c; uint8_t d[16];
    md5_init(&c); md5_update(&c, s, strlen(s)); md5_final(&c, d);
    for (int i = 0; i < 16; i++) sprintf(out + i * 2, "%02x", d[i]);
}

static void pbkdf2hex(const char *salt, const char *pw, char out[41])
{
    uint8_t dk[20];
    pbkdf2_hmac_sha1((const uint8_t *)pw, strlen(pw),
                     (const uint8_t *)salt, strlen(salt),
                     WEB_PBKDF2_ITERS, dk, sizeof(dk));
    for (int i = 0; i < 20; i++) sprintf(out + i * 2, "%02x", dk[i]);
}

static void rand_hex(char *out, int bytes)
{
    unsigned char b[32]; int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0 || read(fd, b, bytes) != bytes) { for (int i = 0; i < bytes; i++) b[i] = rand(); }
    if (fd >= 0) close(fd);
    for (int i = 0; i < bytes; i++) sprintf(out + i * 2, "%02x", b[i]);
}

static int pass_load(char salt[33], char hash[65], int *is_pbkdf2)
{
    salt[0] = hash[0] = 0;
    if (is_pbkdf2) *is_pbkdf2 = 0;
    FILE *f = fopen(WEB_CONFIG_FILE, "r"); if (!f) return -1;
    char line[128];
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = 0;
        if (!strncmp(line, "salt ", 5)) snprintf(salt, 33, "%s", line + 5);
        if (!strncmp(line, "hash ", 5)) snprintf(hash, 65, "%s", line + 5);
        if (!strcmp(line, "algo pbkdf2") && is_pbkdf2) *is_pbkdf2 = 1;
    }
    fclose(f);
    return (salt[0] && hash[0]) ? 0 : -1;
}

/* 0 = not configured (first-time setup), 1 = password, 2 = no password */
static int auth_mode(void)
{
    char s[33], h[65];
    if (pass_load(s, h, NULL) == 0) return 1;
    FILE *f = fopen(WEB_CONFIG_FILE, "r"); if (!f) return 0;
    char line[64]; int none = 0;
    while (fgets(line, sizeof line, f)) if (!strncmp(line, "nopass 1", 8)) none = 1;
    fclose(f);
    return none ? 2 : 0;
}

static int pass_set_none(void)
{
    const char *tmp = WEB_CONFIG_FILE ".tmp";
    FILE *f = fopen(tmp, "w"); if (!f) return -1;
    fchmod(fileno(f), 0600);
    fprintf(f, "nopass 1\n"); fflush(f); fsync(fileno(f)); fclose(f);
    if (rename(tmp, WEB_CONFIG_FILE)) { unlink(tmp); return -1; }
    sync();
    return 0;
}

static int pass_store_opts(const char *pw, int clear_sessions)
{
    char s[33], h[41];
    rand_hex(s, 16);
    pbkdf2hex(s, pw, h);
    const char *tmp = WEB_CONFIG_FILE ".tmp";
    FILE *f = fopen(tmp, "w"); if (!f) return -1;
    fchmod(fileno(f), 0600);
    fprintf(f, "algo pbkdf2\nsalt %s\nhash %s\n", s, h);
    fflush(f); fsync(fileno(f)); fclose(f);
    if (rename(tmp, WEB_CONFIG_FILE)) { unlink(tmp); return -1; }
    sync();
    if (clear_sessions) {
        pthread_mutex_lock(&g_web_lock); memset(g_sess, 0, sizeof g_sess); pthread_mutex_unlock(&g_web_lock);
    }
    return 0;
}

static int pass_store(const char *pw) { return pass_store_opts(pw, 1); }

static int pass_check(const char *pw)
{
    char s[33], h[65];
    int is_pbkdf2 = 0;
    if (pass_load(s, h, &is_pbkdf2)) return 0;
    if (is_pbkdf2) {
        char calc[41];
        pbkdf2hex(s, pw, calc);
        return ct_eq(calc, h);
    }
    /* Legacy salted MD5: verify and transparently upgrade to PBKDF2-HMAC-SHA1 */
    char buf[200], calc[33];
    snprintf(buf, sizeof buf, "%s:%s", s, pw);
    md5hex(buf, calc);
    if (!ct_eq(calc, h)) return 0;
    pass_store_opts(pw, 0);
    return 1;
}

int web_reset_password(void)
{
    unlink(WEB_CONFIG_FILE); sync();
    pthread_mutex_lock(&g_web_lock); memset(g_sess, 0, sizeof g_sess); pthread_mutex_unlock(&g_web_lock);
    printf("[web] password cleared\n");
    return 0;
}

static void sess_new(char out[33])
{
    pthread_mutex_lock(&g_web_lock);
    rand_hex(g_sess[g_sess_next], 16);
    snprintf(out, 33, "%s", g_sess[g_sess_next]);
    g_sess_next = (g_sess_next + 1) % MAX_SESS;
    pthread_mutex_unlock(&g_web_lock);
}

static int sess_ok(const char *tok)
{
    if (!tok || strlen(tok) != 32) return 0;
    int ok = 0;
    pthread_mutex_lock(&g_web_lock);
    for (int i = 0; i < MAX_SESS; i++) if (g_sess[i][0] && !strcmp(g_sess[i], tok)) ok = 1;
    pthread_mutex_unlock(&g_web_lock);
    return ok;
}

static void sess_drop(const char *tok)
{
    pthread_mutex_lock(&g_web_lock);
    for (int i = 0; i < MAX_SESS; i++) if (tok && !strcmp(g_sess[i], tok)) g_sess[i][0] = 0;
    pthread_mutex_unlock(&g_web_lock);
}

/* ---------------- HTTP helpers ---------------- */
typedef struct {
    int fd;
    char method[8], path[96], query[256], cookie_sid[40], range[64];
    long clen;
} req_t;

static int wall(int fd, const void *b, size_t n)
{
    const char *p = b;
    while (n) { ssize_t w = send(fd, p, n, MSG_NOSIGNAL); if (w <= 0) { if (w < 0 && errno == EINTR) continue; return -1; } p += w; n -= w; }
    return 0;
}

static void respond(int fd, int code, const char *ctype, const char *extra_hdr, const char *body, size_t blen)
{
    char h[512];
    const char *st = code == 200 ? "OK" : code == 401 ? "Unauthorized" : code == 403 ? "Forbidden" : code == 404 ? "Not Found" : code == 405 ? "Method Not Allowed" : code == 413 ? "Too Large" : code == 429 ? "Too Many" : code == 503 ? "Service Unavailable" : "Error";
    int n = snprintf(h, sizeof h, "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nCache-Control: no-store\r\n"
                     "X-Frame-Options: DENY\r\nConnection: close\r\n%s\r\n", code, st, ctype, blen, extra_hdr ? extra_hdr : "");
    wall(fd, h, n);
    if (blen) wall(fd, body, blen);
}

static void json(int fd, int code, const char *body) { respond(fd, code, "application/json; charset=utf-8", NULL, body, strlen(body)); }
static void jerr2(int fd, int code, const char *ec, const char *msg) { char b[320]; snprintf(b, sizeof b, "{\"ok\":0,\"code\":\"%s\",\"err\":\"%s\"}", ec, msg); json(fd, code, b); }
#define jerr(fd, code, msg) jerr2(fd, code, "", msg)
static void jok(int fd) { json(fd, 200, "{\"ok\":1}"); }

static int hexv(int c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }

/* get urlencoded field from "a=1&b=2" */
static int form_get(const char *src, const char *key, char *out, size_t cap)
{
    size_t kl = strlen(key);
    const char *p = src;
    while (p && *p) {
        if (!strncmp(p, key, kl) && p[kl] == '=') {
            p += kl + 1; size_t o = 0;
            while (*p && *p != '&' && o + 1 < cap) {
                if (*p == '+') { out[o++] = ' '; p++; }
                else if (*p == '%' && hexv(p[1]) >= 0 && hexv(p[2]) >= 0) { out[o++] = (char)(hexv(p[1]) * 16 + hexv(p[2])); p += 3; }
                else out[o++] = *p++;
            }
            out[o] = 0; return 0;
        }
        p = strchr(p, '&'); if (p) p++;
    }
    out[0] = 0; return -1;
}

static void json_esc(const char *s, char *out, size_t cap)
{
    size_t o = 0;
    for (; *s && o + 7 < cap; s++) {
        unsigned char c = *s;
        if (c == '"' || c == '\\') { out[o++] = '\\'; out[o++] = c; }
        else if (c < 0x20) o += snprintf(out + o, cap - o, "\\u%04x", c);
        else out[o++] = c;
    }
    out[o] = 0;
}

static int read_head(int fd, char *buf, size_t cap)
{
    size_t n = 0;
    while (n + 1 < cap) {
        ssize_t r = recv(fd, buf + n, 1, 0);
        if (r <= 0) return -1;
        n++;
        if (n >= 4 && !memcmp(buf + n - 4, "\r\n\r\n", 4)) { buf[n] = 0; return (int)n; }
    }
    return -1;
}

static char *read_body(int fd, long len, long max)
{
    if (len < 0 || len > max) return NULL;
    char *b = malloc(len + 1); if (!b) return NULL;
    long got = 0;
    while (got < len) { ssize_t r = recv(fd, b + got, len - got, 0); if (r <= 0) { free(b); return NULL; } got += r; }
    b[len] = 0;
    return b;
}

static unsigned long web_mem_avail_kb(const struct sysinfo *si)
{
    FILE *f = fopen("/proc/meminfo", "r");
    if (f) {
        char line[128];
        long avail = -1, mfree = -1, bufs = 0, cached = 0;
        while (fgets(line, sizeof line, f)) {
            if (sscanf(line, "MemAvailable: %ld kB", &avail) == 1) break;
            sscanf(line, "MemFree: %ld kB", &mfree);
            sscanf(line, "Buffers: %ld kB", &bufs);
            sscanf(line, "Cached: %ld kB", &cached);
        }
        fclose(f);
        if (avail >= 0) return (unsigned long)avail;
        if (mfree >= 0) return (unsigned long)(mfree + bufs + cached);
    }
    return (unsigned long)(((uint64_t)si->freeram * (si->mem_unit ? si->mem_unit : 1)) / 1024ULL);
}

/* ---------------- state JSON ---------------- */
static void state_json(int fd)
{
    static const char *params[] = { "night.mode","night.state","ir.led","ir.state","led.state","image.flip","image.mirror",
        "audio.volume","speaker.stream_enabled","isp.brightness","isp.contrast","isp.saturation","isp.sharpness","ae.enabled","ae.exp_max",
        "night.trigger_hw_exp","night.day_hw_exp","config.saved","ota.status",
        "record.enabled","record.segment_sec","record.loop","record.min_free_mb","record.on_motion",
        "record.state","record.sd_mounted","record.sd_total_mb","record.sd_free_mb","record.file","record.bytes",
        "motion.enabled","motion.sensitivity","motion.hold_sec","motion.state",
        "smoke_alarm.enabled","smoke_alarm.sensitivity","smoke_alarm.state","smoke_alarm.last_freq","smoke_alarm.last_rms",
        "ntp.server","ntp.tz","ntp.synced" };
    size_t cap = 8192; char *b = malloc(cap); if (!b) { jerr(fd, 500, "mem"); return; }
    size_t o = 0; char v[96], e[200], ip[20];
    struct sysinfo si; sysinfo(&si);
    net_ip_copy(ip, sizeof ip);
    json_esc(build_version_string(), e, sizeof e);
    o += snprintf(b + o, cap - o, "{\"ok\":1,\"auth\":\"%s\",\"fw\":\"%s\",\"ip\":\"%s\",\"id\":\"%s\",\"uptime\":%ld,\"mem_free_kb\":%lu,\"p\":{",
                  auth_mode() == 1 ? "pass" : "none", e, ip, mqtt_device_id(), si.uptime, web_mem_avail_kb(&si));
    for (size_t i = 0; i < sizeof params / sizeof *params; i++) {
        control_api_get(params[i], v, sizeof v); json_esc(v, e, sizeof e);
        o += snprintf(b + o, cap - o, "%s\"%s\":\"%s\"", i ? "," : "", params[i], e);
    }
    mqtt_cfg_t c; mqtt_get_cfg(&c);
    char h[140], u[140], n[100], st[120];
    json_esc(c.host, h, sizeof h); json_esc(c.user, u, sizeof u); json_esc(c.name, n, sizeof n);
    mqtt_status(v, sizeof v); json_esc(v, st, sizeof st);
    o += snprintf(b + o, cap - o, "},\"mqtt\":{\"enabled\":%d,\"host\":\"%s\",\"port\":%d,\"user\":\"%s\",\"has_pass\":%d,\"name\":\"%s\",\"connected\":%d,\"status\":\"%s\",\"base\":\"lsc/%s\"},",
                  c.enabled, h, c.port, u, c.pass[0] ? 1 : 0, n, mqtt_connected(), st, mqtt_device_id());
    char list[1024], ulist[1024];
    speaker_list(list, sizeof list); speaker_list_user(ulist, sizeof ulist);
    o += snprintf(b + o, cap - o, "\"builtin\":[");
    int first = 1;
    char *sp = NULL;
    for (char *t = strtok_r(list, " ", &sp); t; t = strtok_r(NULL, " ", &sp)) { o += snprintf(b + o, cap - o, "%s\"%s\"", first ? "" : ",", t); first = 0; }
    o += snprintf(b + o, cap - o, "],\"user\":[");
    first = 1;
    sp = NULL;
    for (char *t = strtok_r(ulist, " ", &sp); t; t = strtok_r(NULL, " ", &sp)) {
        char *c2 = strchr(t, ':'); long ds = 0; if (c2) { *c2 = 0; ds = atol(c2 + 1); }
        o += snprintf(b + o, cap - o, "%s{\"n\":\"%s\",\"s\":%ld.%ld}", first ? "" : ",", t, ds / 10, ds % 10); first = 0;
    }
    { char qe[200], ru[48], rp[48], rue[100];
      json_esc(qr_status(), qe, sizeof qe);
      rtsp_get_auth(ru, sizeof ru, rp, sizeof rp);
      json_esc(ru, rue, sizeof rue);
      o += snprintf(b + o, cap - o, "],\"free\":%lld,\"max_sec\":%d,\"qr\":{\"running\":%d,\"status\":\"%s\"},\"rtsp\":{\"user\":\"%s\",\"has_pass\":%d}}",
                    speaker_user_free_bytes(), SPEAKER_USER_MAX_SAMPLES / 8000, qr_running(), qe, rue, rp[0] ? 1 : 0); }
    json(fd, 200, b);
    free(b);
}

/* ---------------- OTA relay ---------------- */
static void do_ota(req_t *r)
{
    if (r->clen != OTA_APP_SIZE) { jerr(r->fd, 400, "image must be exactly 5242880 B (ak_rtsp_firmware_*.squashfs)"); return; }
    const char *tmp = "/tmp/web_ota.bin";
    int out = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (out < 0) { jerr(r->fd, 500, "cannot write /tmp"); return; }
    md5_ctx mc; md5_init(&mc);
    char *buf = malloc(16384); long got = 0; int bad = 0;
    unsigned char magic[4] = { 0 };
    while (buf && got < r->clen) {
        long want = r->clen - got; if (want > 16384) want = 16384;
        ssize_t n = recv(r->fd, buf, want, 0);
        if (n <= 0) { bad = 1; break; }
        if (got < 4) memcpy(magic + got, buf, (size_t)(n < 4 - got ? n : 4 - got));
        md5_update(&mc, buf, n);
        if (write(out, buf, n) != n) { bad = 1; break; }
        got += n;
    }
    close(out);
    if (bad || !buf || memcmp(magic, "hsqs", 4)) { free(buf); unlink(tmp); jerr(r->fd, 400, bad ? "transfer failed" : "not a squashfs image"); return; }
    free(buf);
    uint8_t d[16]; md5_final(&mc, d); char hex[33];
    for (int i = 0; i < 16; i++) sprintf(hex + i * 2, "%02x", d[i]);

    char log[2048];
    int ok = (ota_flash_file(tmp, hex, log, sizeof log) == 0);
    char e[2200]; json_esc(log, e, sizeof e);
    char *resp = malloc(2400);
    if (!resp) { jerr(r->fd, 500, "mem"); return; }
    snprintf(resp, 2400, "{\"ok\":%d,\"md5\":\"%s\",\"log\":\"%s\"}", ok ? 1 : 0, hex, e);
    json(r->fd, 200, resp); free(resp);
}

/* ---------------- routing ---------------- */
static void handle(req_t *r)
{
    int mode = auth_mode();
    int authed = mode == 2 || sess_ok(r->cookie_sid);
    int setup = mode == 0;
    const char *p = r->path;

    if (!strcmp(r->method, "GET") && (!strcmp(p, "/") || !strcmp(p, "/index.html"))) {
        respond(r->fd, 200, "text/html; charset=utf-8", NULL, (const char *)web_index_html, web_index_html_len); return;
    }
    if (!strcmp(p, "/favicon.svg")) {
        respond(r->fd, 200, "image/svg+xml", "Cache-Control: max-age=86400\r\n", (const char *)web_favicon_svg, web_favicon_svg_len); return;
    }
    if (strncmp(p, "/api/", 5)) { respond(r->fd, 404, "text/plain", NULL, "404", 3); return; }
    const char *api = p + 5;

    if (!strcmp(api, "state") && !authed) {
        json(r->fd, setup ? 200 : 401, setup ? "{\"ok\":0,\"setup\":1}" : "{\"ok\":0,\"login\":1}"); return;
    }
    if (!strcmp(api, "setup") || !strcmp(api, "login")) {
        if (strcmp(r->method, "POST") != 0) { jerr(r->fd, 405, "POST required"); return; }
        char *body = read_body(r->fd, r->clen, 2048); if (!body) { jerr(r->fd, 400, "bad body"); return; }
        char pw[100]; form_get(body, "pass", pw, sizeof pw); free(body);
        if (!strcmp(api, "setup")) {
            if (!setup) { jerr2(r->fd, 403, "already", "password already set"); return; }
            if (!pw[0]) { if (pass_set_none()) { jerr(r->fd, 500, "cannot save"); return; } jok(r->fd); return; }
            if (strlen(pw) < 6) { jerr2(r->fd, 400, "short", "password must have at least 6 characters"); return; }
            if (pass_store(pw)) { jerr(r->fd, 500, "cannot save"); return; }
        } else {
            pthread_mutex_lock(&g_web_lock);
            int blocked = (time(NULL) < g_fail_until);
            pthread_mutex_unlock(&g_web_lock);
            if (blocked) { jerr2(r->fd, 429, "toomany", "too many attempts, wait a moment"); return; }
            if (!pass_check(pw)) {
                pthread_mutex_lock(&g_web_lock);
                if (++g_fail_count >= 5) { g_fail_until = time(NULL) + 30; g_fail_count = 0; }
                pthread_mutex_unlock(&g_web_lock);
                sleep(1); jerr2(r->fd, 401, "badpass", "wrong password"); return;
            }
            pthread_mutex_lock(&g_web_lock);
            g_fail_count = 0;
            pthread_mutex_unlock(&g_web_lock);
        }
        char sid[33], hdr[128];
        sess_new(sid);
        snprintf(hdr, sizeof hdr, "Set-Cookie: sid=%s; Path=/; HttpOnly; SameSite=Strict\r\n", sid);
        respond(r->fd, 200, "application/json", hdr, "{\"ok\":1}", 8); return;
    }
    if (!authed) { jerr(r->fd, 401, "not logged in"); return; }

    if (!strcmp(api, "state")) { state_json(r->fd); return; }
    if (!strcmp(api, "logout")) {
        if (strcmp(r->method, "POST") != 0) { jerr(r->fd, 405, "POST required"); return; }
        sess_drop(r->cookie_sid); respond(r->fd, 200, "application/json", "Set-Cookie: sid=; Path=/; Max-Age=0\r\n", "{\"ok\":1}", 8); return;
    }
    if (!strcmp(api, "ota")) {
        if (strcmp(r->method, "POST") != 0) { jerr(r->fd, 405, "POST required"); return; }
        do_ota(r); return;
    }
    if (!strcmp(api, "frame")) {   /* LEO build17: raw NV12 640x360 sub-channel snapshot */
        if (!g_vi_sub_bufs[0]) { jerr(r->fd, 500, "no frame"); return; }
        size_t n = 640 * 360 * 3 / 2;
        char *copy = malloc(n); if (!copy) { jerr(r->fd, 500, "mem"); return; }
        memcpy(copy, g_vi_sub_bufs[0], n);
        respond(r->fd, 200, "application/octet-stream", NULL, copy, n); free(copy); return;
    }
    if (!strcmp(api, "snapshot.jpg")) {
        if (!g_vi_sub_bufs[0]) { jerr(r->fd, 500, "no frame"); return; }
        const int W = 640, H = 360;
        size_t nv12_sz = (size_t)W * H * 3 / 2;
        uint8_t *src = malloc(nv12_sz);
        if (!src) { jerr(r->fd, 500, "mem"); return; }
        memcpy(src, g_vi_sub_bufs[0], nv12_sz);
        size_t jpg_sz = 0;
        uint8_t *jpg = jpeg_encode_nv12(src, W, H, 80, &jpg_sz);
        free(src);
        if (!jpg) { jerr(r->fd, 500, "jpeg encode failed"); return; }
        respond(r->fd, 200, "image/jpeg", NULL, (const char *)jpg, jpg_sz);
        free(jpg);
        return;
    }
    if (!strcmp(api, "stream.mjpeg")) {
        if (!g_vi_sub_bufs[0]) { jerr(r->fd, 500, "no frame"); return; }
        pthread_mutex_lock(&g_web_lock);
        int busy = (g_mjpeg_conns >= MAX_MJPEG_CONNS);
        if (!busy) g_mjpeg_conns++;
        pthread_mutex_unlock(&g_web_lock);
        if (busy) { jerr(r->fd, 503, "too many MJPEG clients"); return; }

        const int W = 640, H = 360;
        size_t nv12_sz = (size_t)W * H * 3 / 2;
        uint8_t *src = malloc(nv12_sz);
        if (!src) {
            pthread_mutex_lock(&g_web_lock); g_mjpeg_conns--; pthread_mutex_unlock(&g_web_lock);
            jerr(r->fd, 500, "mem"); return;
        }
        struct timeval tv = { 5, 0 };
        setsockopt(r->fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);

        static const char mjpeg_hdr[] =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: multipart/x-mixed-replace; boundary=frame\r\n"
            "Cache-Control: no-store, no-cache\r\n"
            "Connection: close\r\n\r\n";
        if (wall(r->fd, mjpeg_hdr, sizeof(mjpeg_hdr) - 1) == 0) {
            for (;;) {
                if (!g_vi_sub_bufs[0]) break;
                memcpy(src, g_vi_sub_bufs[0], nv12_sz);
                size_t jpg_sz = 0;
                uint8_t *jpg = jpeg_encode_nv12(src, W, H, 75, &jpg_sz);
                if (!jpg) break;
                char phdr[128];
                int phl = snprintf(phdr, sizeof phdr,
                    "--frame\r\nContent-Type: image/jpeg\r\nContent-Length: %zu\r\n\r\n", jpg_sz);
                int err = wall(r->fd, phdr, (size_t)phl) ||
                          wall(r->fd, jpg, jpg_sz) ||
                          wall(r->fd, "\r\n", 2);
                free(jpg);
                if (err) break;
                usleep(200000); /* ~5 fps */
            }
        }
        free(src);
        pthread_mutex_lock(&g_web_lock); g_mjpeg_conns--; pthread_mutex_unlock(&g_web_lock);
        return;
    }
    if (!strcmp(api, "snapshot.bmp")) {
        if (!g_vi_sub_bufs[0]) { jerr(r->fd, 500, "no frame"); return; }
        const int W = 640, H = 360;
        size_t nv12_sz = (size_t)W * H * 3 / 2;
        uint8_t *src = malloc(nv12_sz);
        size_t bmp_sz = 54 + (size_t)W * H * 3;
        uint8_t *bmp = malloc(bmp_sz);
        if (!src || !bmp) { free(src); free(bmp); jerr(r->fd, 500, "mem"); return; }
        memcpy(src, g_vi_sub_bufs[0], nv12_sz);

        memset(bmp, 0, 54);
        bmp[0] = 'B'; bmp[1] = 'M';
        bmp[2] = (uint8_t)(bmp_sz); bmp[3] = (uint8_t)(bmp_sz >> 8);
        bmp[4] = (uint8_t)(bmp_sz >> 16); bmp[5] = (uint8_t)(bmp_sz >> 24);
        bmp[10] = 54; bmp[14] = 40;
        bmp[18] = (uint8_t)(W); bmp[19] = (uint8_t)(W >> 8);
        bmp[22] = (uint8_t)(H); bmp[23] = (uint8_t)(H >> 8);
        bmp[26] = 1; bmp[28] = 24;

        const uint8_t *uv_plane = src + W * H;
        for (int y = 0; y < H; y++) {
            uint8_t *dst = bmp + 54 + (size_t)(H - 1 - y) * W * 3;
            const uint8_t *y_row  = src + y * W;
            const uint8_t *uv_row = uv_plane + (y >> 1) * W;
            for (int x = 0; x < W; x++) {
                int Y = y_row[x];
                int U = (int)uv_row[x & ~1] - 128;
                int V = (int)uv_row[(x & ~1) + 1] - 128;
                int R = Y + ((359 * V) >> 8);
                int G = Y - ((88 * U + 183 * V) >> 8);
                int B = Y + ((454 * U) >> 8);
                dst[x * 3 + 0] = (uint8_t)(B < 0 ? 0 : B > 255 ? 255 : B);
                dst[x * 3 + 1] = (uint8_t)(G < 0 ? 0 : G > 255 ? 255 : G);
                dst[x * 3 + 2] = (uint8_t)(R < 0 ? 0 : R > 255 ? 255 : R);
            }
        }
        free(src);
        respond(r->fd, 200, "image/bmp", NULL, (const char *)bmp, bmp_sz);
        free(bmp);
        return;
    }

    char name[64]; form_get(r->query, "name", name, sizeof name);
    if (!strcmp(api, "records")) {
        size_t cap = 32768, max_cap = 512 * 1024;
        char *b = malloc(cap); if (!b) { jerr(r->fd, 500, "mem"); return; }
        size_t o = 0;
        o += (size_t)snprintf(b + o, cap - o, "{\"ok\":1,\"mounted\":%d,\"files\":[", recorder_sd_mounted());
        if (recorder_sd_mounted()) {
            DIR *d = opendir(RECORD_DIR);
            if (d) {
                char cur[128]; recorder_get_current_file(cur, sizeof cur);
                struct dirent *ent; int first = 1;
                while ((ent = readdir(d)) != NULL) {
                    if (ent->d_name[0] == '.') continue;
                    char fp[384]; snprintf(fp, sizeof fp, "%s/%s", RECORD_DIR, ent->d_name);
                    struct stat sb; if (stat(fp, &sb) != 0) continue;
                    if (S_ISDIR(sb.st_mode)) {
                        DIR *sub = opendir(fp);
                        if (!sub) continue;
                        struct dirent *sent;
                        while ((sent = readdir(sub)) != NULL) {
                            if (o + 320 >= cap) {
                                if (cap >= max_cap) break;
                                size_t ncap = cap * 2; if (ncap > max_cap) ncap = max_cap;
                                char *nb = realloc(b, ncap); if (!nb) break;
                                b = nb; cap = ncap;
                            }
                            size_t l = strlen(sent->d_name);
                            if (l < 5 || strcmp(sent->d_name + l - 4, ".avi") != 0) continue;
                            char rel[160], sfp[512], en[200];
                            snprintf(rel, sizeof rel, "%s/%s", ent->d_name, sent->d_name);
                            snprintf(sfp, sizeof sfp, "%s/%s", RECORD_DIR, rel);
                            struct stat ssb; if (stat(sfp, &ssb) != 0) continue;
                            json_esc(rel, en, sizeof en);
                            int act = !strcmp(rel, cur);
                            o += (size_t)snprintf(b + o, cap - o, "%s{\"n\":\"%s\",\"s\":%llu,\"t\":%ld,\"a\":%d}",
                                          first ? "" : ",", en, (unsigned long long)ssb.st_size, (long)ssb.st_mtime, act);
                            first = 0;
                        }
                        closedir(sub);
                    } else {
                        if (o + 320 >= cap) {
                            if (cap >= max_cap) break;
                            size_t ncap = cap * 2; if (ncap > max_cap) ncap = max_cap;
                            char *nb = realloc(b, ncap); if (!nb) break;
                            b = nb; cap = ncap;
                        }
                        size_t l = strlen(ent->d_name);
                        if (l < 5 || strcmp(ent->d_name + l - 4, ".avi") != 0) continue;
                        char en[128]; json_esc(ent->d_name, en, sizeof en);
                        int act = !strcmp(ent->d_name, cur);
                        o += (size_t)snprintf(b + o, cap - o, "%s{\"n\":\"%s\",\"s\":%llu,\"t\":%ld,\"a\":%d}",
                                      first ? "" : ",", en, (unsigned long long)sb.st_size, (long)sb.st_mtime, act);
                        first = 0;
                    }
                }
                closedir(d);
            }
        }
        snprintf(b + o, cap - o, "]}");
        json(r->fd, 200, b); free(b); return;
    }
    if (!strcmp(api, "record_dl")) {
        int slashes = 0, bad = (!name[0] || name[0] == '/' || name[0] == '.' || strstr(name, "..") || strchr(name, '\\'));
        for (const char *c = name; *c && !bad; c++) {
            if (*c == '/') { if (++slashes > 1) bad = 1; }
            else if (!((*c >= '0' && *c <= '9') || (*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || *c == '_' || *c == '-' || *c == '.')) bad = 1;
        }
        if (bad) { jerr(r->fd, 400, "invalid name"); return; }
        char fp[256]; snprintf(fp, sizeof fp, "%s/%s", RECORD_DIR, name);
        struct stat sb; int fd = open(fp, O_RDONLY);
        if (fd < 0 || fstat(fd, &sb) != 0) { if (fd >= 0) close(fd); jerr(r->fd, 404, "not found"); return; }
        const char *bn = strchr(name, '/'); const char *dl_name = bn ? bn + 1 : name;
        uint64_t total = (uint64_t)sb.st_size;
        uint64_t start = 0, end = total > 0 ? total - 1 : 0;
        int partial = 0;

        if (!strncmp(r->range, "bytes=", 6)) {
            const char *spec = r->range + 6;
            const char *dash = strchr(spec, '-');
            if (dash && total > 0) {
                int valid = 0;
                if (dash == spec) {
                    /* Suffix range: bytes=-N */
                    uint64_t suf = strtoull(dash + 1, NULL, 10);
                    if (suf > 0) {
                        start = suf >= total ? 0 : total - suf;
                        end   = total - 1;
                        valid = 1;
                    }
                } else {
                    start = strtoull(spec, NULL, 10);
                    if (dash[1] >= '0' && dash[1] <= '9') {
                        end = strtoull(dash + 1, NULL, 10);
                        if (end >= total) end = total - 1;
                    } else {
                        end = total - 1;
                    }
                    valid = (start <= end && start < total);
                }
                if (!valid) {
                    char rhdr[256];
                    int rhl = snprintf(rhdr, sizeof rhdr,
                        "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */%llu\r\n"
                        "Content-Length: 0\r\nConnection: close\r\n\r\n",
                        (unsigned long long)total);
                    wall(r->fd, rhdr, (size_t)rhl);
                    close(fd);
                    return;
                }
                partial = 1;
                if (lseek(fd, (off_t)start, SEEK_SET) < 0) { close(fd); jerr(r->fd, 500, "seek failed"); return; }
            }
        }

        uint64_t send_len = total > 0 ? (end - start + 1) : 0;
        char hdr[512];
        int hl;
        if (partial) {
            hl = snprintf(hdr, sizeof hdr,
                "HTTP/1.1 206 Partial Content\r\nContent-Type: video/x-msvideo\r\n"
                "Accept-Ranges: bytes\r\n"
                "Content-Range: bytes %llu-%llu/%llu\r\n"
                "Content-Disposition: attachment; filename=\"%s\"\r\n"
                "Content-Length: %llu\r\nConnection: close\r\n\r\n",
                (unsigned long long)start, (unsigned long long)end, (unsigned long long)total,
                dl_name, (unsigned long long)send_len);
        } else {
            hl = snprintf(hdr, sizeof hdr,
                "HTTP/1.1 200 OK\r\nContent-Type: video/x-msvideo\r\n"
                "Accept-Ranges: bytes\r\n"
                "Content-Disposition: attachment; filename=\"%s\"\r\n"
                "Content-Length: %llu\r\nConnection: close\r\n\r\n",
                dl_name, (unsigned long long)send_len);
        }
        wall(r->fd, hdr, (size_t)hl);
        char *buf = malloc(16384);
        uint64_t rem = send_len;
        while (buf && rem > 0) {
            size_t want = rem > 16384 ? 16384 : (size_t)rem;
            ssize_t n = read(fd, buf, want);
            if (n <= 0) break;
            if (wall(r->fd, buf, (size_t)n)) break;
            rem -= (uint64_t)n;
        }
        free(buf); close(fd); return;
    }
    if (!strcmp(api, "sound") || !strcmp(api, "playraw")) {
        if (strcmp(r->method, "POST") != 0) { jerr(r->fd, 405, "POST required"); return; }
        long max = (long)SPEAKER_USER_MAX_SAMPLES * 2;
        if (r->clen <= 0 || r->clen > max) { jerr2(r->fd, 413, "long", "sound too long (max 20 s)"); return; }
        char *body = read_body(r->fd, r->clen, max); if (!body) { jerr(r->fd, 400, "transfer failed"); return; }
        int rc;
        if (!strcmp(api, "playraw")) { speaker_push((int16_t *)body, (size_t)r->clen / 2); rc = 0; }
        else { rc = speaker_save_user(name, (int16_t *)body, (size_t)r->clen / 2); if (!rc) mqtt_rediscover(); }
        free(body);
        if (rc == -ENOSPC) jerr2(r->fd, 507, "nospace", "not enough space in camera");
        else if (rc == -EEXIST) jerr2(r->fd, 400, "builtin", "built-in sound cannot be overwritten");
        else if (rc == -EINVAL) jerr2(r->fd, 400, "badname", "invalid name (a-z, 0-9, _ -)");
        else if (rc) jerr(r->fd, 500, "save failed");
        else jok(r->fd);
        return;
    }

    if (strcmp(r->method, "POST") != 0) { jerr(r->fd, 405, "POST required"); return; }
    char *body = read_body(r->fd, r->clen > 0 ? r->clen : 0, 4096);
    if (!body) { jerr(r->fd, 400, "bad body"); return; }

    if (!strcmp(api, "set")) {
        char prm[48], val[64]; form_get(body, "param", prm, sizeof prm); form_get(body, "value", val, sizeof val);
        static const char *allowed[] = { "night.mode","ir.led","led.state","image.flip","image.mirror","audio.volume","speaker.stream_enabled",
            "isp.brightness","isp.contrast","isp.saturation","isp.sharpness","ae.enabled","ae.exp_max",
            "record.enabled","record.segment_sec","record.loop","record.min_free_mb","record.on_motion",
            "motion.enabled","motion.sensitivity","motion.hold_sec",
            "smoke_alarm.enabled","smoke_alarm.sensitivity",
            "ntp.server","ntp.tz", NULL };
        int ok = 0; for (int i = 0; allowed[i]; i++) if (!strcmp(prm, allowed[i])) ok = 1;
        if (!ok) jerr2(r->fd, 400, "param", "parameter not allowed");
        else if (control_api_set(prm, val, 1)) jerr2(r->fd, 400, "value", "value cannot be set");
        else jok(r->fd);
    } else if (!strcmp(api, "mqtt")) {
        mqtt_cfg_t c; mqtt_get_cfg(&c);
        char t[100];
        form_get(body, "enabled", t, sizeof t); c.enabled = atoi(t) ? 1 : 0;
        form_get(body, "host", c.host, sizeof c.host);
        form_get(body, "port", t, sizeof t); c.port = atoi(t) > 0 ? atoi(t) : 1883;
        form_get(body, "user", c.user, sizeof c.user);
        if (!form_get(body, "pass", t, sizeof t) && t[0]) snprintf(c.pass, sizeof c.pass, "%s", t);
        if (!form_get(body, "clearpass", t, sizeof t) && atoi(t)) c.pass[0] = 0;
        if (!form_get(body, "name", t, sizeof t) && t[0]) snprintf(c.name, sizeof c.name, "%s", t);
        if (strchr(c.host, '\n') || strchr(c.user, '\n') || strchr(c.pass, '\n') || strchr(c.name, '"')) jerr2(r->fd, 400, "badchars", "invalid characters");
        else if (mqtt_set_cfg(&c)) jerr(r->fd, 500, "cannot save");
        else jok(r->fd);
    } else if (!strcmp(api, "password")) {
        char o[100], n[100]; form_get(body, "old", o, sizeof o); form_get(body, "new", n, sizeof n);
        if (mode == 1 && !pass_check(o)) jerr2(r->fd, 400, "oldbad", "current password does not match");
        else if (!n[0]) { if (pass_set_none()) jerr(r->fd, 500, "cannot save"); else jok(r->fd); }
        else if (strlen(n) < 6) jerr2(r->fd, 400, "short", "password must have at least 6 characters");
        else if (pass_store(n)) jerr(r->fd, 500, "cannot save");
        else jok(r->fd);
    } else if (!strcmp(api, "name")) {
        char n[48]; form_get(body, "name", n, sizeof n);
        if (!n[0] || strchr(n, '"') || strchr(n, '\\') || strchr(n, '\n')) jerr2(r->fd, 400, "badname", "invalid name");
        else { mqtt_cfg_t c; mqtt_get_cfg(&c); snprintf(c.name, sizeof c.name, "%s", n);
               if (mqtt_set_cfg(&c)) jerr(r->fd, 500, "cannot save"); else jok(r->fd); }
    } else if (!strcmp(api, "play")) {
        if (speaker_play(name)) jerr2(r->fd, 404, "notfound", "sound not found"); else jok(r->fd);
    } else if (!strcmp(api, "qr")) {
        int rc = qr_wifi_start(120); if (rc < 0) jerr(r->fd, 500, "cannot start"); else jok(r->fd);
    } else if (!strcmp(api, "qr_cancel")) {
        qr_cancel(); jok(r->fd);
    } else if (!strcmp(api, "wifi")) {
        char ssid[40], pw[72], hid[8];
        form_get(body, "ssid", ssid, sizeof ssid);
        form_get(body, "pass", pw, sizeof pw);
        form_get(body, "hidden", hid, sizeof hid);
        int rc = qr_apply_wifi_async(ssid, pw, atoi(hid));
        memset(pw, 0, sizeof pw);
        if (rc == 0) jok(r->fd);
        else if (rc == 1) jerr(r->fd, 409, "Wi-Fi setup already in progress");
        else if (rc == -EINVAL) jerr(r->fd, 400, "invalid SSID or password (min 8 chars for WPA)");
        else jerr(r->fd, 500, "cannot start Wi-Fi switch");
    } else if (!strcmp(api, "restore_sounds")) {
        speaker_restore_builtins(); mqtt_rediscover(); jok(r->fd);
    } else if (!strcmp(api, "stop")) {
        speaker_stop(); jok(r->fd);
    } else if (!strcmp(api, "delete")) {
        if (speaker_is_builtin(name)) { if (speaker_hide_builtin(name)) jerr(r->fd, 500, "cannot save"); else { mqtt_rediscover(); jok(r->fd); } }
        else if (speaker_delete_user(name)) jerr2(r->fd, 404, "notfound", "sound not found");
        else { mqtt_rediscover(); jok(r->fd); }
    } else if (!strcmp(api, "rtsp_auth")) {
        char u[48], pw[48], clr[8];
        form_get(body, "user", u, sizeof u);
        form_get(body, "pass", pw, sizeof pw);
        form_get(body, "clear", clr, sizeof clr);
        if (atoi(clr)) {
            control_api_set("rtsp.user", "-", 0);
            control_api_set("rtsp.pass", "-", 1);
            jok(r->fd);
        } else if (!u[0] || !pw[0]) {
            jerr(r->fd, 400, "username and password required");
        } else if (!rtsp_auth_valid_token(u) || !rtsp_auth_valid_token(pw)) {
            jerr(r->fd, 400, "username/password cannot contain spaces, quotes, or ':'");
        } else {
            control_api_set("rtsp.user", u, 0);
            control_api_set("rtsp.pass", pw, 1);
            jok(r->fd);
        }
    } else if (!strcmp(api, "sd_mount")) {
        if (recorder_sd_mount() == 0) jok(r->fd); else jerr(r->fd, 500, "cannot mount SD card");
    } else if (!strcmp(api, "sd_unmount")) {
        if (recorder_sd_unmount() == 0) jok(r->fd); else jerr(r->fd, 500, "cannot unmount SD card");
    } else if (!strcmp(api, "record_del")) {
        char cur[128]; recorder_get_current_file(cur, sizeof cur);
        int slashes = 0, bad = (!name[0] || name[0] == '/' || name[0] == '.' || strstr(name, "..") || strchr(name, '\\'));
        for (const char *c = name; *c && !bad; c++) {
            if (*c == '/') { if (++slashes > 1) bad = 1; }
            else if (!((*c >= '0' && *c <= '9') || (*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || *c == '_' || *c == '-' || *c == '.')) bad = 1;
        }
        if (bad) jerr(r->fd, 400, "invalid name");
        else if (!strcmp(name, cur)) jerr(r->fd, 409, "file is currently recording");
        else {
            char fp[256]; snprintf(fp, sizeof fp, "%s/%s", RECORD_DIR, name);
            if (unlink(fp) == 0) {
                char *sl = strchr(name, '/');
                if (sl) { *sl = 0; char dp[256]; snprintf(dp, sizeof dp, "%s/%s", RECORD_DIR, name); rmdir(dp); }
                jok(r->fd);
            } else jerr(r->fd, 404, "cannot delete");
        }
    } else if (!strcmp(api, "restart") || !strcmp(api, "defaults")) {
        if (!strcmp(api, "defaults")) { unlink(CONTROL_CONFIG_FILE); sync(); }
        jok(r->fd); free(body); close(r->fd);
        printf("[web] %s -> reboot\n", api);
        recorder_stop(); recorder_sd_unmount();
        sync(); sleep(1); reboot(RB_AUTOBOOT);
        return;
    } else {
        jerr(r->fd, 404, "unknown API");
    }
    free(body);
}

static void parse_and_handle(int fd)
{
    char head[8192];
    if (read_head(fd, head, sizeof head) < 0) return;
    req_t r; memset(&r, 0, sizeof r); r.fd = fd; r.clen = 0;
    char target[400] = "";
    if (sscanf(head, "%7s %399s", r.method, target) != 2) return;
    char *q = strchr(target, '?');
    if (q) { *q = 0; snprintf(r.query, sizeof r.query, "%s", q + 1); }
    snprintf(r.path, sizeof r.path, "%s", target);
    for (char *l = strstr(head, "\r\n"); l && l[2]; l = strstr(l + 2, "\r\n")) {
        char *h = l + 2;
        if (!strncasecmp(h, "Content-Length:", 15)) r.clen = atol(h + 15);
        else if (!strncasecmp(h, "Cookie:", 7)) {
            char *s = strstr(h, "sid=");
            if (s) { s += 4; size_t i = 0; while (s[i] && s[i] != ';' && s[i] != '\r' && i < sizeof r.cookie_sid - 1) { r.cookie_sid[i] = s[i]; i++; } r.cookie_sid[i] = 0; }
        } else if (!strncasecmp(h, "Range:", 6)) {
            char *s = h + 6;
            while (*s == ' ' || *s == '\t') s++;
            size_t i = 0;
            while (s[i] && s[i] != '\r' && s[i] != '\n' && i < sizeof r.range - 1) { r.range[i] = s[i]; i++; }
            r.range[i] = 0;
        }
    }
    handle(&r);
}

static void *web_conn(void *arg)
{
    int fd = (int)(long)arg;
    struct timeval tv = { 30, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    parse_and_handle(fd);
    shutdown(fd, SHUT_WR);
    close(fd);
    pthread_mutex_lock(&g_web_lock);
    g_web_conns--;
    pthread_mutex_unlock(&g_web_lock);
    return NULL;
}

static void *web_loop(void *arg)
{
    (void)arg;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1; setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = { 0 }; a.sin_family = AF_INET; a.sin_port = htons(WEB_PORT); a.sin_addr.s_addr = INADDR_ANY;
    if (bind(s, (struct sockaddr *)&a, sizeof a) || listen(s, 8)) { perror("[web] bind"); close(s); return NULL; }
    printf("[web] http server on port %d\n", WEB_PORT);
    for (;;) {
        int fd = accept(s, NULL, NULL);
        if (fd < 0) { if (errno != EINTR) sleep(1); continue; }
        pthread_mutex_lock(&g_web_lock);
        int busy = (g_web_conns >= MAX_WEB_CONNS);
        if (!busy) g_web_conns++;
        pthread_mutex_unlock(&g_web_lock);
        if (busy) {
            jerr(fd, 503, "server busy");
            close(fd);
            continue;
        }
        pthread_t t; pthread_attr_t at; pthread_attr_init(&at);
        pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
        pthread_attr_setstacksize(&at, 128 * 1024);
        if (pthread_create(&t, &at, web_conn, (void *)(long)fd) != 0) {
            pthread_mutex_lock(&g_web_lock);
            g_web_conns--;
            pthread_mutex_unlock(&g_web_lock);
            close(fd);
        }
        pthread_attr_destroy(&at);
    }
    return NULL;
}

int web_start(void)
{
    signal(SIGPIPE, SIG_IGN);
    pthread_t t;
    if (pthread_create(&t, NULL, web_loop, NULL) != 0) return -1;
    pthread_detach(t);
    return 0;
}
