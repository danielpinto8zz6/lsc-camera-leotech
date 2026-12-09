#include "sha1.h"

#include <string.h>

#define ROL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

static void sha1_block(sha1_ctx *c, const uint8_t *p)
{
    uint32_t w[80];
    uint32_t a = c->h[0], b = c->h[1], cc = c->h[2], d = c->h[3], e = c->h[4];

    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[i*4] << 24) | ((uint32_t)p[i*4+1] << 16) |
               ((uint32_t)p[i*4+2] << 8) | (uint32_t)p[i*4+3];
    for (int i = 16; i < 80; i++)
        w[i] = ROL(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);

    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20)      { f = (b & cc) | (~b & d);          k = 0x5A827999u; }
        else if (i < 40) { f = b ^ cc ^ d;                   k = 0x6ED9EBA1u; }
        else if (i < 60) { f = (b & cc) | (b & d) | (cc & d); k = 0x8F1BBCDCu; }
        else             { f = b ^ cc ^ d;                   k = 0xCA62C1D6u; }
        uint32_t t = ROL(a, 5) + f + e + k + w[i];
        e = d; d = cc; cc = ROL(b, 30); b = a; a = t;
    }

    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d; c->h[4] += e;
}

void sha1_init(sha1_ctx *c)
{
    c->h[0] = 0x67452301u;
    c->h[1] = 0xEFCDAB89u;
    c->h[2] = 0x98BADCFEu;
    c->h[3] = 0x10325476u;
    c->h[4] = 0xC3D2E1F0u;
    c->len  = 0;
    c->n    = 0;
}

void sha1_update(sha1_ctx *c, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    c->len += len;
    while (len) {
        size_t k = 64 - c->n;
        if (k > len) k = len;
        memcpy(c->buf + c->n, p, k);
        c->n += k; p += k; len -= k;
        if (c->n == 64) {
            sha1_block(c, c->buf);
            c->n = 0;
        }
    }
}

void sha1_final(sha1_ctx *c, uint8_t out[20])
{
    uint64_t bits = c->len * 8;
    uint8_t pad = 0x80, z = 0;
    sha1_update(c, &pad, 1);
    while (c->n != 56) sha1_update(c, &z, 1);
    uint8_t lb[8];
    for (int i = 0; i < 8; i++) lb[i] = (uint8_t)(bits >> (56 - 8 * i));
    sha1_update(c, lb, 8);
    for (int i = 0; i < 5; i++) {
        out[i*4 + 0] = (uint8_t)(c->h[i] >> 24);
        out[i*4 + 1] = (uint8_t)(c->h[i] >> 16);
        out[i*4 + 2] = (uint8_t)(c->h[i] >> 8);
        out[i*4 + 3] = (uint8_t)(c->h[i]);
    }
}

void hmac_sha1(const uint8_t *key, size_t key_len,
               const uint8_t *msg, size_t msg_len, uint8_t out[20])
{
    uint8_t k[64], ip[64], op[64], ih[20];
    sha1_ctx c;
    memset(k, 0, sizeof(k));
    if (key_len > 64) {
        sha1_init(&c);
        sha1_update(&c, key, key_len);
        sha1_final(&c, k);
    } else {
        memcpy(k, key, key_len);
    }
    for (int i = 0; i < 64; i++) {
        ip[i] = k[i] ^ 0x36u;
        op[i] = k[i] ^ 0x5cu;
    }
    sha1_init(&c);
    sha1_update(&c, ip, 64);
    sha1_update(&c, msg, msg_len);
    sha1_final(&c, ih);
    sha1_init(&c);
    sha1_update(&c, op, 64);
    sha1_update(&c, ih, 20);
    sha1_final(&c, out);
}

void pbkdf2_hmac_sha1(const uint8_t *pass, size_t pass_len,
                      const uint8_t *salt, size_t salt_len,
                      unsigned iterations, uint8_t *out, size_t out_len)
{
    if (salt_len > 128 || iterations == 0) return;
    uint8_t sb[132], u[20], t[20];
    memcpy(sb, salt, salt_len);

    size_t pos = 0;
    for (uint32_t blk = 1; pos < out_len; blk++) {
        sb[salt_len + 0] = (uint8_t)(blk >> 24);
        sb[salt_len + 1] = (uint8_t)(blk >> 16);
        sb[salt_len + 2] = (uint8_t)(blk >> 8);
        sb[salt_len + 3] = (uint8_t)(blk);
        hmac_sha1(pass, pass_len, sb, salt_len + 4, u);
        memcpy(t, u, 20);
        for (unsigned i = 1; i < iterations; i++) {
            hmac_sha1(pass, pass_len, u, 20, u);
            for (int j = 0; j < 20; j++) t[j] ^= u[j];
        }
        size_t take = out_len - pos;
        if (take > 20) take = 20;
        memcpy(out + pos, t, take);
        pos += take;
    }
}
