#pragma once
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t h[5];
    uint64_t len;
    uint8_t  buf[64];
    size_t   n;
} sha1_ctx;

void sha1_init(sha1_ctx *c);
void sha1_update(sha1_ctx *c, const void *data, size_t len);
void sha1_final(sha1_ctx *c, uint8_t out[20]);

void hmac_sha1(const uint8_t *key, size_t key_len,
               const uint8_t *msg, size_t msg_len, uint8_t out[20]);

void pbkdf2_hmac_sha1(const uint8_t *pass, size_t pass_len,
                      const uint8_t *salt, size_t salt_len,
                      unsigned iterations, uint8_t *out, size_t out_len);
