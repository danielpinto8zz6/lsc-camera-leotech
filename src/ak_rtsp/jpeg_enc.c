#include "jpeg_enc.h"

#include <stdlib.h>
#include <string.h>

/* Standard JPEG zigzag order */
static const uint8_t k_zigzag[64] = {
     0,  1,  8, 16,  9,  2,  3, 10,
    17, 24, 32, 25, 18, 11,  4,  5,
    12, 19, 26, 33, 40, 48, 41, 34,
    27, 20, 13,  6,  7, 14, 21, 28,
    35, 42, 49, 56, 57, 50, 43, 36,
    29, 22, 15, 23, 30, 37, 44, 51,
    58, 59, 52, 45, 38, 31, 39, 46,
    53, 60, 61, 54, 47, 55, 62, 63
};

/* Standard Annex K quantization tables (natural order) */
static const uint8_t k_qtable_y[64] = {
    16, 11, 10, 16,  24,  40,  51,  61,
    12, 12, 14, 19,  26,  58,  60,  55,
    14, 13, 16, 24,  40,  57,  69,  56,
    14, 17, 22, 29,  51,  87,  80,  62,
    18, 22, 37, 56,  68, 109, 103,  77,
    24, 35, 55, 64,  81, 104, 113,  92,
    49, 64, 78, 87, 103, 121, 120, 101,
    72, 92, 95, 98, 112, 100, 103,  99
};

static const uint8_t k_qtable_c[64] = {
    17, 18, 24, 47, 99, 99, 99, 99,
    18, 21, 26, 66, 99, 99, 99, 99,
    24, 26, 56, 99, 99, 99, 99, 99,
    47, 66, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99
};

/* Standard Annex K Huffman tables */
static const uint8_t k_dc_y_bits[16] = { 0,1,5,1,1,1,1,1,1,0,0,0,0,0,0,0 };
static const uint8_t k_dc_y_vals[12] = { 0,1,2,3,4,5,6,7,8,9,10,11 };

static const uint8_t k_dc_c_bits[16] = { 0,3,1,1,1,1,1,1,1,1,1,0,0,0,0,0 };
static const uint8_t k_dc_c_vals[12] = { 0,1,2,3,4,5,6,7,8,9,10,11 };

static const uint8_t k_ac_y_bits[16] = { 0,2,1,3,3,2,4,3,5,5,4,4,0,0,1,125 };
static const uint8_t k_ac_y_vals[162] = {
    0x01,0x02,0x03,0x00,0x04,0x11,0x05,0x12,0x21,0x31,0x41,0x06,0x13,0x51,0x61,0x07,
    0x22,0x71,0x14,0x32,0x81,0x91,0xa1,0x08,0x23,0x42,0xb1,0xc1,0x15,0x52,0xd1,0xf0,
    0x24,0x33,0x62,0x72,0x82,0x09,0x0a,0x16,0x17,0x18,0x19,0x1a,0x25,0x26,0x27,0x28,
    0x29,0x2a,0x34,0x35,0x36,0x37,0x38,0x39,0x3a,0x43,0x44,0x45,0x46,0x47,0x48,0x49,
    0x4a,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x63,0x64,0x65,0x66,0x67,0x68,0x69,
    0x6a,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x7a,0x83,0x84,0x85,0x86,0x87,0x88,0x89,
    0x8a,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,
    0xa8,0xa9,0xaa,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,0xb8,0xb9,0xba,0xc2,0xc3,0xc4,0xc5,
    0xc6,0xc7,0xc8,0xc9,0xca,0xd2,0xd3,0xd4,0xd5,0xd6,0xd7,0xd8,0xd9,0xda,0xe1,0xe2,
    0xe3,0xe4,0xe5,0xe6,0xe7,0xe8,0xe9,0xea,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,
    0xf9,0xfa
};

static const uint8_t k_ac_c_bits[16] = { 0,2,1,2,4,4,3,4,7,5,4,4,0,1,2,119 };
static const uint8_t k_ac_c_vals[162] = {
    0x00,0x01,0x02,0x03,0x11,0x04,0x05,0x21,0x31,0x06,0x12,0x41,0x51,0x07,0x61,0x71,
    0x13,0x22,0x32,0x81,0x08,0x14,0x42,0x91,0xa1,0xb1,0xc1,0x09,0x23,0x33,0x52,0xf0,
    0x15,0x62,0x72,0xd1,0x0a,0x16,0x24,0x34,0xe1,0x25,0xf1,0x17,0x18,0x19,0x1a,0x26,
    0x27,0x28,0x29,0x2a,0x35,0x36,0x37,0x38,0x39,0x3a,0x43,0x44,0x45,0x46,0x47,0x48,
    0x49,0x4a,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x63,0x64,0x65,0x66,0x67,0x68,
    0x69,0x6a,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x7a,0x82,0x83,0x84,0x85,0x86,0x87,
    0x88,0x89,0x8a,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0xa2,0xa3,0xa4,0xa5,
    0xa6,0xa7,0xa8,0xa9,0xaa,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,0xb8,0xb9,0xba,0xc2,0xc3,
    0xc4,0xc5,0xc6,0xc7,0xc8,0xc9,0xca,0xd2,0xd3,0xd4,0xd5,0xd6,0xd7,0xd8,0xd9,0xda,
    0xe2,0xe3,0xe4,0xe5,0xe6,0xe7,0xe8,0xe9,0xea,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,
    0xf9,0xfa
};

typedef struct {
    uint16_t code[256];
    uint8_t  len[256];
} huff_tab_t;

static void build_huff(const uint8_t bits[16], const uint8_t *vals, huff_tab_t *out)
{
    memset(out, 0, sizeof(*out));
    uint16_t code = 0;
    int idx = 0;
    for (int l = 1; l <= 16; l++) {
        for (int i = 0; i < bits[l - 1]; i++) {
            uint8_t sym = vals[idx++];
            out->code[sym] = code;
            out->len[sym]  = (uint8_t)l;
            code++;
        }
        code <<= 1;
    }
}

typedef struct {
    uint8_t *buf;
    size_t   len;
    size_t   cap;
    int      err;
    uint32_t bitbuf;
    int      bitcnt;
} bitw_t;

static void bw_reserve(bitw_t *bw, size_t need)
{
    if (bw->err || bw->len + need <= bw->cap) return;
    size_t ncap = bw->cap ? bw->cap * 2 : 65536;
    while (ncap < bw->len + need) ncap *= 2;
    uint8_t *nb = realloc(bw->buf, ncap);
    if (!nb) { bw->err = 1; return; }
    bw->buf = nb;
    bw->cap = ncap;
}

static inline void bw_byte(bitw_t *bw, uint8_t b)
{
    if (bw->len >= bw->cap) bw_reserve(bw, 1);
    if (!bw->err) bw->buf[bw->len++] = b;
}

static void bw_bytes(bitw_t *bw, const uint8_t *p, size_t n)
{
    bw_reserve(bw, n);
    if (!bw->err) {
        memcpy(bw->buf + bw->len, p, n);
        bw->len += n;
    }
}

static inline void bw_put_bits(bitw_t *bw, uint32_t bits, int nbits)
{
    bw->bitbuf = (bw->bitbuf << nbits) | (bits & ((1u << nbits) - 1u));
    bw->bitcnt += nbits;
    while (bw->bitcnt >= 8) {
        bw->bitcnt -= 8;
        uint8_t b = (uint8_t)((bw->bitbuf >> bw->bitcnt) & 0xFFu);
        bw_byte(bw, b);
        if (b == 0xFF) bw_byte(bw, 0x00);
    }
}

static void bw_flush_bits(bitw_t *bw)
{
    if (bw->bitcnt > 0) {
        bw_put_bits(bw, (1u << (8 - bw->bitcnt)) - 1u, 8 - bw->bitcnt);
    }
}

/* Integer Loeffler 8x8 2D forward DCT (scaled by 8; divided out during
 * quantization). Uses 13-bit fixed-point constants, matching IJG fdctislow. */
#define CONST_BITS 13
#define PASS1_BITS 2
#define FIX_0_298631336  2446
#define FIX_0_390180644  3196
#define FIX_0_541196100  4433
#define FIX_0_765366865  6270
#define FIX_0_899976223  7373
#define FIX_1_175875602  9633
#define FIX_1_501321110  12299
#define FIX_1_847759065  15137
#define FIX_1_961570560  16069
#define FIX_2_053119869  16819
#define FIX_2_562915447  20995
#define FIX_3_072711026  25172
#define DESCALE(x, n) (((x) + (1 << ((n) - 1))) >> (n))

static void fdct_8x8(int32_t d[64])
{
    /* Pass 1: rows */
    for (int r = 0; r < 8; r++) {
        int32_t *p = d + r * 8;
        int32_t t0 = p[0] + p[7], t7 = p[0] - p[7];
        int32_t t1 = p[1] + p[6], t6 = p[1] - p[6];
        int32_t t2 = p[2] + p[5], t5 = p[2] - p[5];
        int32_t t3 = p[3] + p[4], t4 = p[3] - p[4];

        int32_t t10 = t0 + t3, t13 = t0 - t3;
        int32_t t11 = t1 + t2, t12 = t1 - t2;

        p[0] = (t10 + t11) << PASS1_BITS;
        p[4] = (t10 - t11) << PASS1_BITS;

        int32_t z1 = (t12 + t13) * FIX_0_541196100;
        p[2] = DESCALE(z1 + t13 * FIX_0_765366865, CONST_BITS - PASS1_BITS);
        p[6] = DESCALE(z1 - t12 * FIX_1_847759065, CONST_BITS - PASS1_BITS);

        int32_t z1o = t4 + t7;
        int32_t z2o = t5 + t6;
        int32_t z3o = t4 + t6;
        int32_t z4o = t5 + t7;
        int32_t z5o = (z3o + z4o) * FIX_1_175875602;

        t4 *= FIX_0_298631336;
        t5 *= FIX_2_053119869;
        t6 *= FIX_3_072711026;
        t7 *= FIX_1_501321110;
        z1o *= -FIX_0_899976223;
        z2o *= -FIX_2_562915447;
        z3o *= -FIX_1_961570560;
        z4o *= -FIX_0_390180644;
        z3o += z5o;
        z4o += z5o;

        p[7] = DESCALE(t4 + z1o + z3o, CONST_BITS - PASS1_BITS);
        p[5] = DESCALE(t5 + z2o + z4o, CONST_BITS - PASS1_BITS);
        p[3] = DESCALE(t6 + z2o + z3o, CONST_BITS - PASS1_BITS);
        p[1] = DESCALE(t7 + z1o + z4o, CONST_BITS - PASS1_BITS);
    }

    /* Pass 2: columns */
    for (int c = 0; c < 8; c++) {
        int32_t *p = d + c;
        int32_t t0 = p[0*8] + p[7*8], t7 = p[0*8] - p[7*8];
        int32_t t1 = p[1*8] + p[6*8], t6 = p[1*8] - p[6*8];
        int32_t t2 = p[2*8] + p[5*8], t5 = p[2*8] - p[5*8];
        int32_t t3 = p[3*8] + p[4*8], t4 = p[3*8] - p[4*8];

        int32_t t10 = t0 + t3, t13 = t0 - t3;
        int32_t t11 = t1 + t2, t12 = t1 - t2;

        p[0*8] = DESCALE(t10 + t11, PASS1_BITS);
        p[4*8] = DESCALE(t10 - t11, PASS1_BITS);

        int32_t z1 = (t12 + t13) * FIX_0_541196100;
        p[2*8] = DESCALE(z1 + t13 * FIX_0_765366865, CONST_BITS + PASS1_BITS);
        p[6*8] = DESCALE(z1 - t12 * FIX_1_847759065, CONST_BITS + PASS1_BITS);

        int32_t z1o = t4 + t7;
        int32_t z2o = t5 + t6;
        int32_t z3o = t4 + t6;
        int32_t z4o = t5 + t7;
        int32_t z5o = (z3o + z4o) * FIX_1_175875602;

        t4 *= FIX_0_298631336;
        t5 *= FIX_2_053119869;
        t6 *= FIX_3_072711026;
        t7 *= FIX_1_501321110;
        z1o *= -FIX_0_899976223;
        z2o *= -FIX_2_562915447;
        z3o *= -FIX_1_961570560;
        z4o *= -FIX_0_390180644;
        z3o += z5o;
        z4o += z5o;

        p[7*8] = DESCALE(t4 + z1o + z3o, CONST_BITS + PASS1_BITS);
        p[5*8] = DESCALE(t5 + z2o + z4o, CONST_BITS + PASS1_BITS);
        p[3*8] = DESCALE(t6 + z2o + z3o, CONST_BITS + PASS1_BITS);
        p[1*8] = DESCALE(t7 + z1o + z4o, CONST_BITS + PASS1_BITS);
    }
}

static inline int bit_category(int v)
{
    int a = v < 0 ? -v : v;
    int n = 0;
    while (a > 0) { a >>= 1; n++; }
    return n;
}

static void encode_block(bitw_t *bw, int32_t blk[64], const uint8_t qtab[64],
                         const huff_tab_t *dc_h, const huff_tab_t *ac_h,
                         int *prev_dc)
{
    fdct_8x8(blk);

    int32_t zz[64];
    for (int i = 0; i < 64; i++) {
        int idx = k_zigzag[i];
        int32_t q = (int32_t)qtab[idx] * 8;
        int32_t v = blk[idx];
        zz[i] = (v >= 0) ? (v + q / 2) / q : (v - q / 2) / q;
    }

    /* DC coefficient */
    int diff = (int)zz[0] - *prev_dc;
    *prev_dc = (int)zz[0];
    int cat = bit_category(diff);
    bw_put_bits(bw, dc_h->code[cat], dc_h->len[cat]);
    if (cat > 0) {
        uint32_t bits = (uint32_t)(diff < 0 ? diff + (1 << cat) - 1 : diff);
        bw_put_bits(bw, bits, cat);
    }

    /* AC coefficients */
    int last_nz = 63;
    while (last_nz > 0 && zz[last_nz] == 0) last_nz--;

    int run = 0;
    for (int i = 1; i <= last_nz; i++) {
        int v = (int)zz[i];
        if (v == 0) {
            run++;
            if (run == 16) {
                bw_put_bits(bw, ac_h->code[0xF0], ac_h->len[0xF0]); /* ZRL */
                run = 0;
            }
        } else {
            int c = bit_category(v);
            uint8_t sym = (uint8_t)((run << 4) | c);
            bw_put_bits(bw, ac_h->code[sym], ac_h->len[sym]);
            uint32_t bits = (uint32_t)(v < 0 ? v + (1 << c) - 1 : v);
            bw_put_bits(bw, bits, c);
            run = 0;
        }
    }
    if (last_nz < 63) {
        bw_put_bits(bw, ac_h->code[0x00], ac_h->len[0x00]); /* EOB */
    }
}

static void write_dqt(bitw_t *bw, uint8_t id, const uint8_t qtab[64])
{
    uint8_t hdr[5] = { 0xFF, 0xDB, 0x00, 67, id };
    bw_bytes(bw, hdr, 5);
    for (int i = 0; i < 64; i++)
        bw_byte(bw, qtab[k_zigzag[i]]);
}

static void write_dht(bitw_t *bw, uint8_t id, const uint8_t bits[16],
                      const uint8_t *vals, int nvals)
{
    uint16_t len = (uint16_t)(2 + 1 + 16 + nvals);
    uint8_t hdr[5] = { 0xFF, 0xC4, (uint8_t)(len >> 8), (uint8_t)(len & 0xFF), id };
    bw_bytes(bw, hdr, 5);
    bw_bytes(bw, bits, 16);
    bw_bytes(bw, vals, (size_t)nvals);
}

uint8_t *jpeg_encode_nv12(const uint8_t *nv12, int width, int height,
                          int quality, size_t *out_len)
{
    if (!nv12 || width <= 0 || height <= 0 || (width & 1) || (height & 1) || !out_len)
        return NULL;

    if (quality < 1)   quality = 1;
    if (quality > 100) quality = 100;
    int scale = (quality < 50) ? (5000 / quality) : (200 - quality * 2);

    uint8_t qy[64], qc[64];
    for (int i = 0; i < 64; i++) {
        int vy = (k_qtable_y[i] * scale + 50) / 100;
        int vc = (k_qtable_c[i] * scale + 50) / 100;
        qy[i] = (uint8_t)(vy < 1 ? 1 : vy > 255 ? 255 : vy);
        qc[i] = (uint8_t)(vc < 1 ? 1 : vc > 255 ? 255 : vc);
    }

    huff_tab_t dc_y, dc_c, ac_y, ac_c;
    build_huff(k_dc_y_bits, k_dc_y_vals, &dc_y);
    build_huff(k_dc_c_bits, k_dc_c_vals, &dc_c);
    build_huff(k_ac_y_bits, k_ac_y_vals, &ac_y);
    build_huff(k_ac_c_bits, k_ac_c_vals, &ac_c);

    bitw_t bw;
    memset(&bw, 0, sizeof(bw));
    bw_reserve(&bw, 65536);
    if (bw.err) return NULL;

    /* SOI + APP0 (JFIF 1.01) */
    static const uint8_t soi_app0[] = {
        0xFF, 0xD8,
        0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00,
        0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00
    };
    bw_bytes(&bw, soi_app0, sizeof(soi_app0));

    write_dqt(&bw, 0, qy);
    write_dqt(&bw, 1, qc);

    /* SOF0 (Baseline DCT, 4:2:0) */
    uint8_t sof0[19] = {
        0xFF, 0xC0, 0x00, 17, 8,
        (uint8_t)(height >> 8), (uint8_t)(height & 0xFF),
        (uint8_t)(width >> 8),  (uint8_t)(width & 0xFF),
        3,
        1, 0x22, 0, /* Y  2x2, quant 0 */
        2, 0x11, 1, /* Cb 1x1, quant 1 */
        3, 0x11, 1  /* Cr 1x1, quant 1 */
    };
    bw_bytes(&bw, sof0, sizeof(sof0));

    write_dht(&bw, 0x00, k_dc_y_bits, k_dc_y_vals, 12);
    write_dht(&bw, 0x10, k_ac_y_bits, k_ac_y_vals, 162);
    write_dht(&bw, 0x01, k_dc_c_bits, k_dc_c_vals, 12);
    write_dht(&bw, 0x11, k_ac_c_bits, k_ac_c_vals, 162);

    /* SOS */
    static const uint8_t sos[14] = {
        0xFF, 0xDA, 0x00, 12, 3,
        1, 0x00,
        2, 0x11,
        3, 0x11,
        0x00, 0x3F, 0x00
    };
    bw_bytes(&bw, sos, sizeof(sos));

    const uint8_t *y_plane  = nv12;
    const uint8_t *uv_plane = nv12 + (size_t)width * (size_t)height;
    int uv_h = height / 2;

    int prev_y = 0, prev_cb = 0, prev_cr = 0;
    int32_t blk[64], blk_cb[64], blk_cr[64];

    for (int my = 0; my < height; my += 16) {
        for (int mx = 0; mx < width; mx += 16) {
            /* 4 luma 8x8 blocks: TL, TR, BL, BR */
            for (int by = 0; by < 2; by++) {
                for (int bx = 0; bx < 2; bx++) {
                    int y0 = my + by * 8;
                    int x0 = mx + bx * 8;
                    for (int r = 0; r < 8; r++) {
                        int yy = y0 + r;
                        if (yy >= height) yy = height - 1;
                        const uint8_t *row = y_plane + (size_t)yy * (size_t)width;
                        for (int c = 0; c < 8; c++) {
                            int xx = x0 + c;
                            if (xx >= width) xx = width - 1;
                            blk[r * 8 + c] = (int32_t)row[xx] - 128;
                        }
                    }
                    encode_block(&bw, blk, qy, &dc_y, &ac_y, &prev_y);
                }
            }

            /* 1 Cb and 1 Cr 8x8 block from interleaved UV plane */
            int cy0 = my / 2;
            int cx0 = mx / 2;
            for (int r = 0; r < 8; r++) {
                int cy = cy0 + r;
                if (cy >= uv_h) cy = uv_h - 1;
                const uint8_t *uv_row = uv_plane + (size_t)cy * (size_t)width;
                for (int c = 0; c < 8; c++) {
                    int cx = cx0 + c;
                    if (cx >= width / 2) cx = width / 2 - 1;
                    blk_cb[r * 8 + c] = (int32_t)uv_row[cx * 2 + 0] - 128;
                    blk_cr[r * 8 + c] = (int32_t)uv_row[cx * 2 + 1] - 128;
                }
            }
            encode_block(&bw, blk_cb, qc, &dc_c, &ac_c, &prev_cb);
            encode_block(&bw, blk_cr, qc, &dc_c, &ac_c, &prev_cr);
        }
    }

    bw_flush_bits(&bw);
    bw_byte(&bw, 0xFF);
    bw_byte(&bw, 0xD9);

    if (bw.err) {
        free(bw.buf);
        return NULL;
    }
    *out_len = bw.len;
    return bw.buf;
}
