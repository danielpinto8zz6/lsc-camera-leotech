#pragma once
/* Compact baseline 4:2:0 JPEG encoder operating directly on NV12 frames.
 * Pure integer fixed-point DCT (no soft-float overhead on ARM926EJ-S). */

#include <stddef.h>
#include <stdint.h>

/* Encodes an NV12 image (Y plane of width*height followed by interleaved UV
 * plane of width*(height/2)) into a newly malloc()'d JPEG buffer.
 * quality: 1..100 (recommended 75..85).
 * Returns buffer pointer (caller frees) and sets *out_len, or NULL on error. */
uint8_t *jpeg_encode_nv12(const uint8_t *nv12, int width, int height,
                          int quality, size_t *out_len);
