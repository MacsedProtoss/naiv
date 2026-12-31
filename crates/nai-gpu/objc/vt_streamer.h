#ifndef NAI_VT_STREAMER_H
#define NAI_VT_STREAMER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pvg_bridge.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct nai_vt_screen_encoder nai_vt_screen_encoder_t;
typedef struct nai_vt_screen_decoder nai_vt_screen_decoder_t;

typedef struct nai_vt_encode_out {
    /* 0 = frame, 1 = unchanged, 2 = dropped */
    uint32_t status;
    uint64_t session_seq;
    bool is_key;
    uint32_t out_w;
    uint32_t out_h;
    uint32_t src_w;
    uint32_t src_h;
    uint64_t pts_us;
    uint8_t *payload_ptr;
    size_t payload_len;
    uint8_t *record_ptr;
    size_t record_len;
} nai_vt_encode_out_t;

nai_vt_screen_encoder_t *nai_vt_encoder_create(void);
/* Opt-in fallback for H.264 hardware failures, bounded across this process. */
void nai_vt_encoder_allow_h264_fallback(nai_vt_screen_encoder_t *e, uint32_t slots);
void nai_vt_encoder_destroy(nai_vt_screen_encoder_t *e);
void nai_vt_encode_out_free(nai_vt_encode_out_t *out);

/* Zero-copy IOSurfaceID -> VideoToolbox hardware H.264 (codec_tag=0) / HEVC (codec_tag=1) */
int nai_vt_encoder_encode_surface(
    nai_vt_screen_encoder_t *e,
    uint32_t surface_id,
    uint64_t frame_seq,
    uint32_t codec_tag,
    uint32_t box_w,
    uint32_t box_h,
    uint32_t fps,
    uint32_t bitrate,
    bool force_key,
    nai_vt_encode_out_t *out,
    char *err_buf,
    size_t err_cap
);

/* Cross-platform SHM pixel buffer (pixel_format: 0=BGRA8, 1=RGBA8) -> VideoToolbox hardware encode */
int nai_vt_encoder_encode_shm(
    nai_vt_screen_encoder_t *e,
    const uint8_t *ptr,
    size_t len,
    uint32_t src_w,
    uint32_t src_h,
    uint32_t stride,
    uint32_t pixel_format,
    uint64_t frame_seq,
    uint32_t codec_tag,
    uint32_t box_w,
    uint32_t box_h,
    uint32_t fps,
    uint32_t bitrate,
    bool force_key,
    nai_vt_encode_out_t *out,
    char *err_buf,
    size_t err_cap
);

/* Hardware VideoToolbox AVCC/HVCC decoder outputting a 3-slot global BGRA IOSurface ring
 * directly compatible with `MetalWindow::update_frame`. */
nai_vt_screen_decoder_t *nai_vt_decoder_create(void);
void nai_vt_decoder_destroy(nai_vt_screen_decoder_t *d);

int nai_vt_decoder_decode(
    nai_vt_screen_decoder_t *d,
    uint32_t codec_tag,
    uint32_t width,
    uint32_t height,
    uint32_t scale,
    const uint8_t *record_ptr,
    size_t record_len,
    const uint8_t *payload_ptr,
    size_t payload_len,
    uint64_t pts_us,
    NaiDisplayFrameInfo *out_info,
    char *err_buf,
    size_t err_cap
);

/* Test helper: allocate a global BGRA IOSurface filled with a non-black gradient; returns ID + ref. */
uint32_t nai_vt_test_create_bgra_surface(uint32_t width, uint32_t height, void **out_ref);
void nai_vt_test_release_surface(void *ref);

#ifdef __cplusplus
}
#endif

#endif /* NAI_VT_STREAMER_H */
