#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct NaiSwDisplayHandle NaiSwDisplayHandle;

typedef struct {
    uint32_t width;
    uint32_t height;
    uint64_t epoch;
    uint64_t frame_seq;
    uint64_t pts_ns;
    uint32_t active_slot;
    uint32_t surface_ids[3];
    uint32_t scale_factor;
} NaiSwFrameInfo;

NaiSwDisplayHandle *nai_sw_surface_create(uint32_t width, uint32_t height, uint32_t scale_factor);
void nai_sw_surface_destroy(NaiSwDisplayHandle *h);
bool nai_sw_surface_resize(
    NaiSwDisplayHandle *h,
    uint32_t width,
    uint32_t height,
    uint32_t scale_factor,
    NaiSwFrameInfo *out_info
);
bool nai_sw_surface_present_bgra(
    NaiSwDisplayHandle *h,
    const uint8_t *bgra_pixels,
    uint32_t width,
    uint32_t height,
    uint32_t src_stride_bytes,
    uint64_t pts_ns,
    NaiSwFrameInfo *out_info
);
bool nai_sw_surface_get_info(NaiSwDisplayHandle *h, NaiSwFrameInfo *out_info);
bool nai_sw_surface_capture_png(
    NaiSwDisplayHandle *h,
    const char *path_utf8,
    uint32_t *out_width,
    uint32_t *out_height,
    char *err_buf,
    size_t err_buf_len
);

#ifdef __cplusplus
}
#endif
