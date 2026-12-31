#ifndef NAI_METAL_WINDOW_H
#define NAI_METAL_WINDOW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pvg_bridge.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct NaiMetalWindow NaiMetalWindow;

typedef enum NaiWindowInputKind {
    NAI_INPUT_KEY            = 1, /* a = macos_vk, b = pressed (0|1) */
    NAI_INPUT_MOUSE_MOVE     = 2, /* a = x_norm (0..32767), b = y_norm (0..32767) */
    NAI_INPUT_MOUSE_BUTTON   = 3, /* a = button (0=L,1=R,2=M,3=Side,4=Extra), b = pressed, c = x_norm, d = y_norm */
    NAI_INPUT_MOUSE_SCROLL   = 4, /* a = dx (signed), b = dy (signed) (discrete mouse wheel) */
    NAI_INPUT_SCROLL_PRECISE = 5, /* a = phase_u8, b = momentum_u8, f0..f3 = dx_lines, dy_lines, dx_px, dy_px */
    NAI_INPUT_MAGNIFY        = 6, /* a = phase_u8, f0 = magnification */
    NAI_INPUT_ROTATE         = 7, /* a = phase_u8, f0 = rotation_deg */
    NAI_INPUT_SMART_MAGNIFY  = 8,  /* two-finger double-tap Smart Zoom */
    NAI_INPUT_SWIPE          = 9,  /* a = swipe_kind (1=Nav,2=Dock), b = dir_mask (1=U,2=D,4=L,8=R), c = phase_u8, f0 = progress */
    NAI_INPUT_DISPLAY_RESIZE = 10, /* a = target_width, b = target_height */
} NaiWindowInputKind;

typedef struct NaiWindowInputEvent {
    uint32_t kind;
    int32_t  a;
    int32_t  b;
    int32_t  c;
    int32_t  d;
    double   f0;
    double   f1;
    double   f2;
    double   f3;
} NaiWindowInputEvent;

typedef void (*NaiWindowInputCallback)(void *ctx, const NaiWindowInputEvent *ev);

typedef struct NaiMetalWindowConfig {
    const char            *title_utf8;
    uint32_t               initial_width;
    uint32_t               initial_height;
    uint32_t               initial_scale_factor;
    NaiWindowInputCallback input_cb;
    void                  *input_ctx;
} NaiMetalWindowConfig;

/* Must be called on the main thread. */
NaiMetalWindow *nai_metal_window_create(
    const NaiMetalWindowConfig *cfg,
    char                       *err_buf,
    size_t                      err_buf_len
);

/* Thread-safe: pushes latest triple-buffered IOSurface frame info and schedules GPU redraw. */
void nai_metal_window_update_frame(
    NaiMetalWindow            *w,
    const NaiDisplayFrameInfo *info
);

/* Thread-safe: updates native host NSCursor glyph & visibility for the guest view. */
void nai_metal_window_update_cursor(
    NaiMetalWindow *w,
    bool            visible,
    bool            has_glyph,
    bool            non_premultiplied,
    uint32_t        width,
    uint32_t        height,
    uint32_t        hot_x,
    uint32_t        hot_y,
    uint64_t        glyph_hash,
    const uint8_t  *rgba_data,
    size_t          rgba_len
);

/* Thread-safe: updates window title (e.g. resolution / FPS / disconnect status). */
void nai_metal_window_set_title(NaiMetalWindow *w, const char *title_utf8);

/* Thread-safe: shows or updates the boot console header before the first guest frame.
 * Pass headline_utf8 == NULL to dismiss the boot console explicitly. */
void nai_metal_window_set_boot_status(
    NaiMetalWindow *w,
    const char     *headline_utf8,
    const char     *detail_utf8
);

/* Thread-safe: appends a styled UTF-8 chunk to the full-window boot serial console.
 * color_rgb == 0 uses the default console foreground; otherwise 0x00RRGGBB. */
void nai_metal_window_append_boot_log(
    NaiMetalWindow *w,
    const char     *text_utf8,
    uint32_t        color_rgb,
    bool            bold
);

/* Thread-safe: returns true once the boot overlay has been dismissed by a non-blank guest frame. */
bool nai_metal_window_is_boot_overlay_dismissed(NaiMetalWindow *w);

/* Thread-safe: requests closing the window and exiting nai_metal_window_run(). */
void nai_metal_window_close(NaiMetalWindow *w);

/* Must be called on the main thread. Blocks in NSApplication event loop until closed. */
void nai_metal_window_run(NaiMetalWindow *w);

/* Must be called on the main thread after nai_metal_window_run() returns. */
void nai_metal_window_destroy(NaiMetalWindow *w);

#ifdef __cplusplus
}
#endif

#endif /* NAI_METAL_WINDOW_H */
