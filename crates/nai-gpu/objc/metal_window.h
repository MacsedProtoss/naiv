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
    NAI_INPUT_KEY          = 1, /* a = macos_vk, b = pressed (0|1) */
    NAI_INPUT_MOUSE_MOVE   = 2, /* a = x_norm (0..32767), b = y_norm (0..32767) */
    NAI_INPUT_MOUSE_BUTTON = 3, /* a = button (0=L,1=R,2=M,3=Side,4=Extra), b = pressed, c = x_norm, d = y_norm */
    NAI_INPUT_MOUSE_SCROLL = 4, /* a = dx (signed), b = dy (signed) */
} NaiWindowInputKind;

typedef struct NaiWindowInputEvent {
    uint32_t kind;
    int32_t  a;
    int32_t  b;
    int32_t  c;
    int32_t  d;
} NaiWindowInputEvent;

typedef void (*NaiWindowInputCallback)(void *ctx, const NaiWindowInputEvent *ev);

typedef struct NaiMetalWindowConfig {
    const char            *title_utf8;
    uint32_t               initial_width;
    uint32_t               initial_height;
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

/* Thread-safe: updates window title (e.g. resolution / FPS / disconnect status). */
void nai_metal_window_set_title(NaiMetalWindow *w, const char *title_utf8);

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
