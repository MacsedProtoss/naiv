#import "metal_window.h"

#import <Cocoa/Cocoa.h>
#import <CoreVideo/CoreVideo.h>
#import <IOSurface/IOSurface.h>
#import <Metal/Metal.h>
#import <QuartzCore/CAMetalLayer.h>
#import <dispatch/dispatch.h>
#import <math.h>
#import <pthread.h>
#import <signal.h>
#import <stdatomic.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>

#define NAI_CURSOR_CACHE_CAP 16

static const char *kNaiBlitShaderMSL =
    "#include <metal_stdlib>\n"
    "using namespace metal;\n"
    "struct VsOut {\n"
    "    float4 pos [[position]];\n"
    "    float2 uv;\n"
    "};\n"
    "vertex VsOut nai_blit_vs(uint vid [[vertex_id]]) {\n"
    "    float2 positions[3] = { float2(-1.0, -1.0), float2(3.0, -1.0), float2(-1.0, 3.0) };\n"
    "    float2 uvs[3]       = { float2( 0.0,  1.0), float2(2.0,  1.0), float2( 0.0, -1.0) };\n"
    "    VsOut out;\n"
    "    out.pos = float4(positions[vid], 0.0, 1.0);\n"
    "    out.uv  = uvs[vid];\n"
    "    return out;\n"
    "}\n"
    "fragment float4 nai_blit_fs(VsOut in [[stage_in]],\n"
    "                            texture2d<float> tex [[texture(0)]]) {\n"
    "    constexpr sampler s(mag_filter::linear, min_filter::linear, address::clamp_to_edge);\n"
    "    float4 c = tex.sample(s, in.uv);\n"
    "    return float4(c.rgb, 1.0);\n"
    "}\n";

static void win_write_err(char *buf, size_t len, NSString *msg) {
    if (!buf || len == 0) return;
    const char *utf8 = msg ? [msg UTF8String] : "unknown error";
    snprintf(buf, len, "%s", utf8 ? utf8 : "unknown error");
}

typedef struct NaiCursorCacheEntry {
    uint64_t  hash;
    double    ppp;
    uint64_t  last_used;
    NSCursor *cursor;
} NaiCursorCacheEntry;

@class NaiMetalView;
@class NaiWindowDelegate;

struct NaiMetalWindow {
    NSWindow          *window;
    NaiMetalView      *view;
    NaiWindowDelegate *delegate;
    CAMetalLayer      *metal_layer;

    id<MTLDevice>              mtl_device;
    id<MTLCommandQueue>        cmd_queue;
    id<MTLRenderPipelineState> pipeline;

    /* Imported zero-copy IOSurfaces + Metal textures (render-thread owned). */
    IOSurfaceRef   ring_surfaces[NAI_PVG_RING_SLOTS];
    id<MTLTexture> ring_textures[NAI_PVG_RING_SLOTS];
    uint64_t       mapped_epoch;
    uint32_t       mapped_width;
    uint32_t       mapped_height;

    /* Latest guest resolution & scale (shared atomics for pointer mapping, cursor scale, resize). */
    atomic_uint_fast32_t guest_width;
    atomic_uint_fast32_t guest_height;
    atomic_uint_fast32_t guest_scale;

    /* Dedicated Metal render thread + frame coalescing + occlusion pause. */
    pthread_mutex_t     render_mutex;
    pthread_cond_t      render_cond;
    pthread_t           render_thread;
    bool                render_thread_started;
    NaiDisplayFrameInfo pending_info;
    bool                has_pending;
    bool                render_dirty;
    bool                window_visible;
    bool                stop_render;

    atomic_bool         closed;

    /* Live input callback back to Rust. */
    NaiWindowInputCallback input_cb;
    void                  *input_ctx;

    /* Held keyboard keys + mouse buttons (main-thread owned, released on blur/close). */
    bool     held_keys[256];
    uint32_t held_buttons_mask;
    int32_t  last_norm_x;
    int32_t  last_norm_y;

    /* Native NSCursor cache (main-thread owned). */
    NSCursor            *invisible_cursor;
    NSCursor            *active_cursor;
    bool                 cursor_visible;
    bool                 cursor_has_glyph;
    bool                 cursor_non_premultiplied;
    uint32_t             cursor_w;
    uint32_t             cursor_h;
    uint32_t             cursor_hot_x;
    uint32_t             cursor_hot_y;
    uint64_t             cursor_hash;
    NSData              *cursor_rgba;
    uint64_t             cursor_lru_clock;
    NaiCursorCacheEntry  cursor_cache[NAI_CURSOR_CACHE_CAP];

    /* Pre-first-frame boot console overlay (main-thread owned, auto-dismissed on first frame). */
    NSView              *boot_overlay;
    NSProgressIndicator *boot_spinner;
    NSTextField         *boot_headline;
    NSTextField         *boot_detail;
    NSScrollView        *boot_scroll;
    NSTextView          *boot_text;
    NSFont              *boot_font_regular;
    NSFont              *boot_font_bold;
    atomic_bool          boot_overlay_dismissed;
};

static void emit_input(NaiMetalWindow *w, NaiWindowInputEvent ev) {
    if (!w || !w->input_cb || atomic_load_explicit(&w->closed, memory_order_acquire)) return;
    w->input_cb(w->input_ctx, &ev);
}

static void emit_key_tracked(NaiMetalWindow *w, uint16_t vk, int32_t pressed) {
    if (!w) return;
    if (vk < 256) {
        w->held_keys[vk] = (pressed != 0);
    }
    NaiWindowInputEvent ev = { .kind = NAI_INPUT_KEY, .a = (int32_t)vk, .b = pressed ? 1 : 0, .c = 0, .d = 0 };
    emit_input(w, ev);
}

static void emit_button_tracked(NaiMetalWindow *w, int32_t btn, int32_t pressed, int32_t nx, int32_t ny) {
    if (!w) return;
    w->last_norm_x = nx;
    w->last_norm_y = ny;
    if (btn >= 0 && btn < 8) {
        if (pressed) {
            w->held_buttons_mask |= (1u << (uint32_t)btn);
        } else {
            w->held_buttons_mask &= ~(1u << (uint32_t)btn);
        }
    }
    NaiWindowInputEvent ev = {
        .kind = NAI_INPUT_MOUSE_BUTTON,
        .a = btn,
        .b = pressed ? 1 : 0,
        .c = nx,
        .d = ny,
    };
    emit_input(w, ev);
}

static void release_all_held_inputs(NaiMetalWindow *w) {
    if (!w) return;
    for (uint16_t vk = 0; vk < 256; vk++) {
        if (w->held_keys[vk]) {
            w->held_keys[vk] = false;
            NaiWindowInputEvent ev = { .kind = NAI_INPUT_KEY, .a = (int32_t)vk, .b = 0, .c = 0, .d = 0 };
            emit_input(w, ev);
        }
    }
    if (w->held_buttons_mask != 0) {
        uint32_t mask = w->held_buttons_mask;
        w->held_buttons_mask = 0;
        for (int32_t btn = 0; btn < 8; btn++) {
            if (mask & (1u << (uint32_t)btn)) {
                NaiWindowInputEvent ev = {
                    .kind = NAI_INPUT_MOUSE_BUTTON,
                    .a = btn,
                    .b = 0,
                    .c = w->last_norm_x,
                    .d = w->last_norm_y,
                };
                emit_input(w, ev);
            }
        }
    }
}

/* Compute aspect-preserving letterboxed rect in view coordinates (bottom-left origin). */
static NSRect compute_fit_rect(NSSize bounds_size, uint32_t gw, uint32_t gh) {
    if (bounds_size.width <= 0 || bounds_size.height <= 0 || gw == 0 || gh == 0) {
        return NSMakeRect(0, 0, bounds_size.width, bounds_size.height);
    }
    double view_aspect  = bounds_size.width / bounds_size.height;
    double guest_aspect = (double)gw / (double)gh;
    double draw_w, draw_h;
    if (view_aspect > guest_aspect) {
        draw_h = bounds_size.height;
        draw_w = draw_h * guest_aspect;
    } else {
        draw_w = bounds_size.width;
        draw_h = draw_w / guest_aspect;
    }
    double ox = (bounds_size.width - draw_w) * 0.5;
    double oy = (bounds_size.height - draw_h) * 0.5;
    return NSMakeRect(ox, oy, draw_w, draw_h);
}

static void release_mapped_ring(NaiMetalWindow *w) {
    for (int i = 0; i < NAI_PVG_RING_SLOTS; i++) {
        w->ring_textures[i] = nil;
        if (w->ring_surfaces[i]) {
            CFRelease(w->ring_surfaces[i]);
            w->ring_surfaces[i] = NULL;
        }
    }
    w->mapped_epoch = 0;
    w->mapped_width = 0;
    w->mapped_height = 0;
}

static void refresh_active_cursor_on_main(NaiMetalWindow *w);

/*
 * Strictly validates every looked-up IOSurface against expected dimensions,
 * pixel format, and stride BEFORE calling newTextureWithDescriptor:iosurface:plane:
 * so Metal can never abort in _mtlValidateStrideTextureParameters on a stale
 * or recycled global IOSurfaceID. Only replaces the active ring if all slots pass.
 */
static bool ensure_mapped_ring(NaiMetalWindow *w, const NaiDisplayFrameInfo *info) {
    if (!w || !info || info->width == 0 || info->height == 0 || info->epoch == 0) return false;
    if (w->mapped_epoch == info->epoch &&
        w->mapped_width == info->width &&
        w->mapped_height == info->height &&
        w->ring_textures[0] != nil) {
        return true;
    }

    size_t min_bpr = (size_t)info->width * 4;
    MTLTextureDescriptor *td = [MTLTextureDescriptor
        texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                     width:info->width
                                    height:info->height
                                 mipmapped:NO];
    td.storageMode = MTLStorageModeShared;
    td.usage = MTLTextureUsageShaderRead;

    IOSurfaceRef   new_surfaces[NAI_PVG_RING_SLOTS] = { NULL };
    id<MTLTexture> new_textures[NAI_PVG_RING_SLOTS] = { nil };
    bool all_ok = true;

    for (int i = 0; i < NAI_PVG_RING_SLOTS; i++) {
        uint32_t sid = info->surface_ids[i];
        if (sid == 0) {
            all_ok = false;
            break;
        }
        IOSurfaceRef surf = IOSurfaceLookup(sid);
        if (!surf) {
            all_ok = false;
            break;
        }
        if (IOSurfaceGetID(surf) != sid ||
            IOSurfaceGetPixelFormat(surf) != kCVPixelFormatType_32BGRA ||
            IOSurfaceGetWidth(surf) != info->width ||
            IOSurfaceGetHeight(surf) != info->height ||
            IOSurfaceGetBytesPerRow(surf) < min_bpr) {
            CFRelease(surf);
            all_ok = false;
            break;
        }
        id<MTLTexture> tex = [w->mtl_device newTextureWithDescriptor:td iosurface:surf plane:0];
        if (!tex) {
            CFRelease(surf);
            all_ok = false;
            break;
        }
        new_surfaces[i] = surf;
        new_textures[i] = tex;
    }

    if (!all_ok) {
        for (int i = 0; i < NAI_PVG_RING_SLOTS; i++) {
            new_textures[i] = nil;
            if (new_surfaces[i]) {
                CFRelease(new_surfaces[i]);
                new_surfaces[i] = NULL;
            }
        }
        return false;
    }

    release_mapped_ring(w);
    for (int i = 0; i < NAI_PVG_RING_SLOTS; i++) {
        w->ring_surfaces[i] = new_surfaces[i];
        w->ring_textures[i] = new_textures[i];
    }
    w->mapped_epoch = info->epoch;
    w->mapped_width = info->width;
    w->mapped_height = info->height;

    uint32_t prev_w = atomic_exchange_explicit(&w->guest_width, info->width, memory_order_acq_rel);
    uint32_t prev_h = atomic_exchange_explicit(&w->guest_height, info->height, memory_order_acq_rel);
    if (prev_w != info->width || prev_h != info->height) {
        /* Guest resolution changed: refresh cursor scale / cursor rects on main thread. */
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!atomic_load_explicit(&w->closed, memory_order_acquire) && w->window && w->view) {
                refresh_active_cursor_on_main(w);
                [w->window invalidateCursorRectsForView:w->view];
            }
        });
    }
    return true;
}

static void dismiss_boot_overlay_on_main(NaiMetalWindow *w);

/* Sample an 8x8 grid across the BGRA IOSurface to distinguish real guest display output
 * (including minimal GUI solid dark-gray desktops) from uninitialized pure-black (0,0,0) frames
 * emitted before WindowServer initializes. Runs only until the first non-black frame (< 5 us). */
static bool surface_has_non_black_content(IOSurfaceRef surf) {
    if (!surf) return false;
    if (IOSurfaceLock(surf, kIOSurfaceLockReadOnly, NULL) != kIOReturnSuccess) return false;
    size_t w = IOSurfaceGetWidth(surf);
    size_t h = IOSurfaceGetHeight(surf);
    size_t bpr = IOSurfaceGetBytesPerRow(surf);
    const uint8_t *base = (const uint8_t *)IOSurfaceGetBaseAddress(surf);
    bool non_black = false;
    if (base && w >= 16 && h >= 16 && bpr >= w * 4) {
        for (size_t gy = 0; gy < 8 && !non_black; gy++) {
            size_t y = (gy == 0) ? 10 : (gy * h) / 8;
            if (y >= h) y = h - 1;
            const uint8_t *row = base + y * bpr;
            for (size_t gx = 0; gx < 8; gx++) {
                size_t x = ((gx * 2 + 1) * w) / 16;
                if (x >= w) x = w - 1;
                const uint8_t *px = row + x * 4;
                if (px[0] > 4 || px[1] > 4 || px[2] > 4) {
                    non_black = true;
                    break;
                }
            }
        }
    }
    IOSurfaceUnlock(surf, kIOSurfaceLockReadOnly, NULL);
    return non_black;
}

static void render_frame_on_worker(NaiMetalWindow *w, const NaiDisplayFrameInfo *info) {
    if (!w || !info || atomic_load_explicit(&w->closed, memory_order_acquire)) return;

    if (!ensure_mapped_ring(w, info)) {
        /* Stale or mismatched epoch: keep previous valid frame on screen until next epoch. */
        return;
    }

    uint32_t slot = info->active_slot % NAI_PVG_RING_SLOTS;
    id<MTLTexture> srcTex = w->ring_textures[slot];
    if (!srcTex) return;

    if (!atomic_load_explicit(&w->boot_overlay_dismissed, memory_order_acquire)
        && surface_has_non_black_content(w->ring_surfaces[slot])) {
        if (!atomic_exchange_explicit(&w->boot_overlay_dismissed, true, memory_order_acq_rel)) {
            dispatch_async(dispatch_get_main_queue(), ^{
                if (!atomic_load_explicit(&w->closed, memory_order_acquire)) {
                    dismiss_boot_overlay_on_main(w);
                }
            });
        }
    }

    CAMetalLayer *ml = w->metal_layer;
    if (!ml) return;

    @autoreleasepool {
        id<CAMetalDrawable> drawable = [ml nextDrawable];
        if (!drawable) return;

        MTLRenderPassDescriptor *rp = [MTLRenderPassDescriptor renderPassDescriptor];
        rp.colorAttachments[0].texture = drawable.texture;
        rp.colorAttachments[0].loadAction = MTLLoadActionClear;
        rp.colorAttachments[0].storeAction = MTLStoreActionStore;
        rp.colorAttachments[0].clearColor = MTLClearColorMake(0.0, 0.0, 0.0, 1.0);

        id<MTLCommandBuffer> cb = [w->cmd_queue commandBuffer];
        if (!cb) return;
        id<MTLRenderCommandEncoder> enc = [cb renderCommandEncoderWithDescriptor:rp];
        if (!enc) return;

        CGSize ds = CGSizeMake((CGFloat)drawable.texture.width, (CGFloat)drawable.texture.height);
        NSRect fit = compute_fit_rect(
            NSMakeSize(ds.width, ds.height),
            w->mapped_width,
            w->mapped_height
        );
        MTLViewport vp = {
            .originX = fit.origin.x,
            .originY = fit.origin.y,
            .width   = fit.size.width,
            .height  = fit.size.height,
            .znear   = 0.0,
            .zfar    = 1.0,
        };
        [enc setViewport:vp];
        [enc setRenderPipelineState:w->pipeline];
        [enc setFragmentTexture:srcTex atIndex:0];
        [enc drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
        [enc endEncoding];

        [cb presentDrawable:drawable];
        [cb commit];
    }
}

static void *render_thread_main(void *arg) {
    NaiMetalWindow *w = (NaiMetalWindow *)arg;
    pthread_setname_np("nai-metal-render");

    pthread_mutex_lock(&w->render_mutex);
    while (!w->stop_render) {
        while (!w->stop_render && (!w->render_dirty || !w->window_visible || !w->has_pending)) {
            pthread_cond_wait(&w->render_cond, &w->render_mutex);
        }
        if (w->stop_render) break;
        NaiDisplayFrameInfo info = w->pending_info;
        w->render_dirty = false;
        pthread_mutex_unlock(&w->render_mutex);

        render_frame_on_worker(w, &info);

        pthread_mutex_lock(&w->render_mutex);
    }
    pthread_mutex_unlock(&w->render_mutex);

    @autoreleasepool {
        release_mapped_ring(w);
    }
    return NULL;
}

static void wake_render_thread_dirty(NaiMetalWindow *w) {
    if (!w) return;
    pthread_mutex_lock(&w->render_mutex);
    w->render_dirty = true;
    pthread_cond_signal(&w->render_cond);
    pthread_mutex_unlock(&w->render_mutex);
}

static NSCursor *build_nscursor_from_rgba(
    const uint8_t *rgba,
    size_t         rgba_len,
    uint32_t       cw,
    uint32_t       ch,
    uint32_t       hot_x,
    uint32_t       hot_y,
    bool           non_premultiplied,
    double         ppp
) {
    if (!rgba || cw == 0 || ch == 0 || cw > 512 || ch > 512) return nil;
    size_t expected = (size_t)cw * (size_t)ch * 4;
    if (rgba_len < expected) return nil;

    NSBitmapFormat fmt = non_premultiplied ? NSBitmapFormatAlphaNonpremultiplied : 0;
    NSBitmapImageRep *rep = [[NSBitmapImageRep alloc]
        initWithBitmapDataPlanes:NULL
                      pixelsWide:(NSInteger)cw
                      pixelsHigh:(NSInteger)ch
                   bitsPerSample:8
                 samplesPerPixel:4
                        hasAlpha:YES
                        isPlanar:NO
                  colorSpaceName:NSDeviceRGBColorSpace
                    bitmapFormat:fmt
                     bytesPerRow:(NSInteger)cw * 4
                    bitsPerPixel:32];
    if (!rep || !rep.bitmapData) return nil;
    memcpy(rep.bitmapData, rgba, expected);

    double pt_w = fmax(1.0, (double)cw * ppp);
    double pt_h = fmax(1.0, (double)ch * ppp);
    double hx = fmin(fmax(0.0, (double)hot_x * ppp), pt_w);
    double hy = fmin(fmax(0.0, (double)hot_y * ppp), pt_h);

    NSImage *img = [[NSImage alloc] initWithSize:NSMakeSize(pt_w, pt_h)];
    [img addRepresentation:rep];
    return [[NSCursor alloc] initWithImage:img hotSpot:NSMakePoint(hx, hy)];
}

static NSCursor *get_invisible_cursor(NaiMetalWindow *w) {
    if (!w->invisible_cursor) {
        static const uint8_t kTransparentPx[4] = { 0, 0, 0, 0 };
        w->invisible_cursor = build_nscursor_from_rgba(
            kTransparentPx, sizeof(kTransparentPx), 1, 1, 0, 0, true, 1.0
        );
    }
    return w->invisible_cursor;
}

@interface NaiMetalView : NSView {
@public
    NaiMetalWindow *_owner;
    NSTrackingArea *_trackingArea;
}
@end

@implementation NaiMetalView

- (instancetype)initWithFrame:(NSRect)frame owner:(NaiMetalWindow *)owner {
    self = [super initWithFrame:frame];
    if (self) {
        _owner = owner;
        self.wantsLayer = YES;
        self.layerContentsRedrawPolicy = NSViewLayerContentsRedrawDuringViewResize;
        self.allowedTouchTypes = NSTouchTypeMaskIndirect;
        self.wantsRestingTouches = NO;
    }
    return self;
}

- (CALayer *)makeBackingLayer {
    CAMetalLayer *layer = [CAMetalLayer layer];
    layer.pixelFormat = MTLPixelFormatBGRA8Unorm;
    layer.framebufferOnly = YES;
    layer.displaySyncEnabled = YES;
    CGColorSpaceRef cs = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
    if (cs) {
        layer.colorspace = cs;
        CGColorSpaceRelease(cs);
    }
    return layer;
}

- (CAMetalLayer *)metalLayer {
    return (CAMetalLayer *)self.layer;
}

- (BOOL)acceptsFirstResponder {
    return YES;
}

- (BOOL)canBecomeKeyView {
    return YES;
}

- (void)resetCursorRects {
    [super resetCursorRects];
    if (!_owner) return;
    NSCursor *cur = _owner->active_cursor;
    if (!cur) return;
    uint32_t gw = (uint32_t)atomic_load_explicit(&_owner->guest_width, memory_order_relaxed);
    uint32_t gh = (uint32_t)atomic_load_explicit(&_owner->guest_height, memory_order_relaxed);
    NSRect fit = compute_fit_rect(self.bounds.size, gw, gh);
    if (fit.size.width > 0.0 && fit.size.height > 0.0) {
        [self addCursorRect:fit cursor:cur];
    }
}

- (void)updateTrackingAreas {
    [super updateTrackingAreas];
    if (_trackingArea) {
        [self removeTrackingArea:_trackingArea];
        _trackingArea = nil;
    }
    NSTrackingAreaOptions opts = NSTrackingActiveAlways
        | NSTrackingMouseMoved
        | NSTrackingInVisibleRect;
    _trackingArea = [[NSTrackingArea alloc] initWithRect:self.bounds
                                                 options:opts
                                                   owner:self
                                                userInfo:nil];
    [self addTrackingArea:_trackingArea];
}

- (void)syncDrawableSize {
    CAMetalLayer *ml = [self metalLayer];
    if (!ml) return;
    CGFloat scale = self.window ? self.window.backingScaleFactor : 2.0;
    if (scale <= 0.0) scale = 1.0;
    ml.contentsScale = scale;
    NSSize sz = self.bounds.size;
    CGSize px = CGSizeMake(fmax(1.0, round(sz.width * scale)), fmax(1.0, round(sz.height * scale)));
    if (!CGSizeEqualToSize(ml.drawableSize, px)) {
        ml.drawableSize = px;
    }
}

- (void)setFrameSize:(NSSize)newSize {
    [super setFrameSize:newSize];
    [self syncDrawableSize];
    if (_owner) {
        refresh_active_cursor_on_main(_owner);
        wake_render_thread_dirty(_owner);
    }
}

- (void)viewDidChangeBackingProperties {
    [super viewDidChangeBackingProperties];
    [self syncDrawableSize];
    if (_owner) {
        refresh_active_cursor_on_main(_owner);
        wake_render_thread_dirty(_owner);
    }
}

- (void)mapPoint:(NSPoint)pt toNormX:(int32_t *)outX normY:(int32_t *)outY {
    uint32_t gw = _owner ? (uint32_t)atomic_load_explicit(&_owner->guest_width, memory_order_relaxed) : 1280;
    uint32_t gh = _owner ? (uint32_t)atomic_load_explicit(&_owner->guest_height, memory_order_relaxed) : 800;
    if (gw == 0) gw = 1280;
    if (gh == 0) gh = 800;
    NSRect fit = compute_fit_rect(self.bounds.size, gw, gh);
    double nx = (fit.size.width > 0.0) ? ((pt.x - fit.origin.x) / fit.size.width) : 0.0;
    /* AppKit Y is bottom-up; macOS guest desktop Y is top-down. */
    double ny = (fit.size.height > 0.0) ? (1.0 - ((pt.y - fit.origin.y) / fit.size.height)) : 0.0;
    if (nx < 0.0) nx = 0.0;
    if (nx > 1.0) nx = 1.0;
    if (ny < 0.0) ny = 0.0;
    if (ny > 1.0) ny = 1.0;
    *outX = (int32_t)llround(nx * 32767.0);
    *outY = (int32_t)llround(ny * 32767.0);
}

- (void)handlePointerMove:(NSEvent *)event {
    if (!_owner) return;
    NSPoint pt = [self convertPoint:event.locationInWindow fromView:nil];
    int32_t nx = 0, ny = 0;
    [self mapPoint:pt toNormX:&nx normY:&ny];
    _owner->last_norm_x = nx;
    _owner->last_norm_y = ny;
    NaiWindowInputEvent ev = { .kind = NAI_INPUT_MOUSE_MOVE, .a = nx, .b = ny, .c = 0, .d = 0 };
    emit_input(_owner, ev);
}

- (void)handlePointerButton:(NSEvent *)event button:(int32_t)btn pressed:(int32_t)pressed {
    if (!_owner) return;
    if (pressed) {
        [self.window makeFirstResponder:self];
    }
    NSPoint pt = [self convertPoint:event.locationInWindow fromView:nil];
    int32_t nx = 0, ny = 0;
    [self mapPoint:pt toNormX:&nx normY:&ny];
    emit_button_tracked(_owner, btn, pressed, nx, ny);
}

- (void)mouseMoved:(NSEvent *)event { [self handlePointerMove:event]; }
- (void)mouseDragged:(NSEvent *)event { [self handlePointerMove:event]; }
- (void)rightMouseDragged:(NSEvent *)event { [self handlePointerMove:event]; }
- (void)otherMouseDragged:(NSEvent *)event { [self handlePointerMove:event]; }

- (void)mouseDown:(NSEvent *)event { [self handlePointerButton:event button:0 pressed:1]; }
- (void)mouseUp:(NSEvent *)event { [self handlePointerButton:event button:0 pressed:0]; }
- (void)rightMouseDown:(NSEvent *)event { [self handlePointerButton:event button:1 pressed:1]; }
- (void)rightMouseUp:(NSEvent *)event { [self handlePointerButton:event button:1 pressed:0]; }
- (void)otherMouseDown:(NSEvent *)event {
    int32_t btn = (event.buttonNumber == 2) ? 2 : (event.buttonNumber == 3 ? 3 : 4);
    [self handlePointerButton:event button:btn pressed:1];
}
- (void)otherMouseUp:(NSEvent *)event {
    int32_t btn = (event.buttonNumber == 2) ? 2 : (event.buttonNumber == 3 ? 3 : 4);
    [self handlePointerButton:event button:btn pressed:0];
}

static int32_t map_ns_phase_to_iohid(NSEventPhase phase) {
    if (phase & NSEventPhaseBegan)      return 0x01; /* kIOHIDEventPhaseBegan */
    if (phase & NSEventPhaseChanged)    return 0x02; /* kIOHIDEventPhaseChanged */
    if (phase & NSEventPhaseStationary) return 0x02; /* treat stationary as changed */
    if (phase & NSEventPhaseEnded)      return 0x04; /* kIOHIDEventPhaseEnded */
    if (phase & NSEventPhaseCancelled)  return 0x08; /* kIOHIDEventPhaseCancelled */
    if (phase & NSEventPhaseMayBegin)   return 0x80; /* kIOHIDEventPhaseMayBegin */
    return 0x00;
}

static int32_t map_ns_momentum_to_iohid(NSEventPhase momentum) {
    if (momentum & NSEventPhaseBegan)      return 0x02; /* kIOHIDEventScrollMomentumStart */
    if (momentum & NSEventPhaseChanged)    return 0x01; /* kIOHIDEventScrollMomentumContinue */
    if (momentum & NSEventPhaseStationary) return 0x01;
    if (momentum & NSEventPhaseEnded)      return 0x04; /* kIOHIDEventScrollMomentumEnd */
    if (momentum & NSEventPhaseCancelled)  return 0x04;
    return 0x00;
}

- (void)scrollWheel:(NSEvent *)event {
    if (!_owner) return;
    int32_t phase = map_ns_phase_to_iohid(event.phase);
    int32_t momentum = map_ns_momentum_to_iohid(event.momentumPhase);
    if (event.hasPreciseScrollingDeltas || phase != 0 || momentum != 0) {
        double sign = event.isDirectionInvertedFromDevice ? -1.0 : 1.0;
        double dx_px = (double)event.scrollingDeltaX * sign;
        double dy_px = (double)event.scrollingDeltaY * sign;
        double dx_lines = (double)event.deltaX * sign;
        double dy_lines = (double)event.deltaY * sign;
        if (dx_lines == 0.0 && dx_px != 0.0) dx_lines = dx_px / 10.0;
        if (dy_lines == 0.0 && dy_px != 0.0) dy_lines = dy_px / 10.0;
        NaiWindowInputEvent ev = {
            .kind = NAI_INPUT_SCROLL_PRECISE,
            .a = phase,
            .b = momentum,
            .c = 0,
            .d = 0,
            .f0 = dx_lines,
            .f1 = dy_lines,
            .f2 = dx_px,
            .f3 = dy_px,
        };
        emit_input(_owner, ev);
        return;
    }

    int32_t dx = (int32_t)llround(event.scrollingDeltaX);
    int32_t dy = (int32_t)llround(event.scrollingDeltaY);
    if (dx != 0 || dy != 0) {
        NaiWindowInputEvent ev = { .kind = NAI_INPUT_MOUSE_SCROLL, .a = dx, .b = dy, .c = 0, .d = 0 };
        emit_input(_owner, ev);
    }
}

- (void)magnifyWithEvent:(NSEvent *)event {
    if (!_owner) return;
    NaiWindowInputEvent ev = {
        .kind = NAI_INPUT_MAGNIFY,
        .a = map_ns_phase_to_iohid(event.phase),
        .b = 0,
        .c = 0,
        .d = 0,
        .f0 = (double)event.magnification,
    };
    emit_input(_owner, ev);
}

- (void)rotateWithEvent:(NSEvent *)event {
    if (!_owner) return;
    NaiWindowInputEvent ev = {
        .kind = NAI_INPUT_ROTATE,
        .a = map_ns_phase_to_iohid(event.phase),
        .b = 0,
        .c = 0,
        .d = 0,
        .f0 = (double)event.rotation,
    };
    emit_input(_owner, ev);
}

- (void)smartMagnifyWithEvent:(__unused NSEvent *)event {
    if (!_owner) return;
    NaiWindowInputEvent ev = { .kind = NAI_INPUT_SMART_MAGNIFY };
    emit_input(_owner, ev);
}

- (void)swipeWithEvent:(NSEvent *)event {
    if (!_owner) return;
    int32_t dir = 0;
    if (event.deltaX > 0.0)      dir = 0x04; /* Left  */
    else if (event.deltaX < 0.0) dir = 0x08; /* Right */
    else if (event.deltaY > 0.0) dir = 0x01; /* Up    */
    else if (event.deltaY < 0.0) dir = 0x02; /* Down  */
    if (dir == 0) return;
    int32_t phase = map_ns_phase_to_iohid(event.phase);
    if (phase == 0) phase = 0x01; /* Began */
    NaiWindowInputEvent ev = {
        .kind = NAI_INPUT_SWIPE,
        .a = 1, /* NavigationSwipe */
        .b = dir,
        .c = phase,
        .d = 0,
        .f0 = 1.0,
    };
    emit_input(_owner, ev);
}

- (BOOL)performKeyEquivalent:(NSEvent *)event {
    /*
     * Host escape chord: Ctrl+Option+Q closes the viewer window cleanly.
     * Release any held modifiers/keys first so Ctrl+Option do not stick in guest.
     */
    NSEventModifierFlags mods = event.modifierFlags & NSEventModifierFlagDeviceIndependentFlagsMask;
    if ((mods & (NSEventModifierFlagControl | NSEventModifierFlagOption)) ==
        (NSEventModifierFlagControl | NSEventModifierFlagOption) &&
        event.keyCode == 0x0c /* Q */) {
        if (_owner) {
            release_all_held_inputs(_owner);
        }
        [self.window performClose:nil];
        return YES;
    }
    if (_owner && !event.isARepeat) {
        emit_key_tracked(_owner, event.keyCode, 1);
    }
    return YES;
}

- (void)keyDown:(NSEvent *)event {
    if (!_owner) return;
    if (event.isARepeat) return;
    emit_key_tracked(_owner, event.keyCode, 1);
}

- (void)keyUp:(NSEvent *)event {
    if (!_owner) return;
    emit_key_tracked(_owner, event.keyCode, 0);
}

- (void)flagsChanged:(NSEvent *)event {
    if (!_owner) return;
    uint16_t vk = event.keyCode;
    NSEventModifierFlags flags = event.modifierFlags;
    int32_t pressed = 0;
    switch (vk) {
        case 0x38: /* LShift */
        case 0x3c: /* RShift */
            pressed = (flags & NSEventModifierFlagShift) ? 1 : 0;
            break;
        case 0x3b: /* LCtrl */
        case 0x3e: /* RCtrl */
            pressed = (flags & NSEventModifierFlagControl) ? 1 : 0;
            break;
        case 0x3a: /* LOption */
        case 0x3d: /* ROption */
            pressed = (flags & NSEventModifierFlagOption) ? 1 : 0;
            break;
        case 0x37: /* LCommand */
        case 0x36: /* RCommand */
            pressed = (flags & NSEventModifierFlagCommand) ? 1 : 0;
            break;
        case 0x39: /* CapsLock */
            pressed = (flags & NSEventModifierFlagCapsLock) ? 1 : 0;
            break;
        default:
            return;
    }
    emit_key_tracked(_owner, vk, pressed);
}

@end

static void refresh_active_cursor_on_main(NaiMetalWindow *w) {
    if (!w || !w->window || !w->view || atomic_load_explicit(&w->closed, memory_order_acquire)) return;

    NSCursor *chosen = nil;
    if (!w->cursor_has_glyph) {
        chosen = nil;
    } else if (!w->cursor_visible) {
        chosen = get_invisible_cursor(w);
    } else if (w->cursor_rgba && w->cursor_w > 0 && w->cursor_h > 0) {
        uint32_t gw = (uint32_t)atomic_load_explicit(&w->guest_width, memory_order_relaxed);
        uint32_t gh = (uint32_t)atomic_load_explicit(&w->guest_height, memory_order_relaxed);
        if (gw == 0) gw = 1280;
        if (gh == 0) gh = 800;
        NSRect fit = compute_fit_rect(w->view.bounds.size, gw, gh);
        double raw_ppp = (fit.size.width > 0.0) ? (fit.size.width / (double)gw) : 1.0;
        if (raw_ppp < 0.25) raw_ppp = 0.25;
        if (raw_ppp > 4.0)  raw_ppp = 4.0;
        /* Quantize points-per-pixel to 1/64 to maximize LRU cache hits. */
        double q_ppp = round(raw_ppp * 64.0) / 64.0;

        w->cursor_lru_clock += 1;
        int lru_idx = 0;
        uint64_t lru_min = UINT64_MAX;
        for (int i = 0; i < NAI_CURSOR_CACHE_CAP; i++) {
            NaiCursorCacheEntry *e = &w->cursor_cache[i];
            if (e->cursor && e->hash == w->cursor_hash && e->ppp == q_ppp) {
                e->last_used = w->cursor_lru_clock;
                chosen = e->cursor;
                break;
            }
            if (!e->cursor) {
                lru_idx = i;
                lru_min = 0;
            } else if (e->last_used < lru_min) {
                lru_min = e->last_used;
                lru_idx = i;
            }
        }
        if (!chosen) {
            chosen = build_nscursor_from_rgba(
                (const uint8_t *)w->cursor_rgba.bytes,
                w->cursor_rgba.length,
                w->cursor_w,
                w->cursor_h,
                w->cursor_hot_x,
                w->cursor_hot_y,
                w->cursor_non_premultiplied,
                q_ppp
            );
            if (chosen) {
                w->cursor_cache[lru_idx].hash = w->cursor_hash;
                w->cursor_cache[lru_idx].ppp = q_ppp;
                w->cursor_cache[lru_idx].last_used = w->cursor_lru_clock;
                w->cursor_cache[lru_idx].cursor = chosen;
            }
        }
    }

    if (w->active_cursor != chosen) {
        w->active_cursor = chosen;
        [w->window invalidateCursorRectsForView:w->view];
    }
}

static void emit_resize_if_needed(NaiMetalWindow *w) {
    if (!w || !w->view || atomic_load_explicit(&w->closed, memory_order_acquire)) return;
    NSSize sz = w->view.bounds.size;
    uint32_t scale = (uint32_t)atomic_load_explicit(&w->guest_scale, memory_order_relaxed);
    if (scale < 1) scale = 1;
    if (scale > 3) scale = 3;
    int32_t min_logical_w = (scale >= 3) ? 108 : 640;
    int32_t min_logical_h = (scale >= 3) ? 108 : 400;
    int32_t max_logical_w = (scale >= 3) ? 1706 : ((scale == 2) ? 2560 : 3840);
    int32_t max_logical_h = (scale >= 3) ? 1365 : ((scale == 2) ? 1600 : 2400);
    int32_t tw = (int32_t)llround(sz.width);
    int32_t th = (int32_t)llround(sz.height);
    if (tw < min_logical_w) tw = min_logical_w;
    if (tw > max_logical_w) tw = max_logical_w;
    if (th < min_logical_h) th = min_logical_h;
    if (th > max_logical_h) th = max_logical_h;
    if (scale < 3) {
        tw &= ~1;
        th &= ~1;
    }
    uint32_t expected_phys_w = (scale == 2) ? (((uint32_t)tw * 2u) & ~15u) : (((uint32_t)tw * scale) & ~1u);
    uint32_t expected_phys_h = ((uint32_t)th * scale) & ~1u;
    uint32_t cur_w = (uint32_t)atomic_load_explicit(&w->guest_width, memory_order_relaxed);
    uint32_t cur_h = (uint32_t)atomic_load_explicit(&w->guest_height, memory_order_relaxed);
    if (expected_phys_w == cur_w && expected_phys_h == cur_h) return;
    NaiWindowInputEvent ev = {
        .kind = NAI_INPUT_DISPLAY_RESIZE,
        .a = tw,
        .b = th,
    };
    emit_input(w, ev);
}

@interface NaiWindowDelegate : NSObject <NSWindowDelegate> {
@public
    NaiMetalWindow *_owner;
}
@end

@implementation NaiWindowDelegate

- (void)windowDidResignKey:(__unused NSNotification *)notification {
    if (_owner) {
        release_all_held_inputs(_owner);
    }
}

- (void)windowDidChangeOcclusionState:(NSNotification *)notification {
    if (!_owner) return;
    NSWindow *win = (NSWindow *)notification.object;
    bool vis = ((win.occlusionState & NSWindowOcclusionStateVisible) != 0) && !win.isMiniaturized;
    pthread_mutex_lock(&_owner->render_mutex);
    bool was_vis = _owner->window_visible;
    _owner->window_visible = vis;
    if (vis && !was_vis) {
        _owner->render_dirty = true;
        pthread_cond_signal(&_owner->render_cond);
    }
    pthread_mutex_unlock(&_owner->render_mutex);
}

- (void)windowDidMiniaturize:(__unused NSNotification *)notification {
    if (!_owner) return;
    release_all_held_inputs(_owner);
    pthread_mutex_lock(&_owner->render_mutex);
    _owner->window_visible = false;
    pthread_mutex_unlock(&_owner->render_mutex);
}

- (void)windowDidDeminiaturize:(__unused NSNotification *)notification {
    if (!_owner) return;
    pthread_mutex_lock(&_owner->render_mutex);
    _owner->window_visible = true;
    _owner->render_dirty = true;
    pthread_cond_signal(&_owner->render_cond);
    pthread_mutex_unlock(&_owner->render_mutex);
}

- (void)windowDidEndLiveResize:(__unused NSNotification *)notification {
    if (_owner) {
        emit_resize_if_needed(_owner);
    }
}

- (void)windowDidEnterFullScreen:(__unused NSNotification *)notification {
    if (_owner) {
        emit_resize_if_needed(_owner);
    }
}

- (void)windowDidExitFullScreen:(__unused NSNotification *)notification {
    if (_owner) {
        emit_resize_if_needed(_owner);
    }
}

- (void)windowWillClose:(__unused NSNotification *)notification {
    if (_owner) {
        release_all_held_inputs(_owner);
        atomic_store_explicit(&_owner->closed, true, memory_order_release);
        pthread_mutex_lock(&_owner->render_mutex);
        _owner->window_visible = false;
        pthread_cond_broadcast(&_owner->render_cond);
        pthread_mutex_unlock(&_owner->render_mutex);
    }
    [NSApp stop:nil];
    NSEvent *wakeup = [NSEvent otherEventWithType:NSEventTypeApplicationDefined
                                         location:NSZeroPoint
                                    modifierFlags:0
                                        timestamp:0
                                     windowNumber:0
                                          context:nil
                                          subtype:0
                                            data1:0
                                            data2:0];
    [NSApp postEvent:wakeup atStart:YES];
}

@end

NaiMetalWindow *nai_metal_window_create(
    const NaiMetalWindowConfig *cfg,
    char                       *err_buf,
    size_t                      err_buf_len
) {
    @autoreleasepool {
        if (!cfg) {
            win_write_err(err_buf, err_buf_len, @"null NaiMetalWindowConfig");
            return NULL;
        }
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];

        id<MTLDevice> mtl = MTLCreateSystemDefaultDevice();
        if (!mtl) {
            win_write_err(err_buf, err_buf_len, @"MTLCreateSystemDefaultDevice returned nil");
            return NULL;
        }
        id<MTLCommandQueue> cq = [mtl newCommandQueue];
        if (!cq) {
            win_write_err(err_buf, err_buf_len, @"newCommandQueue returned nil");
            return NULL;
        }

        NSError *err = nil;
        NSString *src = [NSString stringWithUTF8String:kNaiBlitShaderMSL];
        id<MTLLibrary> lib = [mtl newLibraryWithSource:src options:nil error:&err];
        if (!lib) {
            win_write_err(err_buf, err_buf_len,
                [NSString stringWithFormat:@"Metal shader compile failed: %@", err]);
            return NULL;
        }
        id<MTLFunction> vs = [lib newFunctionWithName:@"nai_blit_vs"];
        id<MTLFunction> fs = [lib newFunctionWithName:@"nai_blit_fs"];
        MTLRenderPipelineDescriptor *pd = [[MTLRenderPipelineDescriptor alloc] init];
        pd.vertexFunction = vs;
        pd.fragmentFunction = fs;
        pd.colorAttachments[0].pixelFormat = MTLPixelFormatBGRA8Unorm;
        id<MTLRenderPipelineState> pipe = [mtl newRenderPipelineStateWithDescriptor:pd error:&err];
        if (!pipe) {
            win_write_err(err_buf, err_buf_len,
                [NSString stringWithFormat:@"Metal pipeline creation failed: %@", err]);
            return NULL;
        }

        NaiMetalWindow *w = (NaiMetalWindow *)calloc(1, sizeof(NaiMetalWindow));
        if (!w) {
            win_write_err(err_buf, err_buf_len, @"out of memory");
            return NULL;
        }
        w->mtl_device = mtl;
        w->cmd_queue = cq;
        w->pipeline = pipe;
        pthread_mutex_init(&w->render_mutex, NULL);
        pthread_cond_init(&w->render_cond, NULL);
        w->window_visible = true;
        w->cursor_visible = true;
        atomic_init(&w->closed, false);
        w->input_cb = cfg->input_cb;
        w->input_ctx = cfg->input_ctx;

        uint32_t iw = cfg->initial_width ? cfg->initial_width : 1280;
        uint32_t ih = cfg->initial_height ? cfg->initial_height : 800;
        uint32_t scale = cfg->initial_scale_factor ? (cfg->initial_scale_factor > 3 ? 3 : cfg->initial_scale_factor) : 1;
        atomic_init(&w->guest_width, iw);
        atomic_init(&w->guest_height, ih);
        atomic_init(&w->guest_scale, scale);

        /* Fit neatly inside the visible main screen in logical points while preserving aspect ratio. */
        NSScreen *screen = [NSScreen mainScreen];
        CGFloat maxW = screen ? screen.visibleFrame.size.width * 0.9 : 1440.0;
        CGFloat maxH = screen ? screen.visibleFrame.size.height * 0.9 : 900.0;
        CGFloat winW = (CGFloat)iw / (CGFloat)scale;
        CGFloat winH = (CGFloat)ih / (CGFloat)scale;
        if (winW > maxW || winH > maxH) {
            CGFloat s = fmin(maxW / winW, maxH / winH);
            winW = floor(winW * s);
            winH = floor(winH * s);
        }

        NSRect rect = NSMakeRect(0, 0, winW, winH);
        NSWindowStyleMask style = NSWindowStyleMaskTitled
            | NSWindowStyleMaskClosable
            | NSWindowStyleMaskMiniaturizable
            | NSWindowStyleMaskResizable;
        NSWindow *win = [[NSWindow alloc] initWithContentRect:rect
                                                    styleMask:style
                                                      backing:NSBackingStoreBuffered
                                                        defer:NO];
        NSString *title = cfg->title_utf8
            ? [NSString stringWithUTF8String:cfg->title_utf8]
            : @"nai — macOS VM";
        win.title = title;
        win.releasedWhenClosed = NO;
        win.backgroundColor = [NSColor blackColor];
        win.acceptsMouseMovedEvents = YES;

        NaiMetalView *view = [[NaiMetalView alloc] initWithFrame:rect owner:w];
        CAMetalLayer *ml = [view metalLayer];
        ml.device = mtl;
        win.contentView = view;
        [win makeFirstResponder:view];

        NaiWindowDelegate *del = [[NaiWindowDelegate alloc] init];
        del->_owner = w;
        win.delegate = del;

        [win center];
        [win makeKeyAndOrderFront:nil];
        [NSApp activateIgnoringOtherApps:YES];
        [view syncDrawableSize];

        w->window = win;
        w->view = view;
        w->delegate = del;
        w->metal_layer = ml;

        /* Full-window boot serial console (Plan A: fixed top status bar + scrollable full log).
         * Auto-dismissed on the first non-black guest IOSurface frame. */
        NSColor *bgDark = [NSColor colorWithRed:0.043 green:0.047 blue:0.055 alpha:1.0];
        NSColor *barDark = [NSColor colorWithRed:0.078 green:0.082 blue:0.098 alpha:1.0];

        NSView *overlay = [[NSView alloc] initWithFrame:view.bounds];
        overlay.translatesAutoresizingMaskIntoConstraints = NO;
        overlay.wantsLayer = YES;
        overlay.layer.backgroundColor = [bgDark CGColor];
        overlay.appearance = [NSAppearance appearanceNamed:NSAppearanceNameDarkAqua];

        NSView *header = [[NSView alloc] initWithFrame:NSZeroRect];
        header.translatesAutoresizingMaskIntoConstraints = NO;
        header.wantsLayer = YES;
        header.layer.backgroundColor = [barDark CGColor];

        NSView *divider = [[NSView alloc] initWithFrame:NSZeroRect];
        divider.translatesAutoresizingMaskIntoConstraints = NO;
        divider.wantsLayer = YES;
        divider.layer.backgroundColor = [[NSColor colorWithWhite:1.0 alpha:0.10] CGColor];

        NSProgressIndicator *spinner = [[NSProgressIndicator alloc] initWithFrame:NSZeroRect];
        spinner.translatesAutoresizingMaskIntoConstraints = NO;
        spinner.style = NSProgressIndicatorStyleSpinning;
        spinner.controlSize = NSControlSizeSmall;
        spinner.indeterminate = YES;
        [spinner startAnimation:nil];

        NSTextField *headline = [NSTextField labelWithString:@"Starting macOS…"];
        headline.translatesAutoresizingMaskIntoConstraints = NO;
        headline.font = [NSFont systemFontOfSize:13.0 weight:NSFontWeightSemibold];
        headline.textColor = [NSColor whiteColor];
        headline.lineBreakMode = NSLineBreakByTruncatingTail;

        NSTextField *detail = [NSTextField labelWithString:@"Elapsed 0s"];
        detail.translatesAutoresizingMaskIntoConstraints = NO;
        detail.font = [NSFont monospacedSystemFontOfSize:11.5 weight:NSFontWeightRegular];
        detail.textColor = [NSColor colorWithRed:0.65 green:0.78 blue:0.95 alpha:1.0];
        detail.alignment = NSTextAlignmentRight;
        detail.lineBreakMode = NSLineBreakByTruncatingTail;
        [detail setContentCompressionResistancePriority:NSLayoutPriorityRequired
                                         forOrientation:NSLayoutConstraintOrientationHorizontal];

        [header addSubview:spinner];
        [header addSubview:headline];
        [header addSubview:detail];

        NSScrollView *scroll = [[NSScrollView alloc] initWithFrame:NSZeroRect];
        scroll.translatesAutoresizingMaskIntoConstraints = NO;
        scroll.borderType = NSNoBorder;
        scroll.hasVerticalScroller = YES;
        scroll.hasHorizontalScroller = NO;
        scroll.autohidesScrollers = YES;
        scroll.drawsBackground = YES;
        scroll.backgroundColor = bgDark;
        scroll.scrollerStyle = NSScrollerStyleOverlay;

        NSTextView *tv = [[NSTextView alloc] initWithFrame:NSMakeRect(0, 0, rect.size.width, rect.size.height)];
        tv.minSize = NSMakeSize(0.0, 0.0);
        tv.maxSize = NSMakeSize(FLT_MAX, FLT_MAX);
        tv.verticallyResizable = YES;
        tv.horizontallyResizable = NO;
        tv.autoresizingMask = NSViewWidthSizable;
        tv.textContainer.containerSize = NSMakeSize(rect.size.width, FLT_MAX);
        tv.textContainer.widthTracksTextView = YES;
        tv.editable = NO;
        tv.selectable = YES;
        tv.richText = YES;
        tv.drawsBackground = YES;
        tv.backgroundColor = bgDark;
        tv.textContainerInset = NSMakeSize(16.0, 12.0);
        tv.automaticQuoteSubstitutionEnabled = NO;
        tv.automaticDashSubstitutionEnabled = NO;
        tv.automaticTextReplacementEnabled = NO;
        scroll.documentView = tv;

        [overlay addSubview:header];
        [overlay addSubview:divider];
        [overlay addSubview:scroll];
        [view addSubview:overlay];

        [NSLayoutConstraint activateConstraints:@[
            [overlay.leadingAnchor constraintEqualToAnchor:view.leadingAnchor],
            [overlay.trailingAnchor constraintEqualToAnchor:view.trailingAnchor],
            [overlay.topAnchor constraintEqualToAnchor:view.topAnchor],
            [overlay.bottomAnchor constraintEqualToAnchor:view.bottomAnchor],

            [header.leadingAnchor constraintEqualToAnchor:overlay.leadingAnchor],
            [header.trailingAnchor constraintEqualToAnchor:overlay.trailingAnchor],
            [header.topAnchor constraintEqualToAnchor:overlay.topAnchor],
            [header.heightAnchor constraintEqualToConstant:40.0],

            [spinner.leadingAnchor constraintEqualToAnchor:header.leadingAnchor constant:16.0],
            [spinner.centerYAnchor constraintEqualToAnchor:header.centerYAnchor],

            [headline.leadingAnchor constraintEqualToAnchor:spinner.trailingAnchor constant:10.0],
            [headline.centerYAnchor constraintEqualToAnchor:header.centerYAnchor],
            [headline.trailingAnchor constraintLessThanOrEqualToAnchor:detail.leadingAnchor constant:-16.0],

            [detail.trailingAnchor constraintEqualToAnchor:header.trailingAnchor constant:-16.0],
            [detail.centerYAnchor constraintEqualToAnchor:header.centerYAnchor],

            [divider.leadingAnchor constraintEqualToAnchor:overlay.leadingAnchor],
            [divider.trailingAnchor constraintEqualToAnchor:overlay.trailingAnchor],
            [divider.topAnchor constraintEqualToAnchor:header.bottomAnchor],
            [divider.heightAnchor constraintEqualToConstant:1.0],

            [scroll.leadingAnchor constraintEqualToAnchor:overlay.leadingAnchor],
            [scroll.trailingAnchor constraintEqualToAnchor:overlay.trailingAnchor],
            [scroll.topAnchor constraintEqualToAnchor:divider.bottomAnchor],
            [scroll.bottomAnchor constraintEqualToAnchor:overlay.bottomAnchor],
        ]];

        w->boot_overlay = overlay;
        w->boot_spinner = spinner;
        w->boot_headline = headline;
        w->boot_detail = detail;
        w->boot_scroll = scroll;
        w->boot_text = tv;
        w->boot_font_regular = [NSFont monospacedSystemFontOfSize:11.5 weight:NSFontWeightRegular];
        w->boot_font_bold = [NSFont monospacedSystemFontOfSize:11.5 weight:NSFontWeightSemibold];
        atomic_store_explicit(&w->boot_overlay_dismissed, false, memory_order_release);

        if (pthread_create(&w->render_thread, NULL, render_thread_main, w) == 0) {
            w->render_thread_started = true;
        }
        return w;
    }
}

static void dismiss_boot_overlay_on_main(NaiMetalWindow *w) {
    if (!w) return;
    if (w->boot_spinner) {
        [w->boot_spinner stopAnimation:nil];
    }
    if (w->boot_overlay) {
        [w->boot_overlay removeFromSuperview];
        w->boot_overlay = nil;
    }
    w->boot_spinner = nil;
    w->boot_headline = nil;
    w->boot_detail = nil;
    w->boot_scroll = nil;
    w->boot_text = nil;
    w->boot_font_regular = nil;
    w->boot_font_bold = nil;
    if (w->window && w->view) {
        [w->window makeFirstResponder:w->view];
    }
}

void nai_metal_window_update_frame(
    NaiMetalWindow            *w,
    const NaiDisplayFrameInfo *info
) {
    if (!w || !info || atomic_load_explicit(&w->closed, memory_order_acquire)) return;

    if (info->scale_factor >= 1) {
        atomic_store_explicit(&w->guest_scale, info->scale_factor, memory_order_relaxed);
    }

    pthread_mutex_lock(&w->render_mutex);
    w->pending_info = *info;
    w->has_pending = true;
    w->render_dirty = true;
    pthread_cond_signal(&w->render_cond);
    pthread_mutex_unlock(&w->render_mutex);
}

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
) {
    if (!w || atomic_load_explicit(&w->closed, memory_order_acquire)) return;
    NSData *rgba_copy = (has_glyph && rgba_data && rgba_len > 0)
        ? [NSData dataWithBytes:rgba_data length:rgba_len]
        : nil;

    dispatch_async(dispatch_get_main_queue(), ^{
        if (atomic_load_explicit(&w->closed, memory_order_acquire)) return;
        w->cursor_visible = visible;
        if (has_glyph && rgba_copy && width > 0 && height > 0) {
            w->cursor_has_glyph = true;
            w->cursor_non_premultiplied = non_premultiplied;
            w->cursor_w = width;
            w->cursor_h = height;
            w->cursor_hot_x = hot_x;
            w->cursor_hot_y = hot_y;
            w->cursor_hash = glyph_hash;
            w->cursor_rgba = rgba_copy;
        }
        refresh_active_cursor_on_main(w);
    });
}

void nai_metal_window_set_title(NaiMetalWindow *w, const char *title_utf8) {
    if (!w || !title_utf8 || atomic_load_explicit(&w->closed, memory_order_acquire)) return;
    NSString *title = [NSString stringWithUTF8String:title_utf8];
    if (!title) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!atomic_load_explicit(&w->closed, memory_order_acquire) && w->window) {
            w->window.title = title;
        }
    });
}

void nai_metal_window_set_boot_status(
    NaiMetalWindow *w,
    const char     *headline_utf8,
    const char     *detail_utf8
) {
    if (!w || atomic_load_explicit(&w->closed, memory_order_acquire)) return;
    if (!headline_utf8) {
        atomic_store_explicit(&w->boot_overlay_dismissed, true, memory_order_release);
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!atomic_load_explicit(&w->closed, memory_order_acquire)) {
                dismiss_boot_overlay_on_main(w);
            }
        });
        return;
    }
    if (atomic_load_explicit(&w->boot_overlay_dismissed, memory_order_acquire)) return;
    NSString *headline = [NSString stringWithUTF8String:headline_utf8];
    NSString *detail = detail_utf8 ? [NSString stringWithUTF8String:detail_utf8] : @"";
    if (!headline) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        if (atomic_load_explicit(&w->closed, memory_order_acquire)
            || atomic_load_explicit(&w->boot_overlay_dismissed, memory_order_acquire)) {
            return;
        }
        if (w->boot_headline) {
            w->boot_headline.stringValue = headline;
        }
        if (w->boot_detail && detail) {
            w->boot_detail.stringValue = detail;
        }
    });
}

bool nai_metal_window_is_boot_overlay_dismissed(NaiMetalWindow *w) {
    if (!w) return true;
    return atomic_load_explicit(&w->boot_overlay_dismissed, memory_order_acquire);
}

void nai_metal_window_append_boot_log(
    NaiMetalWindow *w,
    const char     *text_utf8,
    uint32_t        color_rgb,
    bool            bold
) {
    if (!w || !text_utf8 || atomic_load_explicit(&w->closed, memory_order_acquire)) return;
    if (atomic_load_explicit(&w->boot_overlay_dismissed, memory_order_acquire)) return;
    NSString *chunk = [NSString stringWithUTF8String:text_utf8];
    if (!chunk || chunk.length == 0) return;

    dispatch_async(dispatch_get_main_queue(), ^{
        if (atomic_load_explicit(&w->closed, memory_order_acquire)
            || atomic_load_explicit(&w->boot_overlay_dismissed, memory_order_acquire)
            || !w->boot_text || !w->boot_scroll) {
            return;
        }
        NSTextView *tv = w->boot_text;
        NSScrollView *scroll = w->boot_scroll;
        NSRect vis = [scroll.contentView documentVisibleRect];
        CGFloat docH = NSHeight(tv.bounds);
        BOOL atBottom = (docH <= NSHeight(vis) + 36.0) || (NSMaxY(vis) >= docH - 36.0);

        NSColor *fg = nil;
        if (color_rgb != 0) {
            CGFloat r = ((color_rgb >> 16) & 0xff) / 255.0;
            CGFloat g = ((color_rgb >> 8) & 0xff) / 255.0;
            CGFloat b = (color_rgb & 0xff) / 255.0;
            fg = [NSColor colorWithRed:r green:g blue:b alpha:1.0];
        } else {
            fg = [NSColor colorWithRed:0.78 green:0.80 blue:0.83 alpha:1.0];
        }
        NSFont *font = (bold && w->boot_font_bold) ? w->boot_font_bold : w->boot_font_regular;
        NSDictionary *attrs = @{
            NSFontAttributeName: font ?: [NSFont monospacedSystemFontOfSize:11.5 weight:NSFontWeightRegular],
            NSForegroundColorAttributeName: fg,
        };
        NSAttributedString *as = [[NSAttributedString alloc] initWithString:chunk attributes:attrs];
        NSTextStorage *ts = tv.textStorage;
        [ts beginEditing];
        [ts appendAttributedString:as];
        [ts endEditing];

        if (atBottom) {
            [tv scrollRangeToVisible:NSMakeRange(ts.length, 0)];
        }
    });
}

void nai_metal_window_close(NaiMetalWindow *w) {
    if (!w) return;
    atomic_store_explicit(&w->closed, true, memory_order_release);
    pthread_mutex_lock(&w->render_mutex);
    w->window_visible = false;
    pthread_cond_broadcast(&w->render_cond);
    pthread_mutex_unlock(&w->render_mutex);

    dispatch_async(dispatch_get_main_queue(), ^{
        if (w->window) {
            [w->window close];
        } else {
            [NSApp stop:nil];
        }
    });
}

void nai_metal_window_run(NaiMetalWindow *w) {
    if (!w) return;
    @autoreleasepool {
        signal(SIGINT, SIG_IGN);
        signal(SIGTERM, SIG_IGN);
        dispatch_source_t sigint_src =
            dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGINT, 0, dispatch_get_main_queue());
        dispatch_source_t sigterm_src =
            dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGTERM, 0, dispatch_get_main_queue());
        dispatch_block_t stop_block = ^{
            nai_metal_window_close(w);
        };
        dispatch_source_set_event_handler(sigint_src, stop_block);
        dispatch_source_set_event_handler(sigterm_src, stop_block);
        dispatch_resume(sigint_src);
        dispatch_resume(sigterm_src);

        [NSApp run];

        dispatch_source_cancel(sigint_src);
        dispatch_source_cancel(sigterm_src);
    }
}

void nai_metal_window_destroy(NaiMetalWindow *w) {
    if (!w) return;
    @autoreleasepool {
        atomic_store_explicit(&w->closed, true, memory_order_release);

        if (w->render_thread_started) {
            pthread_mutex_lock(&w->render_mutex);
            w->stop_render = true;
            pthread_cond_broadcast(&w->render_cond);
            pthread_mutex_unlock(&w->render_mutex);
            pthread_join(w->render_thread, NULL);
            w->render_thread_started = false;
        } else {
            release_mapped_ring(w);
        }

        pthread_cond_destroy(&w->render_cond);
        pthread_mutex_destroy(&w->render_mutex);

        if (w->view) {
            w->view->_owner = NULL;
        }
        if (w->delegate) {
            w->delegate->_owner = NULL;
        }
        if (w->window) {
            w->window.delegate = nil;
            [w->window close];
        }
        for (int i = 0; i < NAI_CURSOR_CACHE_CAP; i++) {
            w->cursor_cache[i].cursor = nil;
        }
        w->invisible_cursor = nil;
        w->active_cursor = nil;
        w->cursor_rgba = nil;
        w->boot_overlay = nil;
        w->boot_spinner = nil;
        w->boot_headline = nil;
        w->boot_detail = nil;
        w->boot_scroll = nil;
        w->boot_text = nil;
        w->boot_font_regular = nil;
        w->boot_font_bold = nil;
        w->metal_layer = nil;
        w->window = nil;
        w->view = nil;
        w->delegate = nil;
        w->pipeline = nil;
        w->cmd_queue = nil;
        w->mtl_device = nil;
        free(w);
    }
}
