#import "metal_window.h"

#import <Cocoa/Cocoa.h>
#import <IOSurface/IOSurface.h>
#import <Metal/Metal.h>
#import <QuartzCore/CAMetalLayer.h>
#import <dispatch/dispatch.h>
#import <os/lock.h>
#import <signal.h>
#import <stdatomic.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>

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

@class NaiMetalView;
@class NaiWindowDelegate;

struct NaiMetalWindow {
    NSWindow          *window;
    NaiMetalView      *view;
    NaiWindowDelegate *delegate;

    id<MTLDevice>              mtl_device;
    id<MTLCommandQueue>        cmd_queue;
    id<MTLRenderPipelineState> pipeline;

    /* Imported zero-copy IOSurfaces + Metal textures (main-thread owned). */
    IOSurfaceRef   ring_surfaces[NAI_PVG_RING_SLOTS];
    id<MTLTexture> ring_textures[NAI_PVG_RING_SLOTS];
    uint64_t       mapped_epoch;
    uint32_t       guest_width;
    uint32_t       guest_height;

    /* Pending frame info pushed from background reader thread. */
    os_unfair_lock      pending_lock;
    NaiDisplayFrameInfo pending_info;
    bool                has_pending;
    atomic_bool         redraw_scheduled;
    atomic_bool         closed;

    /* Live input callback back to Rust. */
    NaiWindowInputCallback input_cb;
    void                  *input_ctx;
    double                 scroll_accum_x;
    double                 scroll_accum_y;
};

static void emit_input(NaiMetalWindow *w, NaiWindowInputEvent ev) {
    if (!w || !w->input_cb || atomic_load_explicit(&w->closed, memory_order_acquire)) return;
    w->input_cb(w->input_ctx, &ev);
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
}

static void ensure_mapped_ring(NaiMetalWindow *w, const NaiDisplayFrameInfo *info) {
    if (!w || !info || info->width == 0 || info->height == 0 || info->epoch == 0) return;
    if (w->mapped_epoch == info->epoch && w->guest_width == info->width && w->guest_height == info->height) {
        return;
    }

    release_mapped_ring(w);

    MTLTextureDescriptor *td = [MTLTextureDescriptor
        texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                     width:info->width
                                    height:info->height
                                 mipmapped:NO];
    td.storageMode = MTLStorageModeShared;
    td.usage = MTLTextureUsageShaderRead;

    bool all_ok = true;
    for (int i = 0; i < NAI_PVG_RING_SLOTS; i++) {
        uint32_t sid = info->surface_ids[i];
        if (sid == 0) {
            all_ok = false;
            continue;
        }
        IOSurfaceRef surf = IOSurfaceLookup(sid);
        if (!surf) {
            all_ok = false;
            continue;
        }
        id<MTLTexture> tex = [w->mtl_device newTextureWithDescriptor:td iosurface:surf plane:0];
        if (!tex) {
            CFRelease(surf);
            all_ok = false;
            continue;
        }
        w->ring_surfaces[i] = surf;
        w->ring_textures[i] = tex;
    }

    w->guest_width = info->width;
    w->guest_height = info->height;
    if (all_ok) {
        w->mapped_epoch = info->epoch;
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

static void render_current_frame(NaiMetalWindow *w);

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
        render_current_frame(_owner);
    }
}

- (void)viewDidChangeBackingProperties {
    [super viewDidChangeBackingProperties];
    [self syncDrawableSize];
    if (_owner) {
        render_current_frame(_owner);
    }
}

- (void)mapPoint:(NSPoint)pt toNormX:(int32_t *)outX normY:(int32_t *)outY {
    uint32_t gw = _owner && _owner->guest_width ? _owner->guest_width : 1280;
    uint32_t gh = _owner && _owner->guest_height ? _owner->guest_height : 800;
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
    NaiWindowInputEvent ev = { .kind = NAI_INPUT_MOUSE_BUTTON, .a = btn, .b = pressed, .c = nx, .d = ny };
    emit_input(_owner, ev);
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
        /*
         * Native macOS trackpad smooth scroll: forward exact line + pixel deltas,
         * gesture phase, and momentum to AppleVirtualPlatformHIDBridge Virtual Trackpad.
         * Undo host Natural Scrolling inversion so guest WindowServer applies its own
         * scroll direction setting cleanly without double-inversion.
         */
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
     * Every other Command/Option chord (Cmd+Space, Cmd+C, Cmd+V, Cmd+Q, Cmd+W)
     * is forwarded directly to the macOS guest!
     */
    NSEventModifierFlags mods = event.modifierFlags & NSEventModifierFlagDeviceIndependentFlagsMask;
    if ((mods & (NSEventModifierFlagControl | NSEventModifierFlagOption)) ==
        (NSEventModifierFlagControl | NSEventModifierFlagOption) &&
        event.keyCode == 0x0c /* Q */) {
        [self.window performClose:nil];
        return YES;
    }
    if (_owner && !event.isARepeat) {
        NaiWindowInputEvent ev = { .kind = NAI_INPUT_KEY, .a = (int32_t)event.keyCode, .b = 1, .c = 0, .d = 0 };
        emit_input(_owner, ev);
    }
    return YES;
}

- (void)keyDown:(NSEvent *)event {
    if (!_owner) return;
    if (event.isARepeat) return;
    NaiWindowInputEvent ev = { .kind = NAI_INPUT_KEY, .a = (int32_t)event.keyCode, .b = 1, .c = 0, .d = 0 };
    emit_input(_owner, ev);
}

- (void)keyUp:(NSEvent *)event {
    if (!_owner) return;
    NaiWindowInputEvent ev = { .kind = NAI_INPUT_KEY, .a = (int32_t)event.keyCode, .b = 0, .c = 0, .d = 0 };
    emit_input(_owner, ev);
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
    NaiWindowInputEvent ev = { .kind = NAI_INPUT_KEY, .a = (int32_t)vk, .b = pressed, .c = 0, .d = 0 };
    emit_input(_owner, ev);
}

@end

@interface NaiWindowDelegate : NSObject <NSWindowDelegate> {
@public
    NaiMetalWindow *_owner;
}
@end

@implementation NaiWindowDelegate

- (void)windowWillClose:(__unused NSNotification *)notification {
    if (_owner) {
        atomic_store_explicit(&_owner->closed, true, memory_order_release);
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

static void render_current_frame(NaiMetalWindow *w) {
    if (!w || atomic_load_explicit(&w->closed, memory_order_acquire)) return;

    NaiDisplayFrameInfo info;
    bool have_info = false;
    os_unfair_lock_lock(&w->pending_lock);
    if (w->has_pending) {
        info = w->pending_info;
        have_info = true;
    }
    os_unfair_lock_unlock(&w->pending_lock);

    if (have_info) {
        ensure_mapped_ring(w, &info);
    }

    uint32_t slot = have_info ? (info.active_slot % NAI_PVG_RING_SLOTS) : 0;
    id<MTLTexture> srcTex = w->ring_textures[slot];
    if (!srcTex) return;

    [w->view syncDrawableSize];
    CAMetalLayer *ml = [w->view metalLayer];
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
        NSRect fit = compute_fit_rect(NSMakeSize(ds.width, ds.height), w->guest_width, w->guest_height);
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
        w->pending_lock = OS_UNFAIR_LOCK_INIT;
        atomic_init(&w->redraw_scheduled, false);
        atomic_init(&w->closed, false);
        w->input_cb = cfg->input_cb;
        w->input_ctx = cfg->input_ctx;

        uint32_t iw = cfg->initial_width ? cfg->initial_width : 1280;
        uint32_t ih = cfg->initial_height ? cfg->initial_height : 800;
        w->guest_width = iw;
        w->guest_height = ih;

        /* Fit neatly inside the visible main screen while preserving aspect ratio. */
        NSScreen *screen = [NSScreen mainScreen];
        CGFloat maxW = screen ? screen.visibleFrame.size.width * 0.9 : 1440.0;
        CGFloat maxH = screen ? screen.visibleFrame.size.height * 0.9 : 900.0;
        CGFloat winW = (CGFloat)iw;
        CGFloat winH = (CGFloat)ih;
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
        win.backgroundColor = [NSColor blackColor];
        win.acceptsMouseMovedEvents = YES;

        NaiMetalView *view = [[NaiMetalView alloc] initWithFrame:rect owner:w];
        [view metalLayer].device = mtl;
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
        return w;
    }
}

void nai_metal_window_update_frame(
    NaiMetalWindow            *w,
    const NaiDisplayFrameInfo *info
) {
    if (!w || !info || atomic_load_explicit(&w->closed, memory_order_acquire)) return;

    os_unfair_lock_lock(&w->pending_lock);
    w->pending_info = *info;
    w->has_pending = true;
    os_unfair_lock_unlock(&w->pending_lock);

    bool expected = false;
    if (atomic_compare_exchange_strong(&w->redraw_scheduled, &expected, true)) {
        dispatch_async(dispatch_get_main_queue(), ^{
            atomic_store_explicit(&w->redraw_scheduled, false, memory_order_release);
            render_current_frame(w);
        });
    }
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

void nai_metal_window_close(NaiMetalWindow *w) {
    if (!w) return;
    atomic_store_explicit(&w->closed, true, memory_order_release);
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
        release_mapped_ring(w);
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
        w->window = nil;
        w->view = nil;
        w->delegate = nil;
        w->pipeline = nil;
        w->cmd_queue = nil;
        w->mtl_device = nil;
        free(w);
    }
}
