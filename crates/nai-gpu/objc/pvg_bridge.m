#import "pvg_bridge.h"

#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#import <ImageIO/ImageIO.h>
#import <Metal/Metal.h>
#import <ParavirtualizedGraphics/ParavirtualizedGraphics.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <dispatch/dispatch.h>
#import <dlfcn.h>
#import <os/lock.h>
#import <stdatomic.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>

typedef struct PGGuestPhysicalRange_s {
    uint64_t physicalAddress;
    uint64_t physicalLength;
    void    *virtualAddress;
} PGGuestPhysicalRange_t;

@protocol NaiPGMemoryMapDescriptor <NSObject>
- (void)addRange:(PGGuestPhysicalRange_t)range;
@end

@interface PGDeviceDescriptor (NaiPrivate)
@property (readwrite, nonatomic) bool usingIOSurfaceMapper;
@property (readwrite, nonatomic) bool enableArgumentBuffers;
@property (readwrite, nonatomic) bool enableProcessIsolation;
@property (readwrite, nonatomic) bool enableProtectedContent;
@property (readwrite, nonatomic, copy, nullable) id memoryMapDescriptor;
@end

@protocol NaiPGIOSurfaceHostDeviceDescriptor <NSObject>
@property (readwrite, nonatomic, copy, nullable) id memoryMapDescriptor;
@property (readwrite, nonatomic) uint64_t mmioLength;
@property (readwrite, nonatomic, copy, nullable) bool (^raiseInterrupt)(uint32_t vector);
@end

@protocol NaiPGIOSurfaceHostDevice <NSObject>
- (instancetype)initWithDescriptor:(id)desc;
- (uint64_t)mmioReadAtOffset:(uint64_t)offset;
- (void)mmioWriteAtOffset:(uint64_t)offset value:(uint64_t)value;
- (NSData *)saveState;
- (BOOL)restoreWithSavedState:(NSData *)state error:(NSError **)error;
- (void)reset;
@end

struct NaiPvgHandle {
    os_unfair_lock lock;
    NaiPvgConfig   cfg;

    id<MTLDevice>        mtl_device;
    id<MTLCommandQueue>  cmd_queue;
    dispatch_queue_t     disp_queue;

    id<NaiPGMemoryMapDescriptor> mem_map;
    id<NaiPGIOSurfaceHostDevice> iosfc;
    id<PGDevice>                 pgdev;
    id<PGDisplay>                display;

    /* Latest compositor frame target (MTLStorageModeShared BGRA8Unorm). */
    os_unfair_lock  frame_lock;
    id<MTLTexture>  frame_tex;
    uint32_t        cur_width;
    uint32_t        cur_height;
    atomic_bool     frame_in_flight;

    atomic_uint_fast64_t gfx_irq_count;
    atomic_uint_fast64_t iosfc_irq_count;
    atomic_bool          alive;
};

typedef void *(*NaiPGCreateDeviceFn)(PGDeviceDescriptor *);

static id<PGDevice> create_pg_device(PGDeviceDescriptor *desc) {
    /*
     * Resolve PGCreateDeviceWithDescriptor (macOS 15.2+, required by macOS 27 SDK)
     * with fallback to PGNewDeviceWithDescriptor (macOS 11-15) via dlsym so the
     * bridge compiles and links cleanly against both Nix apple-sdk-14.4 and Xcode SDKs.
     * Both functions return a +1 retained object per Cocoa Create/New ownership rules.
     */
    NaiPGCreateDeviceFn fn = (NaiPGCreateDeviceFn)dlsym(RTLD_DEFAULT, "PGCreateDeviceWithDescriptor");
    if (!fn) {
        fn = (NaiPGCreateDeviceFn)dlsym(RTLD_DEFAULT, "PGNewDeviceWithDescriptor");
    }
    if (!fn) {
        return nil;
    }
    void *raw = fn(desc);
    return raw ? (id<PGDevice>)CFBridgingRelease(raw) : nil;
}

static void write_err(char *buf, size_t len, NSString *msg) {
    if (!buf || len == 0) return;
    const char *utf8 = msg ? [msg UTF8String] : "unknown error";
    snprintf(buf, len, "%s", utf8 ? utf8 : "unknown error");
}

static NSArray<PGDisplayMode *> *build_mode_list(uint32_t w, uint32_t h, uint32_t hz) {
    if (w == 0) w = 1280;
    if (h == 0) h = 800;
    if (hz == 0) hz = 60;
    NSMutableArray<PGDisplayMode *> *modes = [NSMutableArray array];
    [modes addObject:[[PGDisplayMode alloc]
        initWithSizeInPixels:(PGDisplayCoord_t){(uint16_t)w, (uint16_t)h}
             refreshRateInHz:(double)hz]];
    if (w != 1920 || h != 1080) {
        [modes addObject:[[PGDisplayMode alloc]
            initWithSizeInPixels:(PGDisplayCoord_t){1920, 1080}
                 refreshRateInHz:60.0]];
    }
    if (w != 1440 || h != 900) {
        [modes addObject:[[PGDisplayMode alloc]
            initWithSizeInPixels:(PGDisplayCoord_t){1440, 900}
                 refreshRateInHz:60.0]];
    }
    if (w != 1280 || h != 800) {
        [modes addObject:[[PGDisplayMode alloc]
            initWithSizeInPixels:(PGDisplayCoord_t){1280, 800}
                 refreshRateInHz:60.0]];
    }
    return modes;
}

static id<MTLTexture> ensure_frame_texture_locked(NaiPvgHandle *h, uint32_t w, uint32_t h_px, MTLTextureUsage min_usage) {
    if (w == 0 || h_px == 0) return nil;
    if (h->frame_tex && h->frame_tex.width == w && h->frame_tex.height == h_px) {
        return h->frame_tex;
    }
    MTLTextureDescriptor *td = [MTLTextureDescriptor
        texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                     width:w
                                    height:h_px
                                 mipmapped:NO];
    td.storageMode = MTLStorageModeShared;
    td.usage = min_usage | MTLTextureUsageShaderRead | MTLTextureUsageRenderTarget;
    h->frame_tex = [h->mtl_device newTextureWithDescriptor:td];
    return h->frame_tex;
}

static void encode_latest_frame_async(NaiPvgHandle *h) {
    if (!atomic_load_explicit(&h->alive, memory_order_acquire)) return;
    bool expected = false;
    if (!atomic_compare_exchange_strong(&h->frame_in_flight, &expected, true)) {
        return;
    }

    os_unfair_lock_lock(&h->lock);
    id<PGDisplay> disp = h->display;
    os_unfair_lock_unlock(&h->lock);
    if (!disp) {
        atomic_store(&h->frame_in_flight, false);
        return;
    }

    os_unfair_lock_lock(&h->frame_lock);
    uint32_t w = h->cur_width;
    uint32_t hp = h->cur_height;
    id<MTLTexture> tex = ensure_frame_texture_locked(h, w, hp, disp.minimumTextureUsage);
    os_unfair_lock_unlock(&h->frame_lock);

    if (!tex) {
        atomic_store(&h->frame_in_flight, false);
        return;
    }

    id<MTLCommandBuffer> cb = [h->cmd_queue commandBuffer];
    if (!cb) {
        atomic_store(&h->frame_in_flight, false);
        return;
    }
    MTLRegion region = MTLRegionMake2D(0, 0, w, hp);
    bool ok = [disp encodeCurrentFrameToCommandBuffer:cb texture:tex region:region];
    if (!ok) {
        atomic_store(&h->frame_in_flight, false);
        return;
    }
    [cb addCompletedHandler:^(__unused id<MTLCommandBuffer> done) {
        atomic_store(&h->frame_in_flight, false);
    }];
    [cb commit];
}

static bool build_devices_locked(
    NaiPvgHandle *h,
    NSData *restore_pg_data,
    NSData *restore_iosfc_data,
    char *err_buf,
    size_t err_buf_len
) {
    Class memMapCls = NSClassFromString(@"PGMemoryMapDescriptor");
    Class iosfcDescCls = NSClassFromString(@"PGIOSurfaceHostDeviceDescriptor");
    Class iosfcCls = NSClassFromString(@"PGIOSurfaceHostDevice");
    if (!memMapCls || !iosfcDescCls || !iosfcCls) {
        write_err(err_buf, err_buf_len, @"ParavirtualizedGraphics private ARM64 classes missing");
        return false;
    }

    id<NaiPGMemoryMapDescriptor> memMap = [[memMapCls alloc] init];
    PGGuestPhysicalRange_t range = {
        .physicalAddress = h->cfg.ram_gpa,
        .physicalLength  = h->cfg.ram_len,
        .virtualAddress  = h->cfg.ram_hva,
    };
    [memMap addRange:range];

    NaiIrqCallback iosfc_cb = h->cfg.iosfc_irq_cb;
    NaiIrqCallback gfx_cb   = h->cfg.gfx_irq_cb;
    void *irq_ctx           = h->cfg.irq_ctx;

    id<NaiPGIOSurfaceHostDeviceDescriptor> iosfcDesc = [[iosfcDescCls alloc] init];
    iosfcDesc.memoryMapDescriptor = memMap;
    iosfcDesc.mmioLength = h->cfg.iosfc_mmio_len ? h->cfg.iosfc_mmio_len : 0x10000;
    iosfcDesc.raiseInterrupt = ^bool(uint32_t vector) {
        atomic_fetch_add(&h->iosfc_irq_count, 1);
        if (iosfc_cb && atomic_load_explicit(&h->alive, memory_order_acquire)) {
            iosfc_cb(irq_ctx, vector);
        }
        return true;
    };

    id<NaiPGIOSurfaceHostDevice> iosfc = [[iosfcCls alloc] initWithDescriptor:iosfcDesc];
    if (!iosfc) {
        write_err(err_buf, err_buf_len, @"PGIOSurfaceHostDevice initWithDescriptor returned nil");
        return false;
    }
    if (restore_iosfc_data && restore_iosfc_data.length > 0) {
        NSError *err = nil;
        if (![iosfc restoreWithSavedState:restore_iosfc_data error:&err]) {
            write_err(err_buf, err_buf_len,
                [NSString stringWithFormat:@"PGIOSurfaceHostDevice restore failed: %@", err]);
            return false;
        }
    }

    PGDeviceDescriptor *devDesc = [[PGDeviceDescriptor alloc] init];
    devDesc.device = h->mtl_device;
    devDesc.memoryMapDescriptor = memMap;
    devDesc.mmioLength = h->cfg.gfx_mmio_len ? h->cfg.gfx_mmio_len : 0x10000;
    devDesc.usingIOSurfaceMapper = YES;
    if ([devDesc respondsToSelector:@selector(setEnableArgumentBuffers:)]) {
        devDesc.enableArgumentBuffers = YES;
    }
    if ([devDesc respondsToSelector:@selector(setEnableProcessIsolation:)]) {
        devDesc.enableProcessIsolation = YES;
    }
    devDesc.displayPortCount = 1;
    devDesc.raiseInterrupt = ^(uint32_t vector) {
        atomic_fetch_add(&h->gfx_irq_count, 1);
        if (gfx_cb && atomic_load_explicit(&h->alive, memory_order_acquire)) {
            gfx_cb(irq_ctx, vector);
        }
    };

    id<PGDevice> pgdev = create_pg_device(devDesc);
    if (!pgdev) {
        write_err(err_buf, err_buf_len, @"PGCreateDeviceWithDescriptor returned nil");
        return false;
    }

    /*
     * Per ParavirtualizedGraphics/PGDevice.h:
     * "Suspended displays should be reattached after willResumeWithSuspendState: has been
     *  called, but before -[PGDevice didResume] is invoked."
     * Doing it in the wrong order triggers a display hot-unplug / hot-replug cycle
     * (powerstate 0 -> 1) inside macOS WindowServer on every snapshot restore.
     */
    bool restoring = (restore_pg_data && restore_pg_data.length > 0);
    if (restoring) {
        NSError *err = nil;
        if (![pgdev willResumeWithSuspendState:restore_pg_data error:&err]) {
            [pgdev stop];
            write_err(err_buf, err_buf_len,
                [NSString stringWithFormat:@"PGDevice willResumeWithSuspendState failed: %@", err]);
            return false;
        }
    }

    PGDisplayDescriptor *dd = [[PGDisplayDescriptor alloc] init];
    dd.name = @"Nai Paravirtualized Display";
    dd.sizeInMillimeters = NSMakeSize(400.0, 250.0);
    dd.queue = h->disp_queue;
    dd.modeChangeHandler = ^(PGDisplayCoord_t sizeInPixels, __unused OSType pixelFormat) {
        os_unfair_lock_lock(&h->frame_lock);
        h->cur_width = sizeInPixels.x;
        h->cur_height = sizeInPixels.y;
        h->frame_tex = nil;
        os_unfair_lock_unlock(&h->frame_lock);
    };
    dd.newFrameEventHandler = ^{
        encode_latest_frame_async(h);
    };
    dd.cursorShowHandler = ^(__unused BOOL show) {};
    dd.cursorMoveHandler = ^{};

    id<PGDisplay> disp = [pgdev newDisplayWithDescriptor:dd port:0 serialNum:0x4e414901];
    if (!disp) {
        [pgdev stop];
        write_err(err_buf, err_buf_len, @"newDisplayWithDescriptor returned nil");
        return false;
    }

    NSArray<PGDisplayMode *> *modes = build_mode_list(
        h->cfg.display_width,
        h->cfg.display_height,
        h->cfg.display_refresh_hz
    );
    disp.modeList = modes;

    if (restoring) {
        [pgdev didResume];
    }

    h->mem_map = memMap;
    h->iosfc   = iosfc;
    h->pgdev   = pgdev;
    h->display = disp;
    return true;
}

NaiPvgHandle *nai_pvg_create(const NaiPvgConfig *cfg, char *err_buf, size_t err_buf_len) {
    @autoreleasepool {
        if (!cfg || !cfg->ram_hva || cfg->ram_len == 0) {
            write_err(err_buf, err_buf_len, @"invalid NaiPvgConfig");
            return NULL;
        }
        id<MTLDevice> mtl = MTLCreateSystemDefaultDevice();
        if (!mtl) {
            write_err(err_buf, err_buf_len, @"MTLCreateSystemDefaultDevice returned nil");
            return NULL;
        }
        id<MTLCommandQueue> cq = [mtl newCommandQueue];
        if (!cq) {
            write_err(err_buf, err_buf_len, @"newCommandQueue returned nil");
            return NULL;
        }

        NaiPvgHandle *h = (NaiPvgHandle *)calloc(1, sizeof(NaiPvgHandle));
        if (!h) {
            write_err(err_buf, err_buf_len, @"out of memory");
            return NULL;
        }
        h->lock = OS_UNFAIR_LOCK_INIT;
        h->frame_lock = OS_UNFAIR_LOCK_INIT;
        h->cfg = *cfg;
        h->mtl_device = mtl;
        h->cmd_queue = cq;
        h->disp_queue = dispatch_queue_create("nai.pvg.display", DISPATCH_QUEUE_SERIAL);
        h->cur_width = cfg->display_width ? cfg->display_width : 1280;
        h->cur_height = cfg->display_height ? cfg->display_height : 800;
        atomic_init(&h->frame_in_flight, false);
        atomic_init(&h->gfx_irq_count, 0);
        atomic_init(&h->iosfc_irq_count, 0);
        atomic_init(&h->alive, true);

        NSData *pgData = (cfg->restore_pg_state && cfg->restore_pg_state_len > 0)
            ? [NSData dataWithBytes:cfg->restore_pg_state length:cfg->restore_pg_state_len]
            : nil;
        NSData *iosfcData = (cfg->restore_iosfc_state && cfg->restore_iosfc_state_len > 0)
            ? [NSData dataWithBytes:cfg->restore_iosfc_state length:cfg->restore_iosfc_state_len]
            : nil;

        os_unfair_lock_lock(&h->lock);
        bool ok = build_devices_locked(h, pgData, iosfcData, err_buf, err_buf_len);
        os_unfair_lock_unlock(&h->lock);

        if (!ok) {
            atomic_store(&h->alive, false);
            h->mtl_device = nil;
            h->cmd_queue = nil;
            h->disp_queue = nil;
            free(h);
            return NULL;
        }
        return h;
    }
}

void nai_pvg_destroy(NaiPvgHandle *h) {
    if (!h) return;
    @autoreleasepool {
        atomic_store_explicit(&h->alive, false, memory_order_release);
        os_unfair_lock_lock(&h->lock);
        id<PGDevice> pgdev = h->pgdev;
        h->display = nil;
        h->pgdev   = nil;
        h->iosfc   = nil;
        h->mem_map = nil;
        os_unfair_lock_unlock(&h->lock);

        if (pgdev) {
            [pgdev stop];
        }
        dispatch_sync(h->disp_queue, ^{});

        os_unfair_lock_lock(&h->frame_lock);
        h->frame_tex = nil;
        os_unfair_lock_unlock(&h->frame_lock);

        h->cmd_queue  = nil;
        h->mtl_device = nil;
        h->disp_queue = nil;
        free(h);
    }
}

uint32_t nai_pvg_gfx_read(NaiPvgHandle *h, uint64_t offset) {
    if (!h) return 0;
    @autoreleasepool {
        os_unfair_lock_lock(&h->lock);
        id<PGDevice> pgdev = h->pgdev;
        os_unfair_lock_unlock(&h->lock);
        if (!pgdev) return 0;
        return [pgdev mmioReadAtOffset:(size_t)offset];
    }
}

void nai_pvg_gfx_write(NaiPvgHandle *h, uint64_t offset, uint32_t value) {
    if (!h) return;
    @autoreleasepool {
        os_unfair_lock_lock(&h->lock);
        id<PGDevice> pgdev = h->pgdev;
        os_unfair_lock_unlock(&h->lock);
        if (!pgdev) return;
        [pgdev mmioWriteAtOffset:(size_t)offset value:value];
    }
}

uint64_t nai_pvg_iosfc_read(NaiPvgHandle *h, uint64_t offset) {
    if (!h) return 0;
    @autoreleasepool {
        os_unfair_lock_lock(&h->lock);
        id<NaiPGIOSurfaceHostDevice> iosfc = h->iosfc;
        os_unfair_lock_unlock(&h->lock);
        if (!iosfc) return 0;
        return [iosfc mmioReadAtOffset:offset];
    }
}

void nai_pvg_iosfc_write(NaiPvgHandle *h, uint64_t offset, uint64_t value) {
    if (!h) return;
    @autoreleasepool {
        os_unfair_lock_lock(&h->lock);
        id<NaiPGIOSurfaceHostDevice> iosfc = h->iosfc;
        os_unfair_lock_unlock(&h->lock);
        if (!iosfc) return;
        [iosfc mmioWriteAtOffset:offset value:value];
    }
}

void nai_pvg_pause(NaiPvgHandle *h) {
    if (!h) return;
    @autoreleasepool {
        os_unfair_lock_lock(&h->lock);
        id<PGDevice> pgdev = h->pgdev;
        os_unfair_lock_unlock(&h->lock);
        if (pgdev) {
            [pgdev pause];
        }
    }
}

void nai_pvg_unpause(NaiPvgHandle *h) {
    if (!h) return;
    @autoreleasepool {
        os_unfair_lock_lock(&h->lock);
        id<PGDevice> pgdev = h->pgdev;
        os_unfair_lock_unlock(&h->lock);
        if (pgdev) {
            [pgdev unpause];
        }
    }
}

bool nai_pvg_suspend_and_save(
    NaiPvgHandle *h,
    bool          recreate_for_live_resume,
    uint8_t     **out_pg_buf,
    size_t       *out_pg_len,
    uint8_t     **out_iosfc_buf,
    size_t       *out_iosfc_len,
    char         *err_buf,
    size_t        err_buf_len
) {
    if (!h || !out_pg_buf || !out_pg_len || !out_iosfc_buf || !out_iosfc_len) {
        write_err(err_buf, err_buf_len, @"null argument to nai_pvg_suspend_and_save");
        return false;
    }
    *out_pg_buf = NULL;
    *out_pg_len = 0;
    *out_iosfc_buf = NULL;
    *out_iosfc_len = 0;

    @autoreleasepool {
        os_unfair_lock_lock(&h->lock);
        id<PGDisplay> disp = h->display;
        id<PGDevice> pgdev = h->pgdev;
        id<NaiPGIOSurfaceHostDevice> iosfc = h->iosfc;
        if (!pgdev || !iosfc) {
            os_unfair_lock_unlock(&h->lock);
            write_err(err_buf, err_buf_len, @"GPU device already stopped");
            return false;
        }
        /*
         * Detach handles from `h` under lock, but keep `disp` strongly retained across
         * willSuspend/finishSuspend: per PGDevice.h, releasing PGDisplay before suspend
         * emulates a display hot-unplug, baking a disconnected display into pgState!
         */
        h->display = nil;
        h->pgdev   = nil;
        h->iosfc   = nil;
        h->mem_map = nil;
        os_unfair_lock_unlock(&h->lock);

        [pgdev willSuspend];
        NSData *pgState = [pgdev finishSuspend];
        NSData *iosfcState = [iosfc saveState];
        disp  = nil;
        pgdev = nil;
        iosfc = nil;

        if (!pgState || !iosfcState) {
            write_err(err_buf, err_buf_len, @"finishSuspend or saveState returned nil");
            return false;
        }

        uint8_t *pg_copy = (uint8_t *)malloc(pgState.length ? pgState.length : 1);
        uint8_t *io_copy = (uint8_t *)malloc(iosfcState.length ? iosfcState.length : 1);
        if (!pg_copy || !io_copy) {
            free(pg_copy);
            free(io_copy);
            write_err(err_buf, err_buf_len, @"out of memory copying GPU state");
            return false;
        }
        if (pgState.length > 0) memcpy(pg_copy, pgState.bytes, pgState.length);
        if (iosfcState.length > 0) memcpy(io_copy, iosfcState.bytes, iosfcState.length);

        if (recreate_for_live_resume) {
            os_unfair_lock_lock(&h->lock);
            bool ok = build_devices_locked(h, pgState, iosfcState, err_buf, err_buf_len);
            os_unfair_lock_unlock(&h->lock);
            if (!ok) {
                free(pg_copy);
                free(io_copy);
                return false;
            }
        }

        *out_pg_buf = pg_copy;
        *out_pg_len = pgState.length;
        *out_iosfc_buf = io_copy;
        *out_iosfc_len = iosfcState.length;
        return true;
    }
}

void nai_pvg_free_buf(uint8_t *buf) {
    free(buf);
}

bool nai_pvg_capture_png(
    NaiPvgHandle *h,
    const char   *path_utf8,
    uint32_t     *out_width,
    uint32_t     *out_height,
    char         *err_buf,
    size_t        err_buf_len
) {
    if (!h || !path_utf8) {
        write_err(err_buf, err_buf_len, @"invalid argument to nai_pvg_capture_png");
        return false;
    }
    @autoreleasepool {
        os_unfair_lock_lock(&h->lock);
        id<PGDisplay> disp = h->display;
        os_unfair_lock_unlock(&h->lock);
        if (!disp) {
            write_err(err_buf, err_buf_len, @"display not active");
            return false;
        }

        os_unfair_lock_lock(&h->frame_lock);
        uint32_t w = h->cur_width;
        uint32_t hp = h->cur_height;
        id<MTLTexture> tex = ensure_frame_texture_locked(h, w, hp, disp.minimumTextureUsage);
        os_unfair_lock_unlock(&h->frame_lock);

        if (!tex || w == 0 || hp == 0) {
            write_err(err_buf, err_buf_len, @"failed to allocate frame texture");
            return false;
        }

        id<MTLCommandBuffer> cb = [h->cmd_queue commandBuffer];
        MTLRegion region = MTLRegionMake2D(0, 0, w, hp);
        bool encoded = [disp encodeCurrentFrameToCommandBuffer:cb texture:tex region:region];
        if (encoded) {
            [cb commit];
            [cb waitUntilCompleted];
        }

        size_t bytes_per_row = (size_t)w * 4;
        size_t total_bytes = bytes_per_row * (size_t)hp;
        uint8_t *pixels = (uint8_t *)malloc(total_bytes);
        if (!pixels) {
            write_err(err_buf, err_buf_len, @"out of memory for PNG readback");
            return false;
        }
        [tex getBytes:pixels bytesPerRow:bytes_per_row fromRegion:region mipmapLevel:0];

        CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
        CGBitmapInfo bi = (CGBitmapInfo)kCGBitmapByteOrder32Little | (CGBitmapInfo)kCGImageAlphaNoneSkipFirst;
        CGDataProviderRef provider = CGDataProviderCreateWithData(NULL, pixels, total_bytes, NULL);
        CGImageRef img = CGImageCreate(
            w, hp, 8, 32, bytes_per_row, cs, bi, provider, NULL, false, kCGRenderingIntentDefault
        );

        bool ok = false;
        if (img) {
            NSString *path = [NSString stringWithUTF8String:path_utf8];
            NSURL *url = [NSURL fileURLWithPath:path];
            CGImageDestinationRef dest = CGImageDestinationCreateWithURL(
                (__bridge CFURLRef)url,
                (__bridge CFStringRef)UTTypePNG.identifier,
                1,
                NULL
            );
            if (dest) {
                CGImageDestinationAddImage(dest, img, NULL);
                ok = CGImageDestinationFinalize(dest);
                CFRelease(dest);
                if (!ok) {
                    write_err(err_buf, err_buf_len, @"CGImageDestinationFinalize failed");
                }
            } else {
                write_err(err_buf, err_buf_len, @"CGImageDestinationCreateWithURL failed");
            }
            CGImageRelease(img);
        } else {
            write_err(err_buf, err_buf_len, @"CGImageCreate failed");
        }

        CGDataProviderRelease(provider);
        CGColorSpaceRelease(cs);
        free(pixels);

        if (ok) {
            if (out_width) *out_width = w;
            if (out_height) *out_height = hp;
        }
        return ok;
    }
}

void nai_pvg_get_stats(NaiPvgHandle *h, NaiPvgStats *out_stats) {
    if (!h || !out_stats) return;
    memset(out_stats, 0, sizeof(*out_stats));
    @autoreleasepool {
        os_unfair_lock_lock(&h->frame_lock);
        out_stats->width = h->cur_width;
        out_stats->height = h->cur_height;
        os_unfair_lock_unlock(&h->frame_lock);

        os_unfair_lock_lock(&h->lock);
        id<PGDisplay> disp = h->display;
        os_unfair_lock_unlock(&h->lock);
        if (disp) {
            out_stats->guest_present_count = (uint64_t)disp.guestPresentCount;
            out_stats->host_present_count  = (uint64_t)disp.hostPresentCount;
        }
        out_stats->gfx_irq_count   = (uint64_t)atomic_load(&h->gfx_irq_count);
        out_stats->iosfc_irq_count = (uint64_t)atomic_load(&h->iosfc_irq_count);
    }
}
