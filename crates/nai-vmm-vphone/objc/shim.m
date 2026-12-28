#import <CoreFoundation/CoreFoundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#import <IOSurface/IOSurface.h>
#import <ImageIO/ImageIO.h>
#include <mach/mach.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "vphone_hv_embed.h"

#define NAI_VPHONE_RING_SLOTS 3
#define IMAGEIO_PNG_FILTER_SUB 0x10

typedef struct nai_vphone_hv_params {
    const char *fw_dir;
    const char *disk_path;
    const char *nvram_path;
    const char *sep_rom_path;
    const char *sep_storage_path;
    const char *vsock_control_sock;
    const char *mac_address;
    const char *boot_args;
    const char *snapshot_load_dir;
    uint64_t ecid;
    uint32_t cpu_count;
    uint64_t memory_bytes;
    uint64_t min_memory_bytes;
    bool disable_balloon;
    uint32_t screen_width;
    uint32_t screen_height;
    uint32_t screen_ppi;
    uint32_t screen_scale;
    int net_fd;
    bool headless;
    void *external_ram_ptr;
    uint64_t external_ram_size;
    bool external_ram_prepopulated;
    bool external_disk_snapshot;
    vphone_hv_exit_cb on_exit;
    void *on_exit_ctx;
} nai_vphone_hv_params_t;

typedef struct nai_vphone_frame_info {
    uint32_t iosurface_id;
    uint32_t active_slot;
    uint32_t surface_ids[NAI_VPHONE_RING_SLOTS];
    uint32_t width;
    uint32_t height;
    uint64_t frame_seq;
    uint64_t epoch;
} nai_vphone_frame_info_t;

typedef struct nai_vphone_hv_wrap {
    vphone_hv_session_t *inner;
    pthread_mutex_t ring_mu;
    IOSurfaceRef ring_surfaces[NAI_VPHONE_RING_SLOTS];
    uint32_t ring_ids[NAI_VPHONE_RING_SLOTS];
    uint32_t ring_w;
    uint32_t ring_h;
    uint32_t active_slot;
    uint64_t exported_seq;
    uint64_t ring_epoch;
} nai_vphone_hv_wrap_t;

static IOSurfaceRef create_global_bgra_surface(uint32_t w, uint32_t h) {
    size_t bpr = (((size_t)w * 4U) + 63U) & ~63ULL;
    NSDictionary *props = @{
        (id)kIOSurfaceWidth: @(w),
        (id)kIOSurfaceHeight: @(h),
        (id)kIOSurfaceBytesPerElement: @4,
        (id)kIOSurfaceBytesPerRow: @(bpr),
        (id)kIOSurfaceAllocSize: @(bpr * (size_t)h),
        (id)kIOSurfacePixelFormat: @((uint32_t)'BGRA'),
        (id)kIOSurfaceIsGlobal: @YES,
    };
    return IOSurfaceCreate((__bridge CFDictionaryRef)props);
}

static void release_ring_locked(nai_vphone_hv_wrap_t *w) {
    for (int i = 0; i < NAI_VPHONE_RING_SLOTS; i++) {
        if (w->ring_surfaces[i]) {
            CFRelease(w->ring_surfaces[i]);
            w->ring_surfaces[i] = NULL;
        }
        w->ring_ids[i] = 0;
    }
}

int nai_vphone_sep_worker_entry(int argc, char **argv) {
    return vphone_hv_sep_worker_main(argc, argv);
}

nai_vphone_hv_wrap_t *nai_vphone_hv_create(
    const nai_vphone_hv_params_t *p,
    char *err_buf,
    size_t err_cap
) {
    vphone_hv_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.fw_dir = p->fw_dir;
    cfg.disk_path = p->disk_path;
    cfg.nvram_path = p->nvram_path;
    cfg.sep_rom_path = p->sep_rom_path;
    cfg.sep_storage_path = p->sep_storage_path;
    cfg.vsock_control_sock = p->vsock_control_sock;
    cfg.mac_address = p->mac_address;
    cfg.boot_args = p->boot_args;
    cfg.snapshot_load_dir = p->snapshot_load_dir;
    cfg.ecid = p->ecid;
    cfg.cpu_count = p->cpu_count;
    cfg.memory_bytes = p->memory_bytes;
    cfg.min_memory_bytes = p->min_memory_bytes;
    cfg.disable_balloon = p->disable_balloon;
    cfg.screen_width = p->screen_width;
    cfg.screen_height = p->screen_height;
    cfg.screen_ppi = p->screen_ppi;
    cfg.screen_scale = p->screen_scale;
    cfg.net_fd = p->net_fd;
    cfg.gdb_port = -1;
    cfg.headless = p->headless;
    cfg.enable_stdin_rx = false;
    cfg.ac_power_only = true;
    cfg.external_ram_ptr = p->external_ram_ptr;
    cfg.external_ram_size = p->external_ram_size;
    cfg.external_ram_prepopulated = p->external_ram_prepopulated;
    cfg.external_disk_snapshot = p->external_disk_snapshot;
    const char *nbd_conns_env = getenv("NAI_VPHONE_NBD_CONNECTIONS");
    uint32_t nbd_conns = 4;
    if (nbd_conns_env && nbd_conns_env[0] != '\0') {
        long parsed = strtol(nbd_conns_env, NULL, 10);
        if (parsed >= 1 && parsed <= 8) {
            nbd_conns = (uint32_t)parsed;
        }
    }
    cfg.disk_io.nbd_connections = nbd_conns;
    cfg.on_exit = p->on_exit;
    cfg.on_exit_ctx = p->on_exit_ctx;

    vphone_hv_session_t *inner = vphone_hv_session_create(&cfg, err_buf, err_cap);
    if (!inner) return NULL;

    nai_vphone_hv_wrap_t *w = calloc(1, sizeof(*w));
    if (!w) {
        vphone_hv_session_destroy(inner);
        if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "calloc failed");
        return NULL;
    }
    w->inner = inner;
    pthread_mutex_init(&w->ring_mu, NULL);
    return w;
}

int nai_vphone_hv_start(nai_vphone_hv_wrap_t *w) {
    return w ? vphone_hv_session_start(w->inner) : -1;
}
void nai_vphone_hv_stop(nai_vphone_hv_wrap_t *w) {
    if (w && w->inner) vphone_hv_session_stop(w->inner);
}
void nai_vphone_hv_destroy(nai_vphone_hv_wrap_t *w) {
    if (!w) return;
    if (w->inner) {
        vphone_hv_session_destroy(w->inner);
        w->inner = NULL;
    }
    pthread_mutex_lock(&w->ring_mu);
    release_ring_locked(w);
    pthread_mutex_unlock(&w->ring_mu);
    pthread_mutex_destroy(&w->ring_mu);
    free(w);
}
int nai_vphone_hv_pause(nai_vphone_hv_wrap_t *w) {
    return w ? vphone_hv_session_pause(w->inner) : -1;
}
int nai_vphone_hv_resume(nai_vphone_hv_wrap_t *w) {
    return w ? vphone_hv_session_resume(w->inner) : -1;
}
bool nai_vphone_hv_is_running(nai_vphone_hv_wrap_t *w) {
    return w && w->inner && vphone_hv_session_is_running(w->inner);
}
bool nai_vphone_hv_is_paused(nai_vphone_hv_wrap_t *w) {
    return w ? vphone_hv_session_is_paused(w->inner) : false;
}
int nai_vphone_hv_snapshot_save(
    nai_vphone_hv_wrap_t *w,
    const char *snap_dir,
    bool overwrite,
    bool keep_paused,
    char *err_buf,
    size_t err_cap
) {
    if (!w || !w->inner) {
        if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "session is null");
        return -1;
    }
    return vphone_hv_session_snapshot_save_ex(
        w->inner, snap_dir, overwrite, keep_paused, false, err_buf, err_cap
    );
}
void nai_vphone_hv_get_display_size(nai_vphone_hv_wrap_t *w, uint32_t *out_w, uint32_t *out_h) {
    if (w && w->inner) vphone_hv_session_get_display_size(w->inner, out_w, out_h);
}
uint64_t nai_vphone_hv_get_frame_count(nai_vphone_hv_wrap_t *w) {
    return (w && w->inner) ? vphone_hv_session_get_frame_count(w->inner) : 0ULL;
}



int nai_vphone_hv_balloon_configure(
    nai_vphone_hv_wrap_t *w,
    int64_t target_mb,
    int64_t min_mb,
    int auto_mode
) {
    return (w && w->inner)
        ? vphone_hv_session_balloon_configure(w->inner, target_mb, min_mb, auto_mode)
        : -1;
}
void nai_vphone_hv_balloon_query(
    nai_vphone_hv_wrap_t *w,
    uint64_t *cur_mb,
    uint64_t *tgt_mb,
    uint64_t *min_mb,
    uint64_t *reclaimed_16k
) {
    if (!w || !w->inner) return;
    uint64_t inf = 0;
    bool auto_m = false;
    vphone_hv_session_balloon_query(w->inner, cur_mb, tgt_mb, min_mb, &inf, reclaimed_16k, &auto_m);
}

/* Exports the latest guest frame into a triple-buffered ring of global (`kIOSurfaceIsGlobal`)
 * BGRA IOSurfaces so `nai-manager` (`display/stream`) and `nai viewer` (`MetalWindow`) can
 * import frames across processes via `IOSurfaceLookup`. */
int nai_vphone_hv_export_frame(nai_vphone_hv_wrap_t *w, nai_vphone_frame_info_t *out) {
    if (!w || !w->inner || !out) return -1;
    memset(out, 0, sizeof(*out));

    uint64_t fc = vphone_hv_session_get_frame_count(w->inner);
    uint32_t dw = 0, dh = 0;
    vphone_hv_session_get_display_size(w->inner, &dw, &dh);
    if (fc == 0 || dw == 0 || dh == 0) return -1;

    pthread_mutex_lock(&w->ring_mu);
    if (fc == w->exported_seq && dw == w->ring_w && dh == w->ring_h &&
        w->ring_ids[w->active_slot] != 0) {
        out->iosurface_id = w->ring_ids[w->active_slot];
        out->active_slot = w->active_slot;
        for (int i = 0; i < NAI_VPHONE_RING_SLOTS; i++) out->surface_ids[i] = w->ring_ids[i];
        out->width = w->ring_w;
        out->height = w->ring_h;
        out->frame_seq = w->exported_seq;
        out->epoch = w->ring_epoch;
        pthread_mutex_unlock(&w->ring_mu);
        return 0;
    }
    pthread_mutex_unlock(&w->ring_mu);

    @autoreleasepool {
        IOSurfaceRef src = vphone_hv_session_copy_iosurface(w->inner);
        if (!src) return -1;

        uint32_t sw = (uint32_t)IOSurfaceGetWidth(src);
        uint32_t sh = (uint32_t)IOSurfaceGetHeight(src);
        if (sw == 0 || sh == 0) {
            CFRelease(src);
            return -1;
        }

        pthread_mutex_lock(&w->ring_mu);
        if (w->ring_w != sw || w->ring_h != sh || w->ring_surfaces[0] == NULL) {
            /* Allocate the new ring BEFORE releasing the old ring so IOSurfaceIDs stay disjoint. */
            IOSurfaceRef new_surfs[NAI_VPHONE_RING_SLOTS] = { NULL, NULL, NULL };
            uint32_t new_ids[NAI_VPHONE_RING_SLOTS] = { 0, 0, 0 };
            for (int i = 0; i < NAI_VPHONE_RING_SLOTS; i++) {
                new_surfs[i] = create_global_bgra_surface(sw, sh);
                if (!new_surfs[i]) {
                    for (int j = 0; j < i; j++) CFRelease(new_surfs[j]);
                    pthread_mutex_unlock(&w->ring_mu);
                    CFRelease(src);
                    return -1;
                }
                new_ids[i] = (uint32_t)IOSurfaceGetID(new_surfs[i]);
            }
            release_ring_locked(w);
            for (int i = 0; i < NAI_VPHONE_RING_SLOTS; i++) {
                w->ring_surfaces[i] = new_surfs[i];
                w->ring_ids[i] = new_ids[i];
            }
            w->ring_w = sw;
            w->ring_h = sh;
            w->active_slot = 0;
            w->exported_seq = 0;
            w->ring_epoch += 1;
        }

        uint32_t slot = (w->exported_seq == 0) ? 0U : ((w->active_slot + 1U) % NAI_VPHONE_RING_SLOTS);
        IOSurfaceRef dst = w->ring_surfaces[slot];

        if (IOSurfaceLock(src, kIOSurfaceLockReadOnly, NULL) == kIOReturnSuccess) {
            if (IOSurfaceLock(dst, 0, NULL) == kIOReturnSuccess) {
                const uint8_t *s_base = (const uint8_t *)IOSurfaceGetBaseAddress(src);
                uint8_t *d_base = (uint8_t *)IOSurfaceGetBaseAddress(dst);
                size_t s_bpr = IOSurfaceGetBytesPerRow(src);
                size_t d_bpr = IOSurfaceGetBytesPerRow(dst);
                size_t row_bytes = (size_t)sw * 4U;
                if (s_base && d_base) {
                    if (s_bpr == d_bpr) {
                        memcpy(d_base, s_base, d_bpr * (size_t)sh);
                    } else {
                        for (uint32_t y = 0; y < sh; y++) {
                            memcpy(d_base + (size_t)y * d_bpr, s_base + (size_t)y * s_bpr, row_bytes);
                        }
                    }
                }
                IOSurfaceUnlock(dst, 0, NULL);
            }
            IOSurfaceUnlock(src, kIOSurfaceLockReadOnly, NULL);
        }
        CFRelease(src);

        w->active_slot = slot;
        w->exported_seq = fc;

        out->iosurface_id = w->ring_ids[slot];
        out->active_slot = slot;
        for (int i = 0; i < NAI_VPHONE_RING_SLOTS; i++) out->surface_ids[i] = w->ring_ids[i];
        out->width = w->ring_w;
        out->height = w->ring_h;
        out->frame_seq = w->exported_seq;
        out->epoch = w->ring_epoch;
        pthread_mutex_unlock(&w->ring_mu);
        return 0;
    }
}

static atomic_int g_stop_runloop = 0;

void nai_vphone_run_main_runloop(void) {
    while (atomic_load_explicit(&g_stop_runloop, memory_order_acquire) == 0) {
        CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.05, false);
    }
}

void nai_vphone_stop_main_runloop(void) {
    atomic_store_explicit(&g_stop_runloop, 1, memory_order_release);
    CFRunLoopStop(CFRunLoopGetMain());
}

uint64_t nai_vphone_self_phys_footprint(void) {
    task_vm_info_data_t info;
    mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
    kern_return_t kr = task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&info, &count);
    return (kr == KERN_SUCCESS) ? (uint64_t)info.phys_footprint : 0ULL;
}

static void cgdata_release_iosurface(void *info, const void *data, size_t size) {
    (void)data;
    (void)size;
    IOSurfaceRef sfc = (IOSurfaceRef)info;
    if (sfc) {
        IOSurfaceUnlock(sfc, kIOSurfaceLockReadOnly, NULL);
        CFRelease(sfc);
    }
}

int nai_vphone_save_surface_png(
    uint32_t surface_id,
    const char *out_path,
    uint32_t *out_w,
    uint32_t *out_h
) {
    if (surface_id == 0 || !out_path || !out_path[0]) return -1;
    @autoreleasepool {
        IOSurfaceRef surface = IOSurfaceLookup((IOSurfaceID)surface_id);
        if (!surface) return -1;

        size_t w = IOSurfaceGetWidth(surface);
        size_t h = IOSurfaceGetHeight(surface);
        size_t bpr = IOSurfaceGetBytesPerRow(surface);
        if (w == 0 || h == 0 || bpr < w * 4) {
            CFRelease(surface);
            return -1;
        }
        if (IOSurfaceLock(surface, kIOSurfaceLockReadOnly, NULL) != kIOReturnSuccess) {
            CFRelease(surface);
            return -1;
        }
        const void *base = IOSurfaceGetBaseAddress(surface);
        if (!base) {
            IOSurfaceUnlock(surface, kIOSurfaceLockReadOnly, NULL);
            CFRelease(surface);
            return -1;
        }

        CGDataProviderRef provider =
            CGDataProviderCreateWithData(surface, base, bpr * h, cgdata_release_iosurface);
        if (!provider) {
            IOSurfaceUnlock(surface, kIOSurfaceLockReadOnly, NULL);
            CFRelease(surface);
            return -1;
        }

        CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
        CGBitmapInfo bmi =
            (CGBitmapInfo)kCGBitmapByteOrder32Little | (CGBitmapInfo)kCGImageAlphaPremultipliedFirst;
        CGImageRef img = CGImageCreate(w, h, 8, 32, bpr, cs, bmi, provider, NULL, false, kCGRenderingIntentDefault);
        CGDataProviderRelease(provider);
        CGColorSpaceRelease(cs);
        if (!img) return -1;

        CFURLRef url = CFURLCreateFromFileSystemRepresentation(
            kCFAllocatorDefault,
            (const UInt8 *)out_path,
            (CFIndex)strlen(out_path),
            false
        );
        if (!url) {
            CGImageRelease(img);
            return -1;
        }
        CGImageDestinationRef dest = CGImageDestinationCreateWithURL(url, CFSTR("public.png"), 1, NULL);
        CFRelease(url);
        if (!dest) {
            CGImageRelease(img);
            return -1;
        }

        NSDictionary *props = @{
            (__bridge NSString *)kCGImagePropertyPNGDictionary: @{
                (__bridge NSString *)kCGImagePropertyPNGCompressionFilter: @(IMAGEIO_PNG_FILTER_SUB),
            },
        };
        CGImageDestinationAddImage(dest, img, (__bridge CFDictionaryRef)props);
        bool ok = CGImageDestinationFinalize(dest);
        CFRelease(dest);
        CGImageRelease(img);

        if (!ok) return -1;
        if (out_w) *out_w = (uint32_t)w;
        if (out_h) *out_h = (uint32_t)h;
        return 0;
    }
}

void *nai_vphone_test_create_global_surface(
    uint32_t width,
    uint32_t height,
    uint8_t fill_byte,
    uint32_t *out_sid
) {
    @autoreleasepool {
        IOSurfaceRef sfc = create_global_bgra_surface(width, height);
        if (!sfc) return NULL;
        if (IOSurfaceLock(sfc, 0, NULL) == kIOReturnSuccess) {
            void *base = IOSurfaceGetBaseAddress(sfc);
            size_t bpr = IOSurfaceGetBytesPerRow(sfc);
            if (base) memset(base, fill_byte, bpr * (size_t)height);
            IOSurfaceUnlock(sfc, 0, NULL);
        }
        if (out_sid) *out_sid = (uint32_t)IOSurfaceGetID(sfc);
        return (void *)sfc;
    }
}

void nai_vphone_release_iosurface(void *sfc) {
    if (sfc) CFRelease((CFTypeRef)sfc);
}
