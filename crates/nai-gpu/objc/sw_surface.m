#import "sw_surface.h"

#import <CoreFoundation/CoreFoundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#import <IOSurface/IOSurface.h>
#import <ImageIO/ImageIO.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <pthread.h>
#import <string.h>

#define NAI_SW_RING_SLOTS 3

struct NaiSwDisplayHandle {
    pthread_mutex_t lock;
    IOSurfaceRef surfaces[NAI_SW_RING_SLOTS];
    uint32_t surface_ids[NAI_SW_RING_SLOTS];
    uint32_t width;
    uint32_t height;
    uint32_t scale_factor;
    uint64_t epoch;
    uint64_t frame_seq;
    uint64_t pts_ns;
    uint32_t active_slot;
    uint32_t next_slot;
};

static bool alloc_ring_locked(NaiSwDisplayHandle *h, uint32_t w, uint32_t h_px) {
    if (w == 0 || h_px == 0) {
        return false;
    }
    IOSurfaceRef new_surfaces[NAI_SW_RING_SLOTS] = {NULL, NULL, NULL};
    uint32_t new_ids[NAI_SW_RING_SLOTS] = {0, 0, 0};

    uint32_t bpp = 4;
    uint32_t bpr = (w * bpp + 63u) & ~63u;
    size_t alloc_sz = (size_t)bpr * (size_t)h_px;

    NSDictionary *props = @{
        (id)kIOSurfaceWidth : @(w),
        (id)kIOSurfaceHeight : @(h_px),
        (id)kIOSurfaceBytesPerElement : @(bpp),
        (id)kIOSurfaceBytesPerRow : @(bpr),
        (id)kIOSurfaceAllocSize : @(alloc_sz),
        (id)kIOSurfacePixelFormat : @((uint32_t)'BGRA'),
        (id)kIOSurfaceIsGlobal : @YES,
    };

    for (int i = 0; i < NAI_SW_RING_SLOTS; i++) {
        IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
        if (!s) {
            for (int j = 0; j < i; j++) {
                CFRelease(new_surfaces[j]);
            }
            return false;
        }
        IOSurfaceLock(s, 0, NULL);
        void *base = IOSurfaceGetBaseAddress(s);
        if (base) {
            memset(base, 0, IOSurfaceGetAllocSize(s));
        }
        IOSurfaceUnlock(s, 0, NULL);
        new_surfaces[i] = s;
        new_ids[i] = IOSurfaceGetID(s);
    }

    for (int i = 0; i < NAI_SW_RING_SLOTS; i++) {
        if (h->surfaces[i]) {
            CFRelease(h->surfaces[i]);
        }
        h->surfaces[i] = new_surfaces[i];
        h->surface_ids[i] = new_ids[i];
    }
    h->width = w;
    h->height = h_px;
    h->epoch += 1;
    h->active_slot = 0;
    h->next_slot = 0;
    return true;
}

static void fill_info_locked(NaiSwDisplayHandle *h, NaiSwFrameInfo *out) {
    if (!out) return;
    out->width = h->width;
    out->height = h->height;
    out->epoch = h->epoch;
    out->frame_seq = h->frame_seq;
    out->pts_ns = h->pts_ns;
    out->active_slot = h->active_slot;
    for (int i = 0; i < NAI_SW_RING_SLOTS; i++) {
        out->surface_ids[i] = h->surface_ids[i];
    }
    out->scale_factor = h->scale_factor;
}

NaiSwDisplayHandle *nai_sw_surface_create(uint32_t width, uint32_t height, uint32_t scale_factor) {
    @autoreleasepool {
        NaiSwDisplayHandle *h = (NaiSwDisplayHandle *)calloc(1, sizeof(NaiSwDisplayHandle));
        if (!h) return NULL;
        pthread_mutex_init(&h->lock, NULL);
        h->scale_factor = scale_factor ? scale_factor : 1;
        if (!alloc_ring_locked(h, width ? width : 1280, height ? height : 800)) {
            pthread_mutex_destroy(&h->lock);
            free(h);
            return NULL;
        }
        return h;
    }
}

void nai_sw_surface_destroy(NaiSwDisplayHandle *h) {
    if (!h) return;
    pthread_mutex_lock(&h->lock);
    for (int i = 0; i < NAI_SW_RING_SLOTS; i++) {
        if (h->surfaces[i]) {
            CFRelease(h->surfaces[i]);
            h->surfaces[i] = NULL;
        }
    }
    pthread_mutex_unlock(&h->lock);
    pthread_mutex_destroy(&h->lock);
    free(h);
}

bool nai_sw_surface_resize(
    NaiSwDisplayHandle *h,
    uint32_t width,
    uint32_t height,
    uint32_t scale_factor,
    NaiSwFrameInfo *out_info
) {
    if (!h || width == 0 || height == 0) return false;
    @autoreleasepool {
        pthread_mutex_lock(&h->lock);
        if (scale_factor > 0) {
            h->scale_factor = scale_factor;
        }
        bool ok = true;
        if (h->width != width || h->height != height) {
            ok = alloc_ring_locked(h, width, height);
        }
        if (ok) {
            fill_info_locked(h, out_info);
        }
        pthread_mutex_unlock(&h->lock);
        return ok;
    }
}

bool nai_sw_surface_present_bgra(
    NaiSwDisplayHandle *h,
    const uint8_t *bgra_pixels,
    uint32_t width,
    uint32_t height,
    uint32_t src_stride_bytes,
    uint64_t pts_ns,
    NaiSwFrameInfo *out_info
) {
    if (!h || !bgra_pixels || width == 0 || height == 0) return false;
    @autoreleasepool {
        pthread_mutex_lock(&h->lock);
        if (h->width != width || h->height != height) {
            if (!alloc_ring_locked(h, width, height)) {
                pthread_mutex_unlock(&h->lock);
                return false;
            }
        }
        uint32_t slot = h->next_slot % NAI_SW_RING_SLOTS;
        h->next_slot = (slot + 1) % NAI_SW_RING_SLOTS;
        IOSurfaceRef s = h->surfaces[slot];
        if (!s) {
            pthread_mutex_unlock(&h->lock);
            return false;
        }
        IOSurfaceLock(s, 0, NULL);
        uint8_t *dst = (uint8_t *)IOSurfaceGetBaseAddress(s);
        size_t dst_stride = IOSurfaceGetBytesPerRow(s);
        size_t row_bytes = (size_t)width * 4;
        if (dst) {
            for (uint32_t y = 0; y < height; y++) {
                memcpy(dst + (size_t)y * dst_stride, bgra_pixels + (size_t)y * src_stride_bytes, row_bytes);
            }
        }
        IOSurfaceUnlock(s, 0, NULL);

        h->active_slot = slot;
        h->frame_seq += 1;
        h->pts_ns = pts_ns;
        fill_info_locked(h, out_info);
        pthread_mutex_unlock(&h->lock);
        return true;
    }
}

bool nai_sw_surface_get_info(NaiSwDisplayHandle *h, NaiSwFrameInfo *out_info) {
    if (!h || !out_info) return false;
    pthread_mutex_lock(&h->lock);
    fill_info_locked(h, out_info);
    pthread_mutex_unlock(&h->lock);
    return true;
}

bool nai_sw_surface_capture_png(
    NaiSwDisplayHandle *h,
    const char *path_utf8,
    uint32_t *out_width,
    uint32_t *out_height,
    char *err_buf,
    size_t err_buf_len
) {
    if (!h || !path_utf8) return false;
    @autoreleasepool {
        pthread_mutex_lock(&h->lock);
        IOSurfaceRef s = h->surfaces[h->active_slot % NAI_SW_RING_SLOTS];
        uint32_t w = h->width;
        uint32_t h_px = h->height;
        if (!s || w == 0 || h_px == 0) {
            pthread_mutex_unlock(&h->lock);
            if (err_buf && err_buf_len) snprintf(err_buf, err_buf_len, "no active software display surface");
            return false;
        }
        IOSurfaceLock(s, kIOSurfaceLockReadOnly, NULL);
        const void *base = IOSurfaceGetBaseAddress(s);
        size_t bpr = IOSurfaceGetBytesPerRow(s);
        size_t total = bpr * h_px;
        NSData *copy = base ? [NSData dataWithBytes:base length:total] : nil;
        IOSurfaceUnlock(s, kIOSurfaceLockReadOnly, NULL);
        pthread_mutex_unlock(&h->lock);

        if (!copy) {
            if (err_buf && err_buf_len) snprintf(err_buf, err_buf_len, "failed to copy IOSurface pixels");
            return false;
        }

        CGColorSpaceRef cs = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
        CGDataProviderRef dp = CGDataProviderCreateWithCFData((__bridge CFDataRef)copy);
        CGImageRef img = CGImageCreate(
            w, h_px, 8, 32, bpr, cs,
            (CGBitmapInfo)(kCGBitmapByteOrder32Little | kCGImageAlphaNoneSkipFirst),
            dp, NULL, false, kCGRenderingIntentDefault
        );
        CGDataProviderRelease(dp);
        CGColorSpaceRelease(cs);
        if (!img) {
            if (err_buf && err_buf_len) snprintf(err_buf, err_buf_len, "CGImageCreate failed");
            return false;
        }

        NSString *nsPath = [NSString stringWithUTF8String:path_utf8];
        NSURL *url = [NSURL fileURLWithPath:nsPath];
        CFStringRef pngType = (__bridge CFStringRef)UTTypePNG.identifier;
        CGImageDestinationRef dest = CGImageDestinationCreateWithURL((__bridge CFURLRef)url, pngType, 1, NULL);
        if (!dest) {
            CGImageRelease(img);
            if (err_buf && err_buf_len) snprintf(err_buf, err_buf_len, "CGImageDestinationCreateWithURL failed");
            return false;
        }
        CGImageDestinationAddImage(dest, img, NULL);
        bool ok = CGImageDestinationFinalize(dest);
        CFRelease(dest);
        CGImageRelease(img);
        if (!ok) {
            if (err_buf && err_buf_len) snprintf(err_buf, err_buf_len, "CGImageDestinationFinalize failed");
            return false;
        }
        if (out_width) *out_width = w;
        if (out_height) *out_height = h_px;
        return true;
    }
}
