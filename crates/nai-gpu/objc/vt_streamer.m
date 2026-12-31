/* Zero-copy Apple Silicon VideoToolbox hardware H.264/HEVC encoder (picked & generalized from
 * PR #10 `1d49ed7d`) and hardware BGRA-IOSurface decoder for `nai-gpu`. */

#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <IOSurface/IOSurface.h>
#import <VideoToolbox/VideoToolbox.h>
#import <dispatch/dispatch.h>
#import <mach/mach_time.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "vt_streamer.h"

struct nai_vt_screen_encoder {
    VTCompressionSessionRef vt;
    VTPixelTransferSessionRef transfer;
    uint32_t codec_tag;
    uint32_t src_w;
    uint32_t src_h;
    uint32_t box_w;
    uint32_t box_h;
    uint32_t out_w;
    uint32_t out_h;
    uint32_t fps;
    uint32_t bitrate;
    uint64_t session_seq;
    uint64_t frame_idx;
    uint64_t start_ticks;
    uint32_t last_surface_id;
    uint64_t last_surface_seed;
    bool sent_record;
    bool software;
    uint32_t software_limit;
};

static uint64_t vt_ticks_to_us(uint64_t ticks) {
    static mach_timebase_info_data_t tb = {0, 0};
    if (tb.denom == 0) mach_timebase_info(&tb);
    return (ticks * (uint64_t)tb.numer) / ((uint64_t)tb.denom * 1000ULL);
}

static void vt_compute_output_dims(
    uint32_t src_w,
    uint32_t src_h,
    uint32_t box_w,
    uint32_t box_h,
    uint32_t *out_w,
    uint32_t *out_h
) {
    if (src_w == 0 || src_h == 0) {
        *out_w = 2;
        *out_h = 2;
        return;
    }
    double scale = 1.0;
    if (box_w > 0 && src_w > box_w) {
        double sw = (double)box_w / (double)src_w;
        if (sw < scale) scale = sw;
    }
    if (box_h > 0 && src_h > box_h) {
        double sh = (double)box_h / (double)src_h;
        if (sh < scale) scale = sh;
    }
    uint32_t w = (uint32_t)((double)src_w * scale + 0.5);
    uint32_t h = (uint32_t)((double)src_h * scale + 0.5);
    w &= ~1u;
    h &= ~1u;
    if (w < 2) w = 2;
    if (h < 2) h = 2;
    *out_w = w;
    *out_h = h;
}

// Hardware sessions can start successfully and fail on their first frame.
// Reserve a CPU slot only on failure. Keep it until the stream closes or
// changes codec, avoiding repeated hardware probes and extra keyframes.
static _Atomic uint32_t vt_software_sessions;

void nai_vt_encoder_allow_h264_fallback(nai_vt_screen_encoder_t *e, uint32_t slots) {
    e->software_limit = slots;
}

static void vt_release_software(nai_vt_screen_encoder_t *e) {
    if (e->software) {
        atomic_fetch_sub_explicit(&vt_software_sessions, 1, memory_order_relaxed);
        e->software = false;
    }
}

static bool vt_hardware_failure(OSStatus failure) {
    return failure == kVTSessionMalfunctionErr || failure == kVTVideoEncoderMalfunctionErr
        || failure == kVTVideoEncoderNotAvailableNowErr;
}

static bool vt_session_broken(OSStatus failure) {
    return failure == kVTInvalidSessionErr || vt_hardware_failure(failure);
}

static bool vt_reserve_software(nai_vt_screen_encoder_t *e, uint32_t codec, OSStatus failure) {
    if (codec != 0 || !e->software_limit || e->software || !vt_hardware_failure(failure)) return false;
    uint32_t used = atomic_load_explicit(&vt_software_sessions, memory_order_relaxed);
    while (used < e->software_limit) {
        if (atomic_compare_exchange_weak_explicit(&vt_software_sessions, &used, used + 1,
                                                 memory_order_relaxed, memory_order_relaxed)) {
            fprintf(stderr, "nai-vt: trying H.264 software after hardware error %d (slot %u/%u)\n",
                    (int)failure, used + 1, e->software_limit);
            e->software = true;
            return true;
        }
    }
    return false;
}

static void vt_encoder_reset_session(nai_vt_screen_encoder_t *e) {
    if (e->vt) {
        VTCompressionSessionInvalidate(e->vt);
        CFRelease(e->vt);
        e->vt = NULL;
    }
    if (e->transfer) {
        VTPixelTransferSessionInvalidate(e->transfer);
        CFRelease(e->transfer);
        e->transfer = NULL;
    }
}

nai_vt_screen_encoder_t *nai_vt_encoder_create(void) {
    nai_vt_screen_encoder_t *e = calloc(1, sizeof(*e));
    if (e) e->start_ticks = mach_absolute_time();
    return e;
}

void nai_vt_encoder_destroy(nai_vt_screen_encoder_t *e) {
    if (!e) return;
    vt_encoder_reset_session(e);
    vt_release_software(e);
    free(e);
}

void nai_vt_encode_out_free(nai_vt_encode_out_t *out) {
    if (!out) return;
    free(out->payload_ptr);
    free(out->record_ptr);
    out->payload_ptr = NULL;
    out->record_ptr = NULL;
}

static int vt_try_session(
    nai_vt_screen_encoder_t *e,
    uint32_t src_w,
    uint32_t src_h,
    uint32_t codec_tag,
    uint32_t box_w,
    uint32_t box_h,
    uint32_t fps,
    uint32_t bitrate,
    char *err_buf,
    size_t err_cap
) {
    bool need_reopen = (e->vt == NULL)
        || (e->codec_tag != codec_tag)
        || (e->src_w != src_w)
        || (e->src_h != src_h)
        || (e->box_w != box_w)
        || (e->box_h != box_h);

    if (!need_reopen) {
        if (e->bitrate != bitrate && bitrate > 0) {
            e->bitrate = bitrate;
            CFNumberRef brNum = CFNumberCreate(NULL, kCFNumberIntType, &bitrate);
            VTSessionSetProperty(e->vt, kVTCompressionPropertyKey_AverageBitRate, brNum);
            CFRelease(brNum);
        }
        if (e->fps != fps && fps > 0) {
            e->fps = fps;
            CFNumberRef fpsNum = CFNumberCreate(NULL, kCFNumberIntType, &fps);
            VTSessionSetProperty(e->vt, kVTCompressionPropertyKey_ExpectedFrameRate, fpsNum);
            CFRelease(fpsNum);
        }
        return 0;
    }

    vt_encoder_reset_session(e);
    uint32_t out_w = 0, out_h = 0;
    vt_compute_output_dims(src_w, src_h, box_w, box_h, &out_w, &out_h);

    OSStatus trc = VTPixelTransferSessionCreate(NULL, &e->transfer);
    if (trc != noErr || !e->transfer) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "VTPixelTransferSessionCreate failed: %d", (int)trc);
        return -1;
    }
    VTSessionSetProperty(e->transfer, kVTPixelTransferPropertyKey_ScalingMode, kVTScalingMode_Normal);

    NSDictionary *spec = e->software ? @{
        (__bridge NSString *)kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder: @NO,
    } : @{
        (__bridge NSString *)kVTVideoEncoderSpecification_EnableLowLatencyRateControl: @YES,
        (__bridge NSString *)kVTVideoEncoderSpecification_RequireHardwareAcceleratedVideoEncoder: @YES,
    };
    NSDictionary *pbAttrs = @{
        (__bridge NSString *)kCVPixelBufferPixelFormatTypeKey: @(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange),
        (__bridge NSString *)kCVPixelBufferWidthKey: @(out_w),
        (__bridge NSString *)kCVPixelBufferHeightKey: @(out_h),
        (__bridge NSString *)kCVPixelBufferIOSurfacePropertiesKey: @{},
    };
    CMVideoCodecType cmCodec = (codec_tag == 1) ? kCMVideoCodecType_HEVC : kCMVideoCodecType_H264;
    OSStatus vrc = VTCompressionSessionCreate(
        NULL,
        (int32_t)out_w,
        (int32_t)out_h,
        cmCodec,
        (__bridge CFDictionaryRef)spec,
        (__bridge CFDictionaryRef)pbAttrs,
        NULL,
        NULL,
        NULL,
        &e->vt
    );
    if (vrc != noErr || !e->vt) {
        vt_encoder_reset_session(e);
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "VTCompressionSessionCreate failed: %d", (int)vrc);
        return vrc ? vrc : -1;
    }
    VTSessionSetProperty(e->vt, kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse);
    VTSessionSetProperty(e->vt, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue);
    VTSessionSetProperty(
        e->vt,
        kVTCompressionPropertyKey_ProfileLevel,
        (codec_tag == 1) ? kVTProfileLevel_HEVC_Main_AutoLevel : kVTProfileLevel_H264_High_AutoLevel
    );
    int max_kf = 36000;
    CFNumberRef mkf = CFNumberCreate(NULL, kCFNumberIntType, &max_kf);
    CFNumberRef fpsNum = CFNumberCreate(NULL, kCFNumberIntType, &fps);
    CFNumberRef brNum = CFNumberCreate(NULL, kCFNumberIntType, &bitrate);
    VTSessionSetProperty(e->vt, kVTCompressionPropertyKey_MaxKeyFrameInterval, mkf);
    VTSessionSetProperty(e->vt, kVTCompressionPropertyKey_ExpectedFrameRate, fpsNum);
    VTSessionSetProperty(e->vt, kVTCompressionPropertyKey_AverageBitRate, brNum);
    CFRelease(mkf);
    CFRelease(fpsNum);
    CFRelease(brNum);
    vrc = VTCompressionSessionPrepareToEncodeFrames(e->vt);
    if (vrc != noErr) {
        vt_encoder_reset_session(e);
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "VTCompressionSessionPrepare failed: %d", (int)vrc);
        return vrc;
    }

    e->codec_tag = codec_tag;
    e->src_w = src_w;
    e->src_h = src_h;
    e->box_w = box_w;
    e->box_h = box_h;
    e->out_w = out_w;
    e->out_h = out_h;
    e->fps = fps;
    e->bitrate = bitrate;
    e->session_seq += 1;
    e->sent_record = false;
    e->frame_idx = 0;
    return 0;
}

static int vt_encoder_ensure_session(
    nai_vt_screen_encoder_t *e,
    uint32_t src_w, uint32_t src_h, uint32_t codec_tag,
    uint32_t box_w, uint32_t box_h, uint32_t fps, uint32_t bitrate,
    char *err_buf, size_t err_cap
) {
    if (codec_tag != 0 && e->software) {
        vt_encoder_reset_session(e);
        vt_release_software(e);
    }
    int rc = vt_try_session(e, src_w, src_h, codec_tag, box_w, box_h, fps, bitrate, err_buf, err_cap);
    if (rc && vt_reserve_software(e, codec_tag, rc)) {
        vt_encoder_reset_session(e);
        if (err_buf && err_cap) err_buf[0] = '\0';
        rc = vt_try_session(e, src_w, src_h, codec_tag, box_w, box_h, fps, bitrate, err_buf, err_cap);
    }
    if (rc) vt_release_software(e);
    return rc ? -1 : 0;
}

static int vt_try_pixel_buffer(
    nai_vt_screen_encoder_t *e,
    CVPixelBufferRef src_pb,
    uint32_t src_w,
    uint32_t src_h,
    uint32_t codec_tag,
    bool force_key,
    uint32_t surface_id,
    uint64_t combined_seq,
    nai_vt_encode_out_t *out,
    char *err_buf,
    size_t err_cap
) {
    CVPixelBufferPoolRef pool = VTCompressionSessionGetPixelBufferPool(e->vt);
    CVPixelBufferRef dst_pb = NULL;
    CVReturn cvr = pool ? CVPixelBufferPoolCreatePixelBuffer(NULL, pool, &dst_pb) : kCVReturnError;
    if (cvr != kCVReturnSuccess || !dst_pb) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "CVPixelBufferPoolCreatePixelBuffer failed: %d", (int)cvr);
        return -1;
    }

    OSStatus xfer = VTPixelTransferSessionTransferImage(e->transfer, src_pb, dst_pb);
    if (xfer != noErr) {
        CFRelease(dst_pb);
        if (vt_session_broken(xfer)) {
            vt_encoder_reset_session(e);
        }
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "VTPixelTransferSessionTransferImage failed: %d", (int)xfer);
        return -1;
    }

    bool req_key = force_key || !e->sent_record;
    NSDictionary *frameProps = req_key ? @{ (__bridge NSString *)kVTEncodeFrameOptionKey_ForceKeyFrame: @YES } : nil;
    CMTime pts = CMTimeMake(e->frame_idx++, (int32_t)(e->fps > 0 ? e->fps : 30));

    // VT can finish after a failed flush or the deadline. Keep any late
    // sample owned by the block and only read its data after a signal.
    __block OSStatus cb_status = noErr;
    __block id buffer = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);

    OSStatus enc_rc = VTCompressionSessionEncodeFrameWithOutputHandler(
        e->vt,
        dst_pb,
        pts,
        kCMTimeInvalid,
        (__bridge CFDictionaryRef)frameProps,
        NULL,
        ^(OSStatus status, VTEncodeInfoFlags infoFlags, CMSampleBufferRef sbuf) {
            (void)infoFlags;
            cb_status = status;
            if (status == noErr && sbuf) buffer = (__bridge id)sbuf;
            dispatch_semaphore_signal(sem);
        }
    );
    CFRelease(dst_pb);
    if (enc_rc == noErr) enc_rc = VTCompressionSessionCompleteFrames(e->vt, pts);
    if (enc_rc != noErr) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "VT encode failed: enc=%d", (int)enc_rc);
        return enc_rc;
    }
    bool done = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 2LL * NSEC_PER_SEC)) == 0;
    if (done && cb_status != noErr) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "VT encode failed: cb=%d", (int)cb_status);
        return cb_status;
    }
    if (!done || !buffer) {
        // A late frame may be a reference for the next one.
        if (!done) e->sent_record = false;
        out->status = 2; /* dropped */
        out->session_seq = e->session_seq;
        out->out_w = e->out_w;
        out->out_h = e->out_h;
        out->src_w = src_w;
        out->src_h = src_h;
        return 0;
    }
    CMSampleBufferRef sample = (__bridge_retained CMSampleBufferRef)buffer;

    CMBlockBufferRef block = CMSampleBufferGetDataBuffer(sample);
    if (!block) {
        CFRelease(sample);
        out->status = 2;
        return 0;
    }
    size_t data_len = CMBlockBufferGetDataLength(block);
    uint8_t *payload = malloc(data_len ? data_len : 1);
    if (!payload) {
        CFRelease(sample);
        return -1;
    }
    if (data_len > 0) {
        OSStatus copy_rc = CMBlockBufferCopyDataBytes(block, 0, data_len, payload);
        if (copy_rc != kCMBlockBufferNoErr) {
            free(payload);
            CFRelease(sample);
            if (err_buf && err_cap) snprintf(err_buf, err_cap, "CMBlockBufferCopyDataBytes failed: %d", (int)copy_rc);
            return -1;
        }
    }

    bool is_key = true;
    CFArrayRef attach_arr = CMSampleBufferGetSampleAttachmentsArray(sample, false);
    if (attach_arr && CFArrayGetCount(attach_arr) > 0) {
        CFDictionaryRef dict = (CFDictionaryRef)CFArrayGetValueAtIndex(attach_arr, 0);
        if (dict) {
            CFBooleanRef not_sync = (CFBooleanRef)CFDictionaryGetValue(dict, kCMSampleAttachmentKey_NotSync);
            if (not_sync == kCFBooleanTrue) is_key = false;
        }
    }

    uint8_t *rec_buf = NULL;
    size_t rec_len = 0;
    if (is_key) {
        CMFormatDescriptionRef fmt = CMSampleBufferGetFormatDescription(sample);
        if (fmt) {
            NSDictionary *atoms = (__bridge NSDictionary *)CMFormatDescriptionGetExtension(
                fmt,
                kCMFormatDescriptionExtension_SampleDescriptionExtensionAtoms
            );
            NSData *atomData = atoms[(codec_tag == 1) ? @"hvcC" : @"avcC"];
            if (atomData && atomData.length > 0) {
                rec_len = atomData.length;
                rec_buf = malloc(rec_len);
                if (rec_buf) memcpy(rec_buf, atomData.bytes, rec_len);
            }
        }
    }
    CFRelease(sample);

    e->last_surface_id = surface_id;
    e->last_surface_seed = combined_seq;
    if (rec_buf && rec_len > 0) e->sent_record = true;

    out->status = 0;
    out->session_seq = e->session_seq;
    out->is_key = is_key;
    out->out_w = e->out_w;
    out->out_h = e->out_h;
    out->src_w = src_w;
    out->src_h = src_h;
    out->pts_us = vt_ticks_to_us(mach_absolute_time() - e->start_ticks);
    out->payload_ptr = payload;
    out->payload_len = data_len;
    out->record_ptr = rec_buf;
    out->record_len = rec_len;
    return 0;
}

static int vt_encoder_encode_pixel_buffer(
    nai_vt_screen_encoder_t *e, CVPixelBufferRef src_pb,
    uint32_t src_w, uint32_t src_h, uint32_t codec_tag, bool force_key,
    uint32_t surface_id, uint64_t combined_seq,
    nai_vt_encode_out_t *out, char *err_buf, size_t err_cap
) {
    int rc = vt_try_pixel_buffer(e, src_pb, src_w, src_h, codec_tag, force_key, surface_id,
                                 combined_seq, out, err_buf, err_cap);
    if (rc && vt_reserve_software(e, codec_tag, rc)) {
        // Re-encode the same input with a fresh session, codec record and IDR.
        vt_encoder_reset_session(e);
        if (err_buf && err_cap) err_buf[0] = '\0';
        if (vt_encoder_ensure_session(e, src_w, src_h, codec_tag, e->box_w, e->box_h,
                                      e->fps, e->bitrate, err_buf, err_cap) != 0) return -1;
        rc = vt_try_pixel_buffer(e, src_pb, src_w, src_h, codec_tag, true, surface_id,
                                  combined_seq, out, err_buf, err_cap);
    }
    if (rc) {
        e->sent_record = false;
        if (e->software) {
            vt_encoder_reset_session(e);
            vt_release_software(e);
        } else if (vt_session_broken((OSStatus)rc)) {
            vt_encoder_reset_session(e);
        }
    }
    return rc ? -1 : 0;
}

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
) {
    memset(out, 0, sizeof(*out));
    if (!e || surface_id == 0) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "display_unavailable: surface_id is 0");
        return -1;
    }

    @autoreleasepool {
        IOSurfaceRef surface = IOSurfaceLookup((IOSurfaceID)surface_id);
        if (!surface) {
            if (err_buf && err_cap) snprintf(err_buf, err_cap, "display_unavailable: IOSurfaceLookup(%u) returned NULL", surface_id);
            return -1;
        }
        uint32_t src_w = (uint32_t)IOSurfaceGetWidth(surface);
        uint32_t src_h = (uint32_t)IOSurfaceGetHeight(surface);
        uint32_t seed = IOSurfaceGetSeed(surface);
        uint64_t combined_seq = ((uint64_t)seed << 32) ^ frame_seq;

        bool need_reopen = (e->vt == NULL)
            || (e->codec_tag != codec_tag)
            || (e->src_w != src_w)
            || (e->src_h != src_h)
            || (e->box_w != box_w)
            || (e->box_h != box_h);

        if (!need_reopen && !force_key && e->sent_record
            && e->last_surface_id == surface_id
            && e->last_surface_seed == combined_seq) {
            vt_encoder_ensure_session(e, src_w, src_h, codec_tag, box_w, box_h, fps, bitrate, err_buf, err_cap);
            CFRelease(surface);
            out->status = 1; /* unchanged */
            out->session_seq = e->session_seq;
            out->out_w = e->out_w;
            out->out_h = e->out_h;
            out->src_w = src_w;
            out->src_h = src_h;
            return 0;
        }

        if (vt_encoder_ensure_session(e, src_w, src_h, codec_tag, box_w, box_h, fps, bitrate, err_buf, err_cap) != 0) {
            CFRelease(surface);
            return -1;
        }

        CVPixelBufferRef src_pb = NULL;
        CVReturn cvr = CVPixelBufferCreateWithIOSurface(NULL, surface, NULL, &src_pb);
        CFRelease(surface);
        if (cvr != kCVReturnSuccess || !src_pb) {
            if (err_buf && err_cap) snprintf(err_buf, err_cap, "CVPixelBufferCreateWithIOSurface failed: %d", (int)cvr);
            return -1;
        }

        int rc = vt_encoder_encode_pixel_buffer(
            e, src_pb, src_w, src_h, codec_tag, force_key, surface_id, combined_seq, out, err_buf, err_cap
        );
        CFRelease(src_pb);
        return rc;
    }
}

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
) {
    memset(out, 0, sizeof(*out));
    if (!e || !ptr || src_w == 0 || src_h == 0 || stride < src_w * 4 || len < (size_t)stride * (size_t)src_h) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "invalid SHM frame buffer dimensions");
        return -1;
    }

    @autoreleasepool {
        bool need_reopen = (e->vt == NULL)
            || (e->codec_tag != codec_tag)
            || (e->src_w != src_w)
            || (e->src_h != src_h)
            || (e->box_w != box_w)
            || (e->box_h != box_h);

        if (!need_reopen && !force_key && e->sent_record
            && e->last_surface_id == 0
            && e->last_surface_seed == frame_seq) {
            vt_encoder_ensure_session(e, src_w, src_h, codec_tag, box_w, box_h, fps, bitrate, err_buf, err_cap);
            out->status = 1; /* unchanged */
            out->session_seq = e->session_seq;
            out->out_w = e->out_w;
            out->out_h = e->out_h;
            out->src_w = src_w;
            out->src_h = src_h;
            return 0;
        }

        if (vt_encoder_ensure_session(e, src_w, src_h, codec_tag, box_w, box_h, fps, bitrate, err_buf, err_cap) != 0) {
            return -1;
        }
        OSType cv_fmt = (pixel_format == 1) ? kCVPixelFormatType_32RGBA : kCVPixelFormatType_32BGRA;
        CVPixelBufferRef src_pb = NULL;
        CVReturn cvr = CVPixelBufferCreateWithBytes(
            NULL,
            src_w,
            src_h,
            cv_fmt,
            (void *)ptr,
            stride,
            NULL,
            NULL,
            NULL,
            &src_pb
        );
        if (cvr != kCVReturnSuccess || !src_pb) {
            if (err_buf && err_cap) snprintf(err_buf, err_cap, "CVPixelBufferCreateWithBytes failed: %d", (int)cvr);
            return -1;
        }
        int rc = vt_encoder_encode_pixel_buffer(
            e, src_pb, src_w, src_h, codec_tag, force_key, 0, frame_seq, out, err_buf, err_cap
        );
        CFRelease(src_pb);
        return rc;
    }
}

/* ============================================================================
 * Hardware VideoToolbox Decoder -> 3-slot Global BGRA IOSurface Ring
 * ============================================================================ */

struct nai_vt_screen_decoder {
    VTDecompressionSessionRef vt;
    VTPixelTransferSessionRef transfer;
    CMVideoFormatDescriptionRef fmt;
    uint32_t codec_tag;
    uint32_t width;
    uint32_t height;
    uint8_t *last_record;
    size_t last_record_len;
    /* Fixed 3-slot global BGRA IOSurface ring allocated ONCE per (ring_w, ring_h) so MetalWindow
     * maps MTLTextures once per resolution epoch instead of rebuilding textures every frame! */
    CVPixelBufferRef ring_pbs[NAI_PVG_RING_SLOTS];
    uint32_t ring_ids[NAI_PVG_RING_SLOTS];
    uint32_t ring_w;
    uint32_t ring_h;
    uint32_t next_slot;
    uint64_t epoch;
    uint64_t frame_seq;
};

static void vt_decoder_free_ring(nai_vt_screen_decoder_t *d) {
    for (int i = 0; i < NAI_PVG_RING_SLOTS; i++) {
        if (d->ring_pbs[i]) {
            CFRelease(d->ring_pbs[i]);
            d->ring_pbs[i] = NULL;
        }
        d->ring_ids[i] = 0;
    }
    d->ring_w = 0;
    d->ring_h = 0;
    d->next_slot = 0;
}

static int vt_decoder_ensure_ring(
    nai_vt_screen_decoder_t *d,
    uint32_t out_w,
    uint32_t out_h,
    char *err_buf,
    size_t err_cap
) {
    if (d->ring_w == out_w && d->ring_h == out_h && d->ring_pbs[0] != NULL) {
        return 0;
    }
    vt_decoder_free_ring(d);
    if (!d->transfer) {
        OSStatus trc = VTPixelTransferSessionCreate(NULL, &d->transfer);
        if (trc != noErr || !d->transfer) {
            if (err_buf && err_cap) snprintf(err_buf, err_cap, "decoder VTPixelTransferSessionCreate failed: %d", (int)trc);
            return -1;
        }
    }
    NSDictionary *surfProps = @{
        (__bridge NSString *)kIOSurfaceWidth: @(out_w),
        (__bridge NSString *)kIOSurfaceHeight: @(out_h),
        (__bridge NSString *)kIOSurfaceBytesPerElement: @(4),
        (__bridge NSString *)kIOSurfacePixelFormat: @(kCVPixelFormatType_32BGRA),
        (__bridge NSString *)kIOSurfaceIsGlobal: @YES,
    };
    for (int i = 0; i < NAI_PVG_RING_SLOTS; i++) {
        IOSurfaceRef surf = IOSurfaceCreate((__bridge CFDictionaryRef)surfProps);
        if (!surf) {
            vt_decoder_free_ring(d);
            if (err_buf && err_cap) snprintf(err_buf, err_cap, "IOSurfaceCreate(%ux%u) failed", out_w, out_h);
            return -1;
        }
        uint32_t sid = (uint32_t)IOSurfaceGetID(surf);
        CVPixelBufferRef pb = NULL;
        CVReturn cvr = CVPixelBufferCreateWithIOSurface(NULL, surf, NULL, &pb);
        CFRelease(surf);
        if (cvr != kCVReturnSuccess || !pb || sid == 0) {
            if (pb) CFRelease(pb);
            vt_decoder_free_ring(d);
            if (err_buf && err_cap) snprintf(err_buf, err_cap, "CVPixelBufferCreateWithIOSurface failed: %d", (int)cvr);
            return -1;
        }
        d->ring_pbs[i] = pb;
        d->ring_ids[i] = sid;
    }
    d->ring_w = out_w;
    d->ring_h = out_h;
    d->epoch += 1;
    return 0;
}

static void vt_decoder_reset_session(nai_vt_screen_decoder_t *d) {
    if (d->vt) {
        VTDecompressionSessionInvalidate(d->vt);
        CFRelease(d->vt);
        d->vt = NULL;
    }
    if (d->fmt) {
        CFRelease(d->fmt);
        d->fmt = NULL;
    }
    free(d->last_record);
    d->last_record = NULL;
    d->last_record_len = 0;
}

nai_vt_screen_decoder_t *nai_vt_decoder_create(void) {
    nai_vt_screen_decoder_t *d = calloc(1, sizeof(*d));
    if (d) d->epoch = 1;
    return d;
}

void nai_vt_decoder_destroy(nai_vt_screen_decoder_t *d) {
    if (!d) return;
    vt_decoder_reset_session(d);
    if (d->transfer) {
        VTPixelTransferSessionInvalidate(d->transfer);
        CFRelease(d->transfer);
        d->transfer = NULL;
    }
    vt_decoder_free_ring(d);
    free(d);
}

static int vt_decoder_reconfigure(
    nai_vt_screen_decoder_t *d,
    uint32_t codec_tag,
    uint32_t width,
    uint32_t height,
    const uint8_t *record_ptr,
    size_t record_len,
    char *err_buf,
    size_t err_cap
) {
    vt_decoder_reset_session(d);
    if (!record_ptr || record_len == 0) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "missing avcC/hvcC decoder config record");
        return -1;
    }

    NSData *recData = [NSData dataWithBytes:record_ptr length:record_len];
    NSString *atomKey = (codec_tag == 1) ? @"hvcC" : @"avcC";
    NSDictionary *ext = @{
        (__bridge NSString *)kCMFormatDescriptionExtension_SampleDescriptionExtensionAtoms: @{
            atomKey: recData,
        },
    };
    CMVideoCodecType cmCodec = (codec_tag == 1) ? kCMVideoCodecType_HEVC : kCMVideoCodecType_H264;
    OSStatus frc = CMVideoFormatDescriptionCreate(
        NULL,
        cmCodec,
        (int32_t)width,
        (int32_t)height,
        (__bridge CFDictionaryRef)ext,
        &d->fmt
    );
    if (frc != noErr || !d->fmt) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "CMVideoFormatDescriptionCreate failed: %d", (int)frc);
        return -1;
    }

    /* Decode natively to hardware NV12 IOSurface, then hardware-blit via VTPixelTransferSession
     * into our fixed 3-slot global BGRA IOSurface ring so epoch stays constant at steady state. */
    NSDictionary *dstAttrs = @{
        (__bridge NSString *)kCVPixelBufferPixelFormatTypeKey: @(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange),
        (__bridge NSString *)kCVPixelBufferIOSurfacePropertiesKey: @{},
    };
    NSDictionary *decSpec = @{
        (__bridge NSString *)kVTVideoDecoderSpecification_EnableHardwareAcceleratedVideoDecoder: @YES,
    };
    OSStatus vrc = VTDecompressionSessionCreate(
        NULL,
        d->fmt,
        (__bridge CFDictionaryRef)decSpec,
        (__bridge CFDictionaryRef)dstAttrs,
        NULL,
        &d->vt
    );
    if (vrc != noErr || !d->vt) {
        vt_decoder_reset_session(d);
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "VTDecompressionSessionCreate failed: %d", (int)vrc);
        return -1;
    }
    VTSessionSetProperty(d->vt, kVTDecompressionPropertyKey_RealTime, kCFBooleanTrue);

    d->codec_tag = codec_tag;
    d->width = width;
    d->height = height;
    d->last_record = malloc(record_len);
    if (d->last_record) {
        memcpy(d->last_record, record_ptr, record_len);
        d->last_record_len = record_len;
    }
    return 0;
}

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
) {
    memset(out_info, 0, sizeof(*out_info));
    if (!d || !payload_ptr || payload_len == 0) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "empty encoded frame payload");
        return -1;
    }

    @autoreleasepool {
        bool record_changed = (record_ptr && record_len > 0)
            && (d->last_record_len != record_len
                || !d->last_record
                || memcmp(d->last_record, record_ptr, record_len) != 0);
        if (!d->vt || d->codec_tag != codec_tag || d->width != width || d->height != height || record_changed) {
            if (vt_decoder_reconfigure(d, codec_tag, width, height, record_ptr, record_len, err_buf, err_cap) != 0) {
                return -1;
            }
        }

        CMBlockBufferRef block = NULL;
        OSStatus brc = CMBlockBufferCreateWithMemoryBlock(
            NULL,
            NULL,
            payload_len,
            NULL,
            NULL,
            0,
            payload_len,
            0,
            &block
        );
        if (brc != kCMBlockBufferNoErr || !block) {
            if (err_buf && err_cap) snprintf(err_buf, err_cap, "CMBlockBufferCreate failed: %d", (int)brc);
            return -1;
        }
        brc = CMBlockBufferReplaceDataBytes(payload_ptr, block, 0, payload_len);
        if (brc != kCMBlockBufferNoErr) {
            CFRelease(block);
            if (err_buf && err_cap) snprintf(err_buf, err_cap, "CMBlockBufferReplaceDataBytes failed: %d", (int)brc);
            return -1;
        }

        CMSampleTimingInfo timing = {
            .duration = kCMTimeInvalid,
            .presentationTimeStamp = CMTimeMake((int64_t)pts_us, 1000000),
            .decodeTimeStamp = kCMTimeInvalid,
        };
        size_t sample_size = payload_len;
        CMSampleBufferRef sbuf = NULL;
        OSStatus src = CMSampleBufferCreateReady(
            NULL,
            block,
            d->fmt,
            1,
            1,
            &timing,
            1,
            &sample_size,
            &sbuf
        );
        CFRelease(block);
        if (src != noErr || !sbuf) {
            if (err_buf && err_cap) snprintf(err_buf, err_cap, "CMSampleBufferCreateReady failed: %d", (int)src);
            return -1;
        }

        __block OSStatus cb_status = noErr;
        __block CVPixelBufferRef decoded_pb = NULL;
        OSStatus drc = VTDecompressionSessionDecodeFrameWithOutputHandler(
            d->vt,
            sbuf,
            0, /* synchronous real-time decode */
            NULL,
            ^(OSStatus status, VTDecodeInfoFlags flags, CVImageBufferRef img, CMTime pts, CMTime dur) {
                (void)flags;
                (void)pts;
                (void)dur;
                cb_status = status;
                if (status == noErr && img) {
                    decoded_pb = (CVPixelBufferRef)CFRetain(img);
                }
            }
        );
        CFRelease(sbuf);

        if (drc != noErr || cb_status != noErr || !decoded_pb) {
            if (decoded_pb) CFRelease(decoded_pb);
            if (err_buf && err_cap) snprintf(err_buf, err_cap, "VT decode failed: drc=%d cb=%d", (int)drc, (int)cb_status);
            return -1;
        }

        uint32_t out_w = (uint32_t)CVPixelBufferGetWidth(decoded_pb);
        uint32_t out_h = (uint32_t)CVPixelBufferGetHeight(decoded_pb);
        if (vt_decoder_ensure_ring(d, out_w, out_h, err_buf, err_cap) != 0) {
            CFRelease(decoded_pb);
            return -1;
        }

        uint32_t slot = d->next_slot % NAI_PVG_RING_SLOTS;
        d->next_slot = (slot + 1) % NAI_PVG_RING_SLOTS;
        OSStatus xfer = VTPixelTransferSessionTransferImage(d->transfer, decoded_pb, d->ring_pbs[slot]);
        CFRelease(decoded_pb);
        if (xfer != noErr) {
            if (err_buf && err_cap) snprintf(err_buf, err_cap, "decoder VTPixelTransferSessionTransferImage failed: %d", (int)xfer);
            return -1;
        }

        d->frame_seq += 1;
        out_info->width = out_w;
        out_info->height = out_h;
        out_info->epoch = d->epoch;
        out_info->frame_seq = d->frame_seq;
        out_info->pts_ns = pts_us * 1000ULL;
        out_info->active_slot = slot;
        for (int i = 0; i < NAI_PVG_RING_SLOTS; i++) {
            out_info->surface_ids[i] = d->ring_ids[i];
        }
        out_info->scale_factor = (scale >= 1 && scale <= 3) ? scale : 1;
        return 0;
    }
}

uint32_t nai_vt_test_create_bgra_surface(uint32_t width, uint32_t height, void **out_ref) {
    @autoreleasepool {
        NSDictionary *props = @{
            (__bridge NSString *)kIOSurfaceWidth: @(width),
            (__bridge NSString *)kIOSurfaceHeight: @(height),
            (__bridge NSString *)kIOSurfaceBytesPerElement: @(4),
            (__bridge NSString *)kIOSurfacePixelFormat: @(kCVPixelFormatType_32BGRA),
            (__bridge NSString *)kIOSurfaceIsGlobal: @YES,
        };
        IOSurfaceRef surf = IOSurfaceCreate((__bridge CFDictionaryRef)props);
        if (!surf) return 0;
        if (IOSurfaceLock(surf, 0, NULL) == kIOReturnSuccess) {
            uint8_t *base = (uint8_t *)IOSurfaceGetBaseAddress(surf);
            size_t bpr = IOSurfaceGetBytesPerRow(surf);
            for (uint32_t y = 0; y < height; y++) {
                uint8_t *row = base + y * bpr;
                for (uint32_t x = 0; x < width; x++) {
                    row[x * 4 + 0] = (uint8_t)((x * 255) / (width ? width : 1));
                    row[x * 4 + 1] = (uint8_t)((y * 255) / (height ? height : 1));
                    row[x * 4 + 2] = 0x80;
                    row[x * 4 + 3] = 0xFF;
                }
            }
            IOSurfaceUnlock(surf, 0, NULL);
        }
        uint32_t sid = (uint32_t)IOSurfaceGetID(surf);
        if (out_ref) *out_ref = (void *)surf;
        else CFRelease(surf);
        return sid;
    }
}

void nai_vt_test_release_surface(void *ref) {
    if (ref) CFRelease((IOSurfaceRef)ref);
}
