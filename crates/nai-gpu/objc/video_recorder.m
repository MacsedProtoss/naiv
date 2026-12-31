#import "video_recorder.h"

#import <AVFoundation/AVFoundation.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <IOSurface/IOSurface.h>
#import <VideoToolbox/VideoToolbox.h>
#import <dispatch/dispatch.h>
#import <os/lock.h>
#import <stdatomic.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <time.h>
#import <unistd.h>

#define NAI_RECORDER_TIMESCALE 90000

struct NaiVideoRecorder {
    NaiRecorderConfig cfg;
    NSString         *output_path;

    /* Epoch-cached zero-copy IOSurface -> BGRA CVPixelBuffer ring. */
    IOSurfaceRef      mapped_surfaces[NAI_PVG_RING_SLOTS];
    CVPixelBufferRef  mapped_bgra_buffers[NAI_PVG_RING_SLOTS];
    uint64_t          mapped_epoch;
    uint32_t          mapped_width;
    uint32_t          mapped_height;

    /* Zero-copy hardware BGRA -> NV12 conversion & encoding pipeline. */
    bool                      pipeline_ready;
    uint32_t                  out_width;
    uint32_t                  out_height;
    uint32_t                  effective_codec;
    bool                      hardware_accelerated;
    VTPixelTransferSessionRef xfer_session;
    CVPixelBufferPoolRef      nv12_pool;
    VTCompressionSessionRef   vt_session;

    /* Pass-through AVAssetWriter (fMP4) serialized on writer_queue. */
    dispatch_queue_t     writer_queue;
    AVAssetWriter       *writer;
    AVAssetWriterInput      *writer_input;
    AVAssetWriterInput      *audio_input;
    CMAudioFormatDescriptionRef audio_fmt_desc;
    uint32_t                 audio_sample_rate;
    uint32_t                 audio_channels;
    int64_t                  last_audio_pts_samples;
    bool                     has_audio_sample;
    bool                 writer_started;
    bool                 writer_failed;
    CMTime               first_sample_pts;
    CMTime               last_sample_pts;
    CMTime               last_sample_end_pts;

    /* VFR timing & final hold-frame state. */
    bool                 has_submitted_frame;
    uint64_t             last_submitted_epoch;
    uint64_t             last_submitted_seq;
    uint64_t             base_pts_ns;
    uint64_t             last_frame_pts_ns;
    uint64_t             last_submit_wall_ns;
    int64_t              last_pts_ticks;
    CVPixelBufferRef     last_nv12_buf;

    /* Live counters & error latch. */
    atomic_uint_fast64_t frames_submitted;
    atomic_uint_fast64_t frames_encoded;
    atomic_uint_fast64_t frames_dropped_backpressure;
    atomic_uint_fast64_t frames_dropped_encoder;
    atomic_uint_fast64_t frames_dropped_writer;
    atomic_uint_fast64_t audio_frames_written;
    os_unfair_lock       err_lock;
    char                 last_error[512];
    bool                 finished;
};

static void write_err(char *buf, size_t len, NSString *msg) {
    if (!buf || len == 0) return;
    const char *utf8 = msg ? [msg UTF8String] : "unknown recorder error";
    snprintf(buf, len, "%s", utf8 ? utf8 : "unknown recorder error");
}

static void record_error(NaiVideoRecorder *r, NSString *msg) {
    if (!r) return;
    os_unfair_lock_lock(&r->err_lock);
    if (r->last_error[0] == '\0') {
        write_err(r->last_error, sizeof(r->last_error), msg);
    }
    os_unfair_lock_unlock(&r->err_lock);
}

static bool copy_recorded_error(NaiVideoRecorder *r, char *buf, size_t len) {
    if (!r) return false;
    bool has = false;
    os_unfair_lock_lock(&r->err_lock);
    if (r->last_error[0] != '\0') {
        has = true;
        if (buf && len > 0) {
            snprintf(buf, len, "%s", r->last_error);
        }
    }
    os_unfair_lock_unlock(&r->err_lock);
    return has;
}

uint64_t nai_clock_uptime_ns(void) {
    return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
}

static int64_t ns_to_ticks(uint64_t ns) {
    uint64_t secs = ns / 1000000000ULL;
    uint64_t rem  = ns % 1000000000ULL;
    return (int64_t)(secs * (uint64_t)NAI_RECORDER_TIMESCALE +
                     (rem * (uint64_t)NAI_RECORDER_TIMESCALE) / 1000000000ULL);
}

static uint32_t sanitize_even_dim(uint32_t v) {
    if (v < 64) v = 64;
    if (v > 4096) v = 4096;
    v &= ~1u;
    return v;
}

static uint32_t compute_default_bitrate(uint32_t w, uint32_t h, uint32_t fps, uint32_t codec) {
    uint64_t pixels = (uint64_t)w * (uint64_t)h;
    uint64_t rate = (fps > 0) ? (uint64_t)fps : 30ULL;
    uint64_t bps;
    if (codec == NAI_VIDEO_CODEC_H264) {
        bps = (pixels * rate * 3ULL) / 16ULL;
        if (bps < 2000000ULL) bps = 2000000ULL;
        if (bps > 32000000ULL) bps = 32000000ULL;
    } else {
        bps = (pixels * rate) / 8ULL;
        if (bps < 1500000ULL) bps = 1500000ULL;
        if (bps > 24000000ULL) bps = 24000000ULL;
    }
    return (uint32_t)bps;
}

static void release_mapped_ring(NaiVideoRecorder *r) {
    for (int i = 0; i < NAI_PVG_RING_SLOTS; i++) {
        if (r->mapped_bgra_buffers[i]) {
            CFRelease(r->mapped_bgra_buffers[i]);
            r->mapped_bgra_buffers[i] = NULL;
        }
        if (r->mapped_surfaces[i]) {
            CFRelease(r->mapped_surfaces[i]);
            r->mapped_surfaces[i] = NULL;
        }
    }
    r->mapped_epoch = 0;
    r->mapped_width = 0;
    r->mapped_height = 0;
}

static bool ensure_mapped_ring(
    NaiVideoRecorder          *r,
    const NaiDisplayFrameInfo *info,
    char                      *err_buf,
    size_t                     err_buf_len
) {
    if (!info || info->epoch == 0 || info->width == 0 || info->height == 0 ||
        info->width > 16384 || info->height > 16384) {
        write_err(err_buf, err_buf_len, @"invalid DisplayFrameInfo metadata");
        return false;
    }
    if (r->mapped_epoch == info->epoch && r->mapped_bgra_buffers[0] != NULL) {
        return true;
    }

    IOSurfaceRef     new_surfs[NAI_PVG_RING_SLOTS] = { NULL, NULL, NULL };
    CVPixelBufferRef new_pbs[NAI_PVG_RING_SLOTS]   = { NULL, NULL, NULL };

    for (int i = 0; i < NAI_PVG_RING_SLOTS; i++) {
        uint32_t sid = info->surface_ids[i];
        if (sid == 0) {
            goto fail;
        }
        IOSurfaceRef s = IOSurfaceLookup(sid);
        if (!s) {
            goto fail;
        }
        new_surfs[i] = s;
        if (IOSurfaceGetID(s) != sid ||
            IOSurfaceGetPixelFormat(s) != kCVPixelFormatType_32BGRA ||
            IOSurfaceGetWidth(s) != info->width ||
            IOSurfaceGetHeight(s) != info->height ||
            IOSurfaceGetBytesPerRow(s) < (size_t)info->width * 4) {
            goto fail;
        }
        CVPixelBufferRef pb = NULL;
        CVReturn cvr = CVPixelBufferCreateWithIOSurface(kCFAllocatorDefault, s, NULL, &pb);
        if (cvr != kCVReturnSuccess || !pb) {
            goto fail;
        }
        new_pbs[i] = pb;
    }

    release_mapped_ring(r);
    for (int i = 0; i < NAI_PVG_RING_SLOTS; i++) {
        r->mapped_surfaces[i] = new_surfs[i];
        r->mapped_bgra_buffers[i] = new_pbs[i];
    }
    r->mapped_epoch = info->epoch;
    r->mapped_width = info->width;
    r->mapped_height = info->height;
    return true;

fail:
    for (int i = 0; i < NAI_PVG_RING_SLOTS; i++) {
        if (new_pbs[i]) CFRelease(new_pbs[i]);
        if (new_surfs[i]) CFRelease(new_surfs[i]);
    }
    write_err(err_buf, err_buf_len,
        [NSString stringWithFormat:@"IOSurfaceLookup validation failed for epoch %llu (%ux%u)",
            (unsigned long long)info->epoch, info->width, info->height]);
    return false;
}

static void vt_output_callback(
    void              *outputCallbackRefCon,
    void              *sourceFrameRefCon,
    OSStatus           status,
    VTEncodeInfoFlags  infoFlags,
    CMSampleBufferRef  sampleBuffer
) {
    (void)sourceFrameRefCon;
    NaiVideoRecorder *r = (NaiVideoRecorder *)outputCallbackRefCon;
    if (!r) return;

    if (status != noErr) {
        record_error(r, [NSString stringWithFormat:@"VTCompressionSession encode failed (OSStatus=%d)", (int)status]);
        return;
    }
    if (infoFlags & kVTEncodeInfo_FrameDropped) {
        atomic_fetch_add_explicit(&r->frames_dropped_encoder, 1, memory_order_relaxed);
        return;
    }
    if (!sampleBuffer || !CMSampleBufferDataIsReady(sampleBuffer)) {
        return;
    }

    CFRetain(sampleBuffer);
    dispatch_sync(r->writer_queue, ^{
        @autoreleasepool {
            if (r->writer_failed || !r->writer) {
                CFRelease(sampleBuffer);
                return;
            }
            if (!r->writer_started) {
                CMFormatDescriptionRef fmt = CMSampleBufferGetFormatDescription(sampleBuffer);
                if (!fmt) {
                    r->writer_failed = true;
                    record_error(r, @"encoded CMSampleBuffer missing CMFormatDescription");
                    CFRelease(sampleBuffer);
                    return;
                }
                AVAssetWriterInput *input = [[AVAssetWriterInput alloc]
                    initWithMediaType:AVMediaTypeVideo
                       outputSettings:nil
                     sourceFormatHint:fmt];
                input.expectsMediaDataInRealTime = r->cfg.realtime ? YES : NO;
                if (![r->writer canAddInput:input]) {
                    r->writer_failed = true;
                    record_error(r, @"AVAssetWriter rejected pass-through video input");
                    CFRelease(sampleBuffer);
                    return;
                }
                [r->writer addInput:input];
                if (r->cfg.enable_audio) {
                    uint32_t sr = r->cfg.audio_sample_rate ? r->cfg.audio_sample_rate : 48000;
                    uint32_t ch = r->cfg.audio_channels ? r->cfg.audio_channels : 2;
                    uint32_t br = r->cfg.audio_bitrate_bps ? r->cfg.audio_bitrate_bps : 128000;
                    AudioStreamBasicDescription asbd;
                    memset(&asbd, 0, sizeof(asbd));
                    asbd.mSampleRate = (Float64)sr;
                    asbd.mFormatID = kAudioFormatLinearPCM;
                    asbd.mFormatFlags = kAudioFormatFlagIsSignedInteger | kAudioFormatFlagIsPacked;
                    asbd.mBitsPerChannel = 16;
                    asbd.mChannelsPerFrame = ch;
                    asbd.mBytesPerFrame = ch * 2;
                    asbd.mFramesPerPacket = 1;
                    asbd.mBytesPerPacket = asbd.mBytesPerFrame;
                    CMAudioFormatDescriptionRef afmt = NULL;
                    OSStatus afst = CMAudioFormatDescriptionCreate(
                        kCFAllocatorDefault, &asbd, 0, NULL, 0, NULL, NULL, &afmt);
                    if (afst == noErr && afmt) {
                        NSDictionary *audioSettings = @{
                            AVFormatIDKey: @(kAudioFormatMPEG4AAC),
                            AVSampleRateKey: @(sr),
                            AVNumberOfChannelsKey: @(ch),
                            AVEncoderBitRateKey: @(br),
                        };
                        AVAssetWriterInput *ain = [[AVAssetWriterInput alloc]
                            initWithMediaType:AVMediaTypeAudio
                               outputSettings:audioSettings
                             sourceFormatHint:afmt];
                        ain.expectsMediaDataInRealTime = r->cfg.realtime ? YES : NO;
                        if ([r->writer canAddInput:ain]) {
                            [r->writer addInput:ain];
                            r->audio_input = ain;
                            r->audio_fmt_desc = afmt;
                            r->audio_sample_rate = sr;
                            r->audio_channels = ch;
                        } else {
                            CFRelease(afmt);
                        }
                    }
                }
                if (![r->writer startWriting]) {
                    r->writer_failed = true;
                    record_error(r,
                        [NSString stringWithFormat:@"AVAssetWriter startWriting failed: %@", r->writer.error]);
                    CFRelease(sampleBuffer);
                    return;
                }
                CMTime pts = CMSampleBufferGetPresentationTimeStamp(sampleBuffer);
                [r->writer startSessionAtSourceTime:pts];
                r->writer_input = input;
                r->writer_started = true;
                r->first_sample_pts = pts;
            }

            if (!r->writer_input.isReadyForMoreMediaData) {
                for (int tries = 0; tries < 25 && !r->writer_input.isReadyForMoreMediaData; tries++) {
                    usleep(1000);
                }
            }
            if (!r->writer_input.isReadyForMoreMediaData) {
                atomic_fetch_add_explicit(&r->frames_dropped_writer, 1, memory_order_relaxed);
                CFRelease(sampleBuffer);
                return;
            }

            if (![r->writer_input appendSampleBuffer:sampleBuffer]) {
                r->writer_failed = true;
                record_error(r,
                    [NSString stringWithFormat:@"AVAssetWriter appendSampleBuffer failed: %@", r->writer.error]);
                CFRelease(sampleBuffer);
                return;
            }

            CMTime pts = CMSampleBufferGetPresentationTimeStamp(sampleBuffer);
            CMTime dur = CMSampleBufferGetDuration(sampleBuffer);
            r->last_sample_pts = pts;
            if (CMTIME_IS_VALID(dur) && CMTIME_IS_NUMERIC(dur) && dur.value > 0) {
                r->last_sample_end_pts = CMTimeAdd(pts, dur);
            } else {
                r->last_sample_end_pts = pts;
            }
            atomic_fetch_add_explicit(&r->frames_encoded, 1, memory_order_relaxed);
            CFRelease(sampleBuffer);
        }
    });
}

static bool init_pipeline(
    NaiVideoRecorder *r,
    uint32_t          target_w,
    uint32_t          target_h,
    char             *err_buf,
    size_t            err_buf_len
) {
    if (r->pipeline_ready) return true;

    uint32_t w = sanitize_even_dim(target_w);
    uint32_t h = sanitize_even_dim(target_h);
    uint32_t codec = (r->cfg.codec == NAI_VIDEO_CODEC_H264)
        ? NAI_VIDEO_CODEC_H264
        : NAI_VIDEO_CODEC_HEVC;
    CMVideoCodecType vt_codec = (codec == NAI_VIDEO_CODEC_H264)
        ? kCMVideoCodecType_H264
        : kCMVideoCodecType_HEVC;
    uint32_t bitrate = r->cfg.bitrate_bps
        ? r->cfg.bitrate_bps
        : compute_default_bitrate(w, h, r->cfg.max_fps, codec);
    uint32_t keyframe_sec = r->cfg.keyframe_interval_sec ? r->cfg.keyframe_interval_sec : 2;
    uint32_t frag_sec = r->cfg.faststart ? 0 : (r->cfg.fragment_interval_sec ? r->cfg.fragment_interval_sec : 2);
    uint32_t expected_fps = r->cfg.max_fps ? r->cfg.max_fps : 30;

    /* 1. Hardware BGRA -> NV12 BT.709 + Letterbox VTPixelTransferSession. */
    VTPixelTransferSessionRef xfer = NULL;
    OSStatus st = VTPixelTransferSessionCreate(kCFAllocatorDefault, &xfer);
    if (st != noErr || !xfer) {
        write_err(err_buf, err_buf_len,
            [NSString stringWithFormat:@"VTPixelTransferSessionCreate failed (OSStatus=%d)", (int)st]);
        return false;
    }
    VTSessionSetProperty(xfer, kVTPixelTransferPropertyKey_ScalingMode, kVTScalingMode_Letterbox);
    VTSessionSetProperty(xfer, kVTPixelTransferPropertyKey_DestinationColorPrimaries,
                         kCVImageBufferColorPrimaries_ITU_R_709_2);
    VTSessionSetProperty(xfer, kVTPixelTransferPropertyKey_DestinationTransferFunction,
                         kCVImageBufferTransferFunction_ITU_R_709_2);
    VTSessionSetProperty(xfer, kVTPixelTransferPropertyKey_DestinationYCbCrMatrix,
                         kCVImageBufferYCbCrMatrix_ITU_R_709_2);

    /* 2. Bounded IOSurface-backed NV12 CVPixelBufferPool (zero CPU copies). */
    NSDictionary *poolAttrs = @{
        (id)kCVPixelBufferPoolMinimumBufferCountKey: @(4),
    };
    NSDictionary *pbAttrs = @{
        (id)kCVPixelBufferPixelFormatTypeKey: @(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange),
        (id)kCVPixelBufferWidthKey: @(w),
        (id)kCVPixelBufferHeightKey: @(h),
        (id)kCVPixelBufferIOSurfacePropertiesKey: @{},
    };
    CVPixelBufferPoolRef pool = NULL;
    CVReturn cvr = CVPixelBufferPoolCreate(
        kCFAllocatorDefault,
        (__bridge CFDictionaryRef)poolAttrs,
        (__bridge CFDictionaryRef)pbAttrs,
        &pool
    );
    if (cvr != kCVReturnSuccess || !pool) {
        VTPixelTransferSessionInvalidate(xfer);
        CFRelease(xfer);
        write_err(err_buf, err_buf_len,
            [NSString stringWithFormat:@"CVPixelBufferPoolCreate failed (CVReturn=%d)", (int)cvr]);
        return false;
    }

    /* 3. Hardware-accelerated VTCompressionSession (Apple Silicon Media Engine). */
    NSDictionary *encoderSpec = @{
        (id)kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder: @YES,
        (id)kVTVideoEncoderSpecification_RequireHardwareAcceleratedVideoEncoder: @YES,
    };
    NSDictionary *srcAttrs = @{
        (id)kCVPixelBufferPixelFormatTypeKey: @(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange),
        (id)kCVPixelBufferWidthKey: @(w),
        (id)kCVPixelBufferHeightKey: @(h),
        (id)kCVPixelBufferIOSurfacePropertiesKey: @{},
    };
    VTCompressionSessionRef vt = NULL;
    st = VTCompressionSessionCreate(
        kCFAllocatorDefault,
        (int32_t)w,
        (int32_t)h,
        vt_codec,
        (__bridge CFDictionaryRef)encoderSpec,
        (__bridge CFDictionaryRef)srcAttrs,
        NULL,
        vt_output_callback,
        r,
        &vt
    );
    if (st != noErr || !vt) {
        CFRelease(pool);
        VTPixelTransferSessionInvalidate(xfer);
        CFRelease(xfer);
        write_err(err_buf, err_buf_len,
            [NSString stringWithFormat:@"VTCompressionSessionCreate(%s %ux%u) failed (OSStatus=%d)",
                codec == NAI_VIDEO_CODEC_H264 ? "h264" : "hevc", w, h, (int)st]);
        return false;
    }

    VTSessionSetProperty(vt, kVTCompressionPropertyKey_RealTime,
                         r->cfg.realtime ? kCFBooleanTrue : kCFBooleanFalse);
    VTSessionSetProperty(vt, kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse);
    VTSessionSetProperty(vt, kVTCompressionPropertyKey_MaxFrameDelayCount, (__bridge CFTypeRef)@(1));
    VTSessionSetProperty(vt, kVTCompressionPropertyKey_AverageBitRate, (__bridge CFTypeRef)@(bitrate));
    VTSessionSetProperty(vt, kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration,
                         (__bridge CFTypeRef)@((double)keyframe_sec));
    VTSessionSetProperty(vt, kVTCompressionPropertyKey_ExpectedFrameRate,
                         (__bridge CFTypeRef)@((double)expected_fps));
    VTSessionSetProperty(vt, kVTCompressionPropertyKey_ProfileLevel,
                         codec == NAI_VIDEO_CODEC_H264
                             ? kVTProfileLevel_H264_High_AutoLevel
                             : kVTProfileLevel_HEVC_Main_AutoLevel);
    VTSessionSetProperty(vt, kVTCompressionPropertyKey_ColorPrimaries,
                         kCVImageBufferColorPrimaries_ITU_R_709_2);
    VTSessionSetProperty(vt, kVTCompressionPropertyKey_TransferFunction,
                         kCVImageBufferTransferFunction_ITU_R_709_2);
    VTSessionSetProperty(vt, kVTCompressionPropertyKey_YCbCrMatrix,
                         kCVImageBufferYCbCrMatrix_ITU_R_709_2);

    st = VTCompressionSessionPrepareToEncodeFrames(vt);
    if (st != noErr) {
        VTCompressionSessionInvalidate(vt);
        CFRelease(vt);
        CFRelease(pool);
        VTPixelTransferSessionInvalidate(xfer);
        CFRelease(xfer);
        write_err(err_buf, err_buf_len,
            [NSString stringWithFormat:@"VTCompressionSessionPrepareToEncodeFrames failed (OSStatus=%d)", (int)st]);
        return false;
    }

    CFBooleanRef hwFlag = NULL;
    bool usingHw = false;
    if (VTSessionCopyProperty(
            vt,
            kVTCompressionPropertyKey_UsingHardwareAcceleratedVideoEncoder,
            kCFAllocatorDefault,
            &hwFlag) == noErr && hwFlag) {
        usingHw = CFBooleanGetValue(hwFlag);
        CFRelease(hwFlag);
    }

    /* 4. Pass-through AVAssetWriter with crash-safe fMP4 fragments. */
    NSURL *url = [NSURL fileURLWithPath:r->output_path];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *parent = [r->output_path stringByDeletingLastPathComponent];
    if (parent.length > 0) {
        NSError *dirErr = nil;
        if (![fm createDirectoryAtPath:parent withIntermediateDirectories:YES attributes:nil error:&dirErr]) {
            VTCompressionSessionInvalidate(vt);
            CFRelease(vt);
            CFRelease(pool);
            VTPixelTransferSessionInvalidate(xfer);
            CFRelease(xfer);
            write_err(err_buf, err_buf_len,
                [NSString stringWithFormat:@"failed to create output directory: %@", dirErr]);
            return false;
        }
    }
    if ([fm fileExistsAtPath:r->output_path]) {
        NSError *rmErr = nil;
        if (![fm removeItemAtPath:r->output_path error:&rmErr]) {
            VTCompressionSessionInvalidate(vt);
            CFRelease(vt);
            CFRelease(pool);
            VTPixelTransferSessionInvalidate(xfer);
            CFRelease(xfer);
            write_err(err_buf, err_buf_len,
                [NSString stringWithFormat:@"failed to overwrite existing file %@: %@", r->output_path, rmErr]);
            return false;
        }
    }

    AVFileType fileType = [[r->output_path.pathExtension lowercaseString] isEqualToString:@"mov"]
        ? AVFileTypeQuickTimeMovie
        : AVFileTypeMPEG4;
    NSError *writerErr = nil;
    AVAssetWriter *writer = [[AVAssetWriter alloc] initWithURL:url fileType:fileType error:&writerErr];
    if (!writer || writerErr) {
        VTCompressionSessionInvalidate(vt);
        CFRelease(vt);
        CFRelease(pool);
        VTPixelTransferSessionInvalidate(xfer);
        CFRelease(xfer);
        write_err(err_buf, err_buf_len,
            [NSString stringWithFormat:@"AVAssetWriter init failed: %@", writerErr]);
        return false;
    }
    if (frag_sec > 0) {
        writer.shouldOptimizeForNetworkUse = NO;
        writer.movieFragmentInterval = CMTimeMakeWithSeconds((double)frag_sec, 600);
    } else {
        writer.shouldOptimizeForNetworkUse = YES;
        writer.movieFragmentInterval = kCMTimeInvalid;
        writer.directoryForTemporaryFiles = [writer.outputURL URLByDeletingLastPathComponent];
    }

    r->xfer_session = xfer;
    r->nv12_pool = pool;
    r->vt_session = vt;
    r->writer = writer;
    r->out_width = w;
    r->out_height = h;
    r->effective_codec = codec;
    r->hardware_accelerated = usingHw;
    r->pipeline_ready = true;
    return true;
}

NaiVideoRecorder *nai_recorder_create(
    const NaiRecorderConfig *cfg,
    char                    *err_buf,
    size_t                   err_buf_len
) {
    @autoreleasepool {
        if (!cfg || !cfg->output_path_utf8 || cfg->output_path_utf8[0] == '\0') {
            write_err(err_buf, err_buf_len, @"invalid NaiRecorderConfig: output_path_utf8 required");
            return NULL;
        }
        NSString *outPath = [NSString stringWithUTF8String:cfg->output_path_utf8];
        if (!outPath || outPath.length == 0) {
            write_err(err_buf, err_buf_len, @"invalid UTF-8 output path");
            return NULL;
        }

        NaiVideoRecorder *r = (NaiVideoRecorder *)calloc(1, sizeof(NaiVideoRecorder));
        if (!r) {
            write_err(err_buf, err_buf_len, @"out of memory");
            return NULL;
        }
        r->cfg = *cfg;
        r->cfg.output_path_utf8 = NULL; /* do not retain caller's C pointer */
        r->output_path = [outPath copy];
        r->effective_codec = (cfg->codec == NAI_VIDEO_CODEC_H264)
            ? NAI_VIDEO_CODEC_H264
            : NAI_VIDEO_CODEC_HEVC;
        r->err_lock = OS_UNFAIR_LOCK_INIT;
        r->writer_queue = dispatch_queue_create("nai.gpu.video_recorder.writer", DISPATCH_QUEUE_SERIAL);
        r->first_sample_pts = kCMTimeInvalid;
        r->last_sample_pts = kCMTimeInvalid;
        r->last_sample_end_pts = kCMTimeInvalid;
        atomic_init(&r->frames_submitted, 0);
        atomic_init(&r->frames_encoded, 0);
        atomic_init(&r->frames_dropped_backpressure, 0);
        atomic_init(&r->frames_dropped_encoder, 0);
        atomic_init(&r->frames_dropped_writer, 0);
        atomic_init(&r->audio_frames_written, 0);

        if (cfg->width > 0 && cfg->height > 0) {
            if (!init_pipeline(r, cfg->width, cfg->height, err_buf, err_buf_len)) {
                nai_recorder_destroy(r);
                return NULL;
            }
        }
        return r;
    }
}

bool nai_recorder_submit_frame(
    NaiVideoRecorder          *r,
    const NaiDisplayFrameInfo *info,
    char                      *err_buf,
    size_t                     err_buf_len
) {
    if (!r || !info || r->finished) {
        write_err(err_buf, err_buf_len, @"recorder not active");
        return false;
    }
    @autoreleasepool {
        if (copy_recorded_error(r, err_buf, err_buf_len)) {
            return false;
        }
        if (r->has_submitted_frame &&
            info->epoch == r->last_submitted_epoch &&
            info->frame_seq == r->last_submitted_seq) {
            return true;
        }

        if (!ensure_mapped_ring(r, info, err_buf, err_buf_len)) {
            return false;
        }
        if (!r->pipeline_ready) {
            uint32_t target_w = r->cfg.width ? r->cfg.width : info->width;
            uint32_t target_h = r->cfg.height ? r->cfg.height : info->height;
            if (!init_pipeline(r, target_w, target_h, err_buf, err_buf_len)) {
                return false;
            }
        }

        uint32_t slot = info->active_slot % NAI_PVG_RING_SLOTS;
        CVPixelBufferRef src_bgra = r->mapped_bgra_buffers[slot];
        if (!src_bgra) {
            write_err(err_buf, err_buf_len, @"active IOSurface slot missing");
            return false;
        }

        /* Acquire a pooled NV12 IOSurface with bounded backpressure threshold. */
        NSDictionary *auxAttrs = @{
            (id)kCVPixelBufferPoolAllocationThresholdKey: @(6),
        };
        CVPixelBufferRef dst_nv12 = NULL;
        CVReturn cvr = CVPixelBufferPoolCreatePixelBufferWithAuxAttributes(
            kCFAllocatorDefault,
            r->nv12_pool,
            (__bridge CFDictionaryRef)auxAttrs,
            &dst_nv12
        );
        if (cvr == kCVReturnWouldExceedAllocationThreshold) {
            atomic_fetch_add_explicit(&r->frames_dropped_backpressure, 1, memory_order_relaxed);
            return true;
        }
        if (cvr != kCVReturnSuccess || !dst_nv12) {
            write_err(err_buf, err_buf_len,
                [NSString stringWithFormat:@"CVPixelBufferPoolCreatePixelBuffer failed (CVReturn=%d)", (int)cvr]);
            return false;
        }

        /* Hardware BGRA -> NV12 BT.709 conversion (+ letterbox if guest resized). */
        OSStatus st = VTPixelTransferSessionTransferImage(r->xfer_session, src_bgra, dst_nv12);
        if (st != noErr) {
            CFRelease(dst_nv12);
            write_err(err_buf, err_buf_len,
                [NSString stringWithFormat:@"VTPixelTransferSessionTransferImage failed (OSStatus=%d)", (int)st]);
            return false;
        }

        uint64_t now_ns = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
        uint64_t pts_ns = info->pts_ns ? info->pts_ns : now_ns;
        int64_t pts_ticks;
        if (!r->has_submitted_frame) {
            /* Anchor recording timeline to wall-clock start if first frame is a cached stale boot frame (>250ms old). */
            if (now_ns > pts_ns && (now_ns - pts_ns) > 250000000ULL) {
                pts_ns = now_ns;
            }
            r->base_pts_ns = pts_ns;
            r->last_frame_pts_ns = pts_ns;
            pts_ticks = 0;
        } else {
            if (pts_ns < r->base_pts_ns) {
                pts_ns = now_ns > r->last_frame_pts_ns ? now_ns : (r->last_frame_pts_ns + 1000000ULL);
            }
            pts_ticks = ns_to_ticks(pts_ns - r->base_pts_ns);
            if (pts_ticks <= r->last_pts_ticks) {
                pts_ticks = r->last_pts_ticks + 1;
            }
            if (pts_ns > r->last_frame_pts_ns) {
                r->last_frame_pts_ns = pts_ns;
            }
        }

        CMTime pts = CMTimeMake(pts_ticks, NAI_RECORDER_TIMESCALE);
        VTEncodeInfoFlags flags = 0;
        st = VTCompressionSessionEncodeFrame(
            r->vt_session,
            dst_nv12,
            pts,
            kCMTimeInvalid,
            NULL,
            NULL,
            &flags
        );
        if (st != noErr) {
            CFRelease(dst_nv12);
            write_err(err_buf, err_buf_len,
                [NSString stringWithFormat:@"VTCompressionSessionEncodeFrame failed (OSStatus=%d)", (int)st]);
            return false;
        }

        /* Retain latest NV12 buffer so nai_recorder_finish can emit a final VFR hold-frame. */
        if (r->last_nv12_buf) {
            CFRelease(r->last_nv12_buf);
        }
        r->last_nv12_buf = dst_nv12; /* takes ownership of dst_nv12 (+1) */

        r->has_submitted_frame = true;
        r->last_submitted_epoch = info->epoch;
        r->last_submitted_seq = info->frame_seq;
        r->last_submit_wall_ns = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
        r->last_pts_ticks = pts_ticks;
        atomic_fetch_add_explicit(&r->frames_submitted, 1, memory_order_relaxed);
        return true;
    }
}

static void fill_stats(NaiVideoRecorder *r, NaiRecorderStats *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!r) return;
    out->width = r->out_width;
    out->height = r->out_height;
    out->codec = r->effective_codec;
    out->frames_submitted = atomic_load_explicit(&r->frames_submitted, memory_order_relaxed);
    out->frames_encoded = atomic_load_explicit(&r->frames_encoded, memory_order_relaxed);
    out->frames_dropped_backpressure = atomic_load_explicit(&r->frames_dropped_backpressure, memory_order_relaxed);
    out->frames_dropped_encoder = atomic_load_explicit(&r->frames_dropped_encoder, memory_order_relaxed);
    out->frames_dropped_writer = atomic_load_explicit(&r->frames_dropped_writer, memory_order_relaxed);
    out->hardware_accelerated = r->hardware_accelerated;
    out->audio_frames_written = atomic_load_explicit(&r->audio_frames_written, memory_order_relaxed);
    out->has_audio_track = (r->audio_input != nil);
    if (CMTIME_IS_VALID(r->first_sample_pts) && CMTIME_IS_VALID(r->last_sample_end_pts)) {
        CMTime diff = CMTimeSubtract(r->last_sample_end_pts, r->first_sample_pts);
        double secs = CMTimeGetSeconds(diff);
        if (secs > 0.0) {
            out->duration_ms = (uint64_t)(secs * 1000.0 + 0.5);
        }
    }
}

bool nai_recorder_submit_audio_pcm(
    NaiVideoRecorder *r,
    const int16_t    *pcm,
    uint32_t          num_frames,
    uint64_t          pts_ns,
    char             *err_buf,
    size_t            err_buf_len
) {
    if (!r || !pcm || num_frames == 0 || r->finished) {
        return true;
    }
    size_t byte_len = (size_t)num_frames * (size_t)(r->cfg.audio_channels ? r->cfg.audio_channels : 2) * sizeof(int16_t);
    void *copy_buf = malloc(byte_len);
    if (!copy_buf) {
        write_err(err_buf, err_buf_len, @"out of memory copying PCM audio");
        return false;
    }
    memcpy(copy_buf, pcm, byte_len);

    __block bool ok = true;
    dispatch_sync(r->writer_queue, ^{
        @autoreleasepool {
            if (r->writer_failed || !r->writer_started || !r->audio_input || !r->audio_fmt_desc) {
                free(copy_buf);
                return;
            }
            uint32_t sr = r->audio_sample_rate ? r->audio_sample_rate : 48000;
            int64_t sample_pts = 0;
            if (r->has_audio_sample) {
                sample_pts = r->last_audio_pts_samples;
            } else if (pts_ns > r->base_pts_ns && r->base_pts_ns > 0) {
                uint64_t delta_ns = pts_ns - r->base_pts_ns;
                sample_pts = (int64_t)((delta_ns * (uint64_t)sr) / 1000000000ULL);
            }
            CMTime pts = CMTimeMake(sample_pts, (int32_t)sr);

            CMBlockBufferRef block = NULL;
            OSStatus st = CMBlockBufferCreateWithMemoryBlock(
                kCFAllocatorDefault,
                copy_buf,
                byte_len,
                kCFAllocatorMalloc,
                NULL,
                0,
                byte_len,
                0,
                &block);
            if (st != kCMBlockBufferNoErr || !block) {
                free(copy_buf);
                return;
            }

            CMSampleBufferRef sbuf = NULL;
            st = CMAudioSampleBufferCreateReadyWithPacketDescriptions(
                kCFAllocatorDefault,
                block,
                r->audio_fmt_desc,
                (CMItemCount)num_frames,
                pts,
                NULL,
                &sbuf);
            CFRelease(block);
            if (st != noErr || !sbuf) {
                return;
            }

            if (!r->audio_input.isReadyForMoreMediaData) {
                for (int tries = 0; tries < 25 && !r->audio_input.isReadyForMoreMediaData; tries++) {
                    usleep(1000);
                }
            }
            if (r->audio_input.isReadyForMoreMediaData) {
                if ([r->audio_input appendSampleBuffer:sbuf]) {
                    r->has_audio_sample = true;
                    r->last_audio_pts_samples = sample_pts + (int64_t)num_frames;
                    atomic_fetch_add_explicit(&r->audio_frames_written, (uint64_t)num_frames, memory_order_relaxed);
                } else {
                    record_error(r, [NSString stringWithFormat:@"audio appendSampleBuffer failed: %@", r->writer.error]);
                    ok = false;
                }
            }
            CFRelease(sbuf);
        }
    });
    return ok;
}

void nai_recorder_get_stats(NaiVideoRecorder *r, NaiRecorderStats *out_stats) {
    if (!r || !out_stats) return;
    dispatch_sync(r->writer_queue, ^{
        fill_stats(r, out_stats);
    });
}

bool nai_recorder_finish(
    NaiVideoRecorder *r,
    NaiRecorderStats *out_stats,
    char             *err_buf,
    size_t            err_buf_len
) {
    if (!r) {
        write_err(err_buf, err_buf_len, @"null recorder handle");
        return false;
    }
    @autoreleasepool {
        if (r->finished) {
            fill_stats(r, out_stats);
            return !copy_recorded_error(r, err_buf, err_buf_len);
        }
        r->finished = true;

        if (r->pipeline_ready && r->vt_session) {
            /*
             * VFR tail duration preservation: if the guest screen stayed static
             * before stopping, emit one final hold-frame at the stop timestamp
             * so the MP4 preserves the true wall-clock duration.
             */
            if (r->has_submitted_frame && r->last_nv12_buf && !r->writer_failed) {
                uint64_t now_ns = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
                uint32_t expected_fps = r->cfg.max_fps ? r->cfg.max_fps : 30;
                int64_t default_dur = (int64_t)(NAI_RECORDER_TIMESCALE / expected_fps);
                if (default_dur < 750) default_dur = 750;
                uint64_t idle_ns = (now_ns > r->last_submit_wall_ns)
                    ? (now_ns - r->last_submit_wall_ns)
                    : 0;
                if (idle_ns > 16000000ULL) {
                    int64_t hold_ticks = r->last_pts_ticks + ns_to_ticks(idle_ns);
                    if (hold_ticks <= r->last_pts_ticks) {
                        hold_ticks = r->last_pts_ticks + default_dur;
                    }
                    CMTime holdPts = CMTimeMake(hold_ticks, NAI_RECORDER_TIMESCALE);
                    CMTime holdDur = CMTimeMake(default_dur, NAI_RECORDER_TIMESCALE);
                    VTEncodeInfoFlags flags = 0;
                    OSStatus holdSt = VTCompressionSessionEncodeFrame(
                        r->vt_session,
                        r->last_nv12_buf,
                        holdPts,
                        holdDur,
                        NULL,
                        NULL,
                        &flags
                    );
                    if (holdSt == noErr) {
                        r->last_pts_ticks = hold_ticks;
                        r->last_frame_pts_ns += idle_ns;
                        r->last_submit_wall_ns = now_ns;
                        atomic_fetch_add_explicit(&r->frames_submitted, 1, memory_order_relaxed);
                    }
                }
            }

            OSStatus completeSt = VTCompressionSessionCompleteFrames(r->vt_session, kCMTimeInvalid);
            if (completeSt != noErr) {
                record_error(r, [NSString stringWithFormat:@"VTCompressionSessionCompleteFrames failed (OSStatus=%d)", (int)completeSt]);
            }
        }

        if (r->last_nv12_buf) {
            CFRelease(r->last_nv12_buf);
            r->last_nv12_buf = NULL;
        }

        __block bool writer_ok = true;
        if (r->writer_queue) {
            dispatch_sync(r->writer_queue, ^{
                @autoreleasepool {
                    if (r->writer_failed) {
                        writer_ok = false;
                        return;
                    }
                    if (r->writer && r->writer_started) {
                        if (CMTIME_IS_VALID(r->last_sample_pts)) {
                            uint32_t expected_fps = r->cfg.max_fps ? r->cfg.max_fps : 30;
                            int64_t tail_ticks = (int64_t)(NAI_RECORDER_TIMESCALE / expected_fps);
                            if (tail_ticks < 750) tail_ticks = 750;
                            CMTime minEnd = CMTimeAdd(r->last_sample_pts, CMTimeMake(tail_ticks, NAI_RECORDER_TIMESCALE));
                            if (!CMTIME_IS_VALID(r->last_sample_end_pts) ||
                                CMTimeCompare(r->last_sample_end_pts, minEnd) < 0) {
                                r->last_sample_end_pts = minEnd;
                            }
                            [r->writer endSessionAtSourceTime:r->last_sample_end_pts];
                        }
                        [r->writer_input markAsFinished];
                        if (r->audio_input) [r->audio_input markAsFinished];
                        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
                        [r->writer finishWritingWithCompletionHandler:^{
                            dispatch_semaphore_signal(sem);
                        }];
                        dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
                        if (r->writer.status != AVAssetWriterStatusCompleted) {
                            r->writer_failed = true;
                            writer_ok = false;
                            record_error(r,
                                [NSString stringWithFormat:@"AVAssetWriter finishWriting failed (status=%ld): %@",
                                    (long)r->writer.status, r->writer.error]);
                        }
                    }
                }
            });
        }

        fill_stats(r, out_stats);
        bool had_err = copy_recorded_error(r, err_buf, err_buf_len);
        return writer_ok && !had_err;
    }
}

void nai_recorder_destroy(NaiVideoRecorder *r) {
    if (!r) return;
    @autoreleasepool {
        if (!r->finished && r->pipeline_ready) {
            char ignored[64];
            nai_recorder_finish(r, NULL, ignored, sizeof(ignored));
        }
        if (r->vt_session) {
            VTCompressionSessionInvalidate(r->vt_session);
            CFRelease(r->vt_session);
            r->vt_session = NULL;
        }
        if (r->xfer_session) {
            VTPixelTransferSessionInvalidate(r->xfer_session);
            CFRelease(r->xfer_session);
            r->xfer_session = NULL;
        }
        if (r->last_nv12_buf) {
            CFRelease(r->last_nv12_buf);
            r->last_nv12_buf = NULL;
        }
        if (r->nv12_pool) {
            CFRelease(r->nv12_pool);
            r->nv12_pool = NULL;
        }
        release_mapped_ring(r);
        if (r->audio_fmt_desc) {
            CFRelease(r->audio_fmt_desc);
            r->audio_fmt_desc = NULL;
        }
        r->audio_input = nil;
        r->writer_input = nil;
        r->writer = nil;
        r->writer_queue = nil;
        r->output_path = nil;
        free(r);
    }
}

/* --------------------------------------------------------------------------
 * Native AVFoundation + IOSurface test & diagnostic helpers
 * -------------------------------------------------------------------------- */

bool nai_probe_video_file(
    const char        *path_utf8,
    NaiVideoProbeInfo *out_info,
    char              *err_buf,
    size_t             err_buf_len
) {
    if (!path_utf8 || !out_info) {
        write_err(err_buf, err_buf_len, @"invalid arguments to nai_probe_video_file");
        return false;
    }
    memset(out_info, 0, sizeof(*out_info));
    @autoreleasepool {
        NSString *path = [NSString stringWithUTF8String:path_utf8];
        NSURL *url = [NSURL fileURLWithPath:path];
        AVURLAsset *asset = [AVURLAsset URLAssetWithURL:url
                                                options:@{ AVURLAssetPreferPreciseDurationAndTimingKey: @YES }];
        NSArray<AVAssetTrack *> *tracks = [asset tracksWithMediaType:AVMediaTypeVideo];
        if (tracks.count == 0) {
            write_err(err_buf, err_buf_len, @"no video track found in asset");
            return false;
        }
        AVAssetTrack *track = tracks.firstObject;
        CGSize sz = track.naturalSize;
        out_info->width = (uint32_t)sz.width;
        out_info->height = (uint32_t)sz.height;
        double secs = CMTimeGetSeconds(asset.duration);
        if (secs > 0.0) {
            out_info->duration_ms = (uint64_t)(secs * 1000.0 + 0.5);
        }
        if (track.formatDescriptions.count > 0) {
            CMFormatDescriptionRef fmt = (__bridge CMFormatDescriptionRef)track.formatDescriptions.firstObject;
            out_info->codec_fourcc = (uint32_t)CMFormatDescriptionGetMediaSubType(fmt);
        }

        NSError *readerErr = nil;
        AVAssetReader *reader = [[AVAssetReader alloc] initWithAsset:asset error:&readerErr];
        if (!reader || readerErr) {
            write_err(err_buf, err_buf_len,
                [NSString stringWithFormat:@"AVAssetReader init failed: %@", readerErr]);
            return false;
        }
        NSDictionary *outSettings = @{
            (id)kCVPixelBufferPixelFormatTypeKey: @(kCVPixelFormatType_32BGRA),
        };
        AVAssetReaderTrackOutput *output =
            [[AVAssetReaderTrackOutput alloc] initWithTrack:track outputSettings:outSettings];
        [reader addOutput:output];
        if (![reader startReading]) {
            write_err(err_buf, err_buf_len,
                [NSString stringWithFormat:@"AVAssetReader startReading failed: %@", reader.error]);
            return false;
        }

        uint64_t count = 0;
        CMSampleBufferRef sb = NULL;
        while ((sb = [output copyNextSampleBuffer]) != NULL) {
            CVImageBufferRef img = CMSampleBufferGetImageBuffer(sb);
            if (img) {
                CVPixelBufferLockBaseAddress(img, kCVPixelBufferLock_ReadOnly);
                size_t pw = CVPixelBufferGetWidth(img);
                size_t ph = CVPixelBufferGetHeight(img);
                size_t bpr = CVPixelBufferGetBytesPerRow(img);
                const uint8_t *base = (const uint8_t *)CVPixelBufferGetBaseAddress(img);
                if (base && pw > 0 && ph > 0) {
                    /* Sample upper-left quadrant center (away from moving test bar). */
                    size_t sx = pw / 4;
                    size_t sy = ph / 4;
                    const uint8_t *px = base + sy * bpr + sx * 4;
                    uint8_t rgb[3] = { px[2], px[1], px[0] }; /* BGRA -> RGB */
                    if (count == 0) {
                        memcpy(out_info->first_frame_rgb, rgb, 3);
                    }
                    memcpy(out_info->last_frame_rgb, rgb, 3);
                }
                CVPixelBufferUnlockBaseAddress(img, kCVPixelBufferLock_ReadOnly);
            }
            count += 1;
            CFRelease(sb);
        }
        out_info->decoded_frames = count;
        if (reader.status == AVAssetReaderStatusFailed) {
            write_err(err_buf, err_buf_len,
                [NSString stringWithFormat:@"AVAssetReader failed: %@", reader.error]);
            return false;
        }
        return count > 0;
    }
}

void *nai_test_iosurface_create_bgra(uint32_t width, uint32_t height, uint32_t *out_surface_id) {
    @autoreleasepool {
        size_t bpr = (((size_t)width * 4) + 63) & ~(size_t)63;
        NSDictionary *props = @{
            (id)kIOSurfaceWidth:           @(width),
            (id)kIOSurfaceHeight:          @(height),
            (id)kIOSurfaceBytesPerElement: @(4),
            (id)kIOSurfaceBytesPerRow:     @(bpr),
            (id)kIOSurfaceAllocSize:       @(bpr * (size_t)height),
            (id)kIOSurfacePixelFormat:     @(kCVPixelFormatType_32BGRA),
            (id)kIOSurfaceIsGlobal:        @YES,
        };
        IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
        if (!s) return NULL;
        if (out_surface_id) {
            *out_surface_id = IOSurfaceGetID(s);
        }
        return (void *)s;
    }
}

bool nai_test_iosurface_fill_bgra(
    void    *surface_ref,
    uint8_t  r,
    uint8_t  g,
    uint8_t  b,
    uint32_t bar_x,
    uint32_t bar_w
) {
    if (!surface_ref) return false;
    IOSurfaceRef s = (IOSurfaceRef)surface_ref;
    if (IOSurfaceLock(s, 0, NULL) != kIOReturnSuccess) return false;
    size_t w = IOSurfaceGetWidth(s);
    size_t h = IOSurfaceGetHeight(s);
    size_t bpr = IOSurfaceGetBytesPerRow(s);
    uint8_t *base = (uint8_t *)IOSurfaceGetBaseAddress(s);
    if (base) {
        for (size_t y = 0; y < h; y++) {
            uint8_t *row = base + y * bpr;
            for (size_t x = 0; x < w; x++) {
                bool in_bar = (bar_w > 0 && y > h / 2 && x >= bar_x && x < bar_x + bar_w);
                uint8_t *px = row + x * 4;
                if (in_bar) {
                    px[0] = 255; px[1] = 255; px[2] = 255; px[3] = 255;
                } else {
                    px[0] = b; px[1] = g; px[2] = r; px[3] = 255;
                }
            }
        }
    }
    IOSurfaceUnlock(s, 0, NULL);
    return true;
}

void nai_test_iosurface_release(void *surface_ref) {
    if (surface_ref) {
        CFRelease((IOSurfaceRef)surface_ref);
    }
}
