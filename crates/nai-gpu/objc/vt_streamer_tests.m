// Exercise the real frame handler without reserving a hardware codec.
#import <VideoToolbox/VideoToolbox.h>
#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#include <assert.h>
#include <stdlib.h>
#include <string.h>

enum delivery { output_ok, queued_late, fail_enqueue, fail_flush, fail_callback, skipped };
static enum delivery delivery;
static CVPixelBufferPoolRef test_pool;
static int completions, waits, buffers;
static bool requested;
static VTCompressionOutputHandler pending;

static void free_bytes(void *ctx, void *block, size_t n) {
    (void)ctx;
    assert(n == 5);
    free(block);
    buffers--;
}

static void produce(void) {
    CMBlockBufferRef block = NULL;
    CMSampleBufferRef sample = NULL;
    size_t n = 5;
    // CoreMedia packs this struct to four-byte alignment. Assign the callback at runtime.
    void (*volatile cleanup)(void *, void *, size_t) = free_bytes;
    CMBlockBufferCustomBlockSource release = {0};
    release.version = kCMBlockBufferCustomBlockSourceVersion;
    release.FreeBlock = cleanup;
    assert(pending);
    assert(CMBlockBufferCreateWithMemoryBlock(NULL, memcpy(malloc(n), "frame", n), n, NULL,
           &release, 0, n, 0, &block) == noErr);
    buffers++;
    assert(CMSampleBufferCreateReady(NULL, block, NULL, 1, 0, NULL, 1, &n, &sample) == noErr);
    CFRelease(block);
    pending(noErr, 0, sample);
    pending = nil;
    CFRelease(sample);
}

static OSStatus enqueue(CFDictionaryRef options, VTCompressionOutputHandler cb) {
    if (delivery == fail_enqueue) return kVTVideoEncoderMalfunctionErr;
    assert(!pending);
    requested = options && CFDictionaryContainsKey(options, kVTEncodeFrameOptionKey_ForceKeyFrame);
    if (delivery == fail_callback) cb(kVTVideoEncoderMalfunctionErr, 0, NULL);
    else if (delivery == skipped) cb(noErr, kVTEncodeInfo_FrameDropped, NULL);
    else {
        pending = cb;
        if (delivery == output_ok) produce();
    }
    return noErr;
}

static long await_output(dispatch_semaphore_t sem) {
    waits++;
    return dispatch_semaphore_wait(sem, DISPATCH_TIME_NOW);
}
// No hardware device is required. The opaque session only needs to
// survive CFRelease. Real CoreMedia buffers still use their own lifetime.
static int sessions;
static bool deny_software;
static OSStatus prepare_status = noErr;
static OSStatus xfer_status = noErr;
static OSStatus create_session(CMVideoCodecType codec, CFDictionaryRef spec,
                               CFDictionaryRef attrs, VTCompressionSessionRef *out) {
    assert(codec == kCMVideoCodecType_H264 && attrs);
    sessions++;
    if (CFDictionaryGetValue(spec, kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder)
        == kCFBooleanFalse) {
        assert(!CFDictionaryContainsKey(spec, kVTVideoEncoderSpecification_RequireHardwareAcceleratedVideoEncoder));
        if (deny_software) return kVTVideoEncoderNotAvailableNowErr;
        delivery = output_ok;
    } else {
        assert(CFDictionaryGetValue(spec, kVTVideoEncoderSpecification_RequireHardwareAcceleratedVideoEncoder)
               == kCFBooleanTrue);
    }
    *out = (VTCompressionSessionRef)CFRetain(kCFNull);
    return noErr;
}
#define VTCompressionSessionCreate(a, w, h, codec, spec, attrs, b, cb, ctx, out) \
    create_session(codec, spec, attrs, out)
#define VTCompressionSessionPrepareToEncodeFrames(session) ({ OSStatus s = prepare_status; prepare_status = noErr; s; })
#define VTSessionSetProperty(session, name, value) ((void)(value))
#define VTCompressionSessionInvalidate(session) ((void)(session))
#define VTCompressionSessionGetPixelBufferPool(session) test_pool
#define VTPixelTransferSessionTransferImage(session, src, dst) ((void)(src), ({ OSStatus s = xfer_status; xfer_status = noErr; s; }))
#define VTCompressionSessionEncodeFrameWithOutputHandler(s, p, t, d, options, info, ...) \
    ((void)(t), enqueue(options, __VA_ARGS__))
#define VTCompressionSessionCompleteFrames(s, t) \
    (completions++, delivery == fail_flush ? kVTSessionMalfunctionErr : noErr)
#define dispatch_semaphore_wait(sem, deadline) await_output(sem)
#include "vt_streamer.m"

static void run(nai_vt_screen_encoder_t *e, enum delivery next, int result, uint32_t want_status) {
    delivery = next;
    completions = waits = 0;
    char error[128] = "";
    nai_vt_encode_out_t out = {0};
    bool need_key = !e->sent_record;
    @autoreleasepool {
        int rc = vt_encoder_encode_pixel_buffer(e, NULL, 16, 16, 0, false, 1, 2,
                                                 &out, error, sizeof(error));
        assert(rc == result);
        assert(completions == (next != fail_enqueue));
        assert(waits == (next != fail_enqueue && next != fail_flush));
        if (next != fail_enqueue) assert(requested == need_key);
        if (rc != 0) assert(error[0] && !out.payload_ptr);
        else if (next == output_ok) {
            assert(out.status == 0 && out.payload_len == 5 && !memcmp(out.payload_ptr, "frame", 5));
        } else assert(out.status == want_status && !out.payload_ptr);
        nai_vt_encode_out_free(&out);
        if (next == queued_late || next == fail_flush) produce();
    }
    assert(!pending && buffers == 0);
}

static void test_fallback_slots(void) {
    nai_vt_screen_encoder_t *a = nai_vt_encoder_create(), *b = nai_vt_encoder_create();
    assert(a && b && !vt_reserve_software(a, 0, kVTSessionMalfunctionErr));
    nai_vt_encoder_allow_h264_fallback(a, 1);
    nai_vt_encoder_allow_h264_fallback(b, 1);
    assert(!vt_reserve_software(a, 1, kVTVideoEncoderMalfunctionErr));
    assert(!vt_reserve_software(a, 0, kVTParameterErr));
    assert(!vt_reserve_software(a, 0, noErr));
    assert(vt_reserve_software(a, 0, kVTSessionMalfunctionErr));
    assert(!vt_reserve_software(a, 0, kVTSessionMalfunctionErr));
    assert(!vt_reserve_software(b, 0, kVTVideoEncoderNotAvailableNowErr));
    nai_vt_encoder_destroy(a);
    assert(vt_reserve_software(b, 0, kVTVideoEncoderNotAvailableNowErr));
    vt_release_software(b);
    assert(vt_reserve_software(b, 0, kVTVideoEncoderMalfunctionErr));
    nai_vt_encoder_destroy(b);
    assert(!atomic_load(&vt_software_sessions));
}

static void test_retry(bool fail) {
    nai_vt_screen_encoder_t *e = nai_vt_encoder_create();
    assert(e);
    nai_vt_encoder_allow_h264_fallback(e, 1);
    char err[128] = "";
    sessions = 0;
    deny_software = fail;
    assert(vt_encoder_ensure_session(e, 16, 16, 0, 16, 16, 30, 80000, err, sizeof(err)) == 0);
    e->sent_record = true;
    delivery = fail_callback;
    requested = false;
    nai_vt_encode_out_t out = {0};
    @autoreleasepool {
        int rc = vt_encoder_encode_pixel_buffer(e, NULL, 16, 16, 0, false, 1, 2, &out, err, sizeof(err));
        assert(sessions == 2);
        if (fail) {
            assert(rc == -1 && err[0] && !e->software && !out.payload_ptr);
            assert(!atomic_load(&vt_software_sessions));
        } else {
            assert(rc == 0 && !err[0] && e->software && requested && out.session_seq == 2);
            assert(out.status == 0 && out.payload_len == 5);
            assert(vt_encoder_ensure_session(e, 16, 16, 0, 16, 16, 30, 80000, err, sizeof(err)) == 0);
            assert(sessions == 2);
        }
        nai_vt_encode_out_free(&out);
    }
    nai_vt_encoder_destroy(e);
    assert(!atomic_load(&vt_software_sessions) && !pending && !buffers);
}

int main(void) {
    @autoreleasepool {
        NSDictionary *attrs = @{
            (__bridge NSString *)kCVPixelBufferWidthKey:@16,
            (__bridge NSString *)kCVPixelBufferHeightKey:@16,
            (__bridge NSString *)kCVPixelBufferPixelFormatTypeKey:@(kCVPixelFormatType_32BGRA)
        };
        assert(CVPixelBufferPoolCreate(NULL, NULL, (__bridge CFDictionaryRef)attrs, &test_pool) == noErr);
        nai_vt_screen_encoder_t e = { .fps = 60, .out_w = 16, .out_h = 16, .sent_record = true };
        run(&e, output_ok, 0, 0);
        run(&e, skipped, 0, 2);
        run(&e, queued_late, 0, 2);
        assert(!e.sent_record);
        run(&e, output_ok, 0, 0);
        run(&e, fail_enqueue, -1, 0);
        assert(!e.sent_record);
        e.sent_record = true;
        run(&e, fail_flush, -1, 0);
        assert(!e.sent_record);
        e.sent_record = true;
        run(&e, fail_callback, -1, 0);
        assert(!e.sent_record);
        // Every session/hardware failure (including kVTSessionMalfunctionErr on flush and
        // prepare errors) must destroy e->vt even when SW fallback is disabled.
        {
            nai_vt_screen_encoder_t *hw = nai_vt_encoder_create();
            char err[128] = {0};
            for (int i = 0; i < 3; i++) {
                enum delivery mode = (i == 0) ? fail_callback : (i == 1) ? fail_flush : fail_enqueue;
                assert(vt_encoder_ensure_session(hw, 16, 16, 0, 16, 16, 30, 80000, err, sizeof(err)) == 0);
                assert(hw->vt != NULL);
                hw->sent_record = true;
                run(hw, mode, -1, 0);
                assert(!hw->sent_record && hw->vt == NULL);
            }
            prepare_status = kVTParameterErr;
            assert(vt_encoder_ensure_session(hw, 16, 16, 0, 16, 16, 30, 80000, err, sizeof(err)) == -1);
            assert(hw->vt == NULL);

            // Broken VTPixelTransferSession must destroy e->vt / e->transfer without
            // mis-attributing pixel transfer failure to H.264 hardware encoder fallback.
            nai_vt_encoder_allow_h264_fallback(hw, 1);
            OSStatus xfer_errs[2] = { kVTSessionMalfunctionErr, kVTInvalidSessionErr };
            for (int i = 0; i < 2; i++) {
                assert(vt_encoder_ensure_session(hw, 16, 16, 0, 16, 16, 30, 80000, err, sizeof(err)) == 0);
                assert(hw->vt != NULL && hw->transfer != NULL && !hw->software);
                hw->sent_record = true;
                xfer_status = xfer_errs[i];
                nai_vt_encode_out_t out = {0};
                int rc = vt_encoder_encode_pixel_buffer(hw, NULL, 16, 16, 0, false, 1, 2, &out, err, sizeof(err));
                assert(rc == -1 && !hw->sent_record && hw->vt == NULL && hw->transfer == NULL);
                assert(!hw->software && !atomic_load(&vt_software_sessions));
                nai_vt_encode_out_free(&out);
            }

            prepare_status = kVTVideoEncoderNotAvailableNowErr;
            assert(vt_encoder_ensure_session(hw, 16, 16, 0, 16, 16, 30, 80000, err, sizeof(err)) == 0);
            assert(hw->vt != NULL && hw->software);
            nai_vt_encoder_destroy(hw);
            assert(!atomic_load(&vt_software_sessions));
        }
        test_retry(false);
        test_retry(true);
        CVPixelBufferPoolRelease(test_pool);
        test_fallback_slots();
    }
    puts("VideoToolbox callback tests passed");
    return 0;
}
