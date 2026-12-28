#ifndef NAI_VIDEO_RECORDER_H
#define NAI_VIDEO_RECORDER_H

#include "pvg_bridge.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum NaiVideoCodec {
    NAI_VIDEO_CODEC_HEVC = 0,
    NAI_VIDEO_CODEC_H264 = 1,
} NaiVideoCodec;

typedef struct NaiRecorderConfig {
    const char *output_path_utf8;
    uint32_t    width;                 /* 0 = adopt from first frame */
    uint32_t    height;                /* 0 = adopt from first frame */
    uint32_t    codec;                 /* NaiVideoCodec (0=HEVC, 1=H264) */
    uint32_t    max_fps;               /* 0 = uncapped VFR */
    uint32_t    bitrate_bps;           /* 0 = auto based on resolution & codec */
    uint32_t    keyframe_interval_sec; /* 0 = default 2s */
    uint32_t    fragment_interval_sec; /* 0 = default 2s (crash-safe fMP4); ignored when faststart != 0 */
    uint8_t     faststart;             /* non-zero = single-moov faststart MP4 (moov before mdat) */
    bool        realtime;              /* true for live recording */
    bool        enable_audio;          /* true to mux AAC audio track into the same MP4 */
    uint32_t    audio_sample_rate;     /* 0 = default 48000 Hz */
    uint32_t    audio_channels;        /* 0 = default 2 (stereo) */
    uint32_t    audio_bitrate_bps;     /* 0 = default 128000 bps */
} NaiRecorderConfig;

typedef struct NaiRecorderStats {
    uint32_t width;
    uint32_t height;
    uint32_t codec;
    uint64_t frames_submitted;
    uint64_t frames_encoded;
    uint64_t frames_dropped_backpressure;
    uint64_t frames_dropped_encoder;
    uint64_t frames_dropped_writer;
    uint64_t duration_ms;
    bool     hardware_accelerated;
    uint64_t audio_frames_written;
    bool     has_audio_track;
} NaiRecorderStats;

typedef struct NaiVideoRecorder NaiVideoRecorder;

NaiVideoRecorder *nai_recorder_create(
    const NaiRecorderConfig *cfg,
    char                    *err_buf,
    size_t                   err_buf_len
);

/*
 * Imports the epoch's IOSurface ring once per epoch, converts active_slot BGRA
 * directly to a pooled NV12 IOSurface via hardware VTPixelTransferSession
 * (zero CPU pixel copies), and submits it to hardware VTCompressionSession.
 */
bool nai_recorder_submit_frame(
    NaiVideoRecorder          *r,
    const NaiDisplayFrameInfo *info,
    char                      *err_buf,
    size_t                     err_buf_len
);

/* Submits interleaved S16_LE PCM audio frames aligned with the monotonic video clock. */
bool nai_recorder_submit_audio_pcm(
    NaiVideoRecorder *r,
    const int16_t    *pcm,
    uint32_t          num_frames,
    uint64_t          pts_ns,
    char             *err_buf,
    size_t            err_buf_len
);

/* Returns live statistics without stopping the recorder. */
void nai_recorder_get_stats(NaiVideoRecorder *r, NaiRecorderStats *out_stats);

/*
 * Emits a final VFR hold-frame if time elapsed since the last frame, flushes
 * VTCompressionSession, finalizes AVAssetWriter (fMP4 trailer), and populates
 * out_stats. Caller must still call nai_recorder_destroy(r) afterwards.
 */
bool nai_recorder_finish(
    NaiVideoRecorder *r,
    NaiRecorderStats *out_stats,
    char             *err_buf,
    size_t            err_buf_len
);

void nai_recorder_destroy(NaiVideoRecorder *r);

/* Monotonic uptime clock in nanoseconds (matches NaiDisplayFrameInfo.pts_ns). */
uint64_t nai_clock_uptime_ns(void);

/* --------------------------------------------------------------------------
 * Native AVFoundation + IOSurface test helpers (also usable by diagnostics)
 * -------------------------------------------------------------------------- */

typedef struct NaiVideoProbeInfo {
    uint32_t width;
    uint32_t height;
    uint32_t codec_fourcc;
    uint64_t duration_ms;
    uint64_t decoded_frames;
    uint8_t  first_frame_rgb[3];
    uint8_t  last_frame_rgb[3];
} NaiVideoProbeInfo;

/* Inspects an MP4/MOV via AVURLAsset + AVAssetReader and decodes its frames. */
bool nai_probe_video_file(
    const char        *path_utf8,
    NaiVideoProbeInfo *out_info,
    char              *err_buf,
    size_t             err_buf_len
);

/* Allocates a global BGRA IOSurface (returns opaque retained IOSurfaceRef). */
void *nai_test_iosurface_create_bgra(uint32_t width, uint32_t height, uint32_t *out_surface_id);

/* Fills a test BGRA IOSurface with solid RGB + optional moving white bar. */
bool nai_test_iosurface_fill_bgra(
    void    *surface_ref,
    uint8_t  r,
    uint8_t  g,
    uint8_t  b,
    uint32_t bar_x,
    uint32_t bar_w
);

void nai_test_iosurface_release(void *surface_ref);

#ifdef __cplusplus
}
#endif

#endif /* NAI_VIDEO_RECORDER_H */
