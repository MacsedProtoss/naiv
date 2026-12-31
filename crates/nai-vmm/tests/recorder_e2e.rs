//! End-to-end cross-process hardware screen recording tests for `nai-vmm --recorder-for`.
//!
//! Spawns real `nai-vmm` child processes that import global BGRA `IOSurface`s across
//! process boundaries via `IOSurfaceLookup` (zero CPU copies), convert BGRA->NV12 on GPU
//! via `VTPixelTransferSession`, encode via Apple Silicon VideoToolbox, and write
//! fragmented and faststart MP4 files verified by `AVAssetReader` (`probe_video_file`).

use nai_gpu::recorder::{clock_uptime_ns, probe_video_file, RecorderStats, TestSurfaceRing};
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_nai-vmm")
}

fn short_sock(tag: &str) -> PathBuf {
    // Keep Unix socket path well under macOS's 104-byte SUN_LEN limit.
    let p = PathBuf::from(format!("/tmp/nai-e2e-{tag}-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

fn temp_out_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nai-vmm-e2e-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp out dir");
    dir
}

// Cold encoder startup can take longer than the recorder's stale-frame threshold.
// Timestamp the remaining frames only once the writer has opened the output.
fn wait_for_writer(path: &Path) {
    let start = Instant::now();
    while !path.exists() {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "writer did not start"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

// Skip payloads by box size: compressed video can itself contain "moov" or "moof".
fn assert_faststart(path: &Path) {
    let bytes = std::fs::read(path).unwrap();
    let mut data = bytes.as_slice();
    let mut boxes = Vec::new();
    while !data.is_empty() {
        assert!(data.len() >= 8, "truncated MP4 box header");
        let size = u32::from_be_bytes(data[..4].try_into().unwrap());
        boxes.push(std::str::from_utf8(&data[4..8]).unwrap());
        let len = match size {
            0 => data.len(),
            1 => {
                assert!(data.len() >= 16, "truncated extended box size");
                let n = u64::from_be_bytes(data[8..16].try_into().unwrap());
                assert!(n >= 16);
                usize::try_from(n).unwrap()
            }
            n => n as usize,
        };
        assert!(
            (8..=data.len()).contains(&len),
            "invalid MP4 box size {len}"
        );
        data = &data[len..];
    }
    assert_eq!(
        boxes.iter().filter(|&&b| b == "moov").count(),
        1,
        "{boxes:?}"
    );
    let moov = boxes.iter().position(|b| *b == "moov").unwrap();
    let mdat = boxes
        .iter()
        .position(|b| *b == "mdat")
        .expect("missing mdat");
    assert!(moov < mdat && !boxes.contains(&"moof"), "{boxes:?}");
}

#[test]
fn test_out_of_process_recorder_sigterm_flushes_hevc_mp4() {
    let sock_path = short_sock("sigterm");
    let out_dir = temp_out_dir("sigterm");
    let mp4_path = out_dir.join("out.mp4");
    let stats_path = out_dir.join("stats.json");

    let ring = TestSurfaceRing::new(640, 360);
    ring.fill(0, [220, 25, 25], 80, 60); // vivid red
    ring.fill(1, [25, 210, 40], 240, 60); // vivid green
    ring.fill(2, [30, 60, 230], 420, 60); // vivid blue

    let listener = UnixListener::bind(&sock_path).expect("bind mock ctrl.sock");

    let child = Command::new(bin_path())
        .arg("--recorder-for")
        .arg(&sock_path)
        .arg("--record")
        .arg(&mp4_path)
        .arg("--record-codec")
        .arg("hevc")
        .arg("--record-fps")
        .arg("30")
        .arg("--record-stats-json")
        .arg(&stats_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn nai-vmm --recorder-for");

    let (mut stream, _) = listener.accept().expect("accept recorder connection");
    let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
    let mut req_line = String::new();
    reader
        .read_line(&mut req_line)
        .expect("read display_subscribe request");
    let req: Value = serde_json::from_str(&req_line).expect("parse subscribe JSON");
    assert_eq!(req["method"], "display_subscribe");
    assert_eq!(req["params"]["cursor"], Value::Bool(false));
    assert_eq!(req["params"]["max_fps"], Value::from(30));

    let ack = serde_json::json!({
        "id": req["id"],
        "result": { "subscribed": true, "max_fps": 30, "cursor": false }
    });
    writeln!(stream, "{ack}").expect("write subscribe ack");

    // Stream frame 0 (red) and wait for VideoToolbox + AVAssetWriter initialization
    // to create the MP4 on disk so cold-start latency under parallel test load never
    // races with SIGTERM.
    let f0 = ring.frame_info(1, 1, 0, clock_uptime_ns());
    writeln!(
        stream,
        "{}",
        serde_json::json!({ "event": "frame", "frame": f0 })
    )
    .expect("write frame 0");
    stream.flush().expect("flush frame 0");

    wait_for_writer(&mp4_path);
    let base_pts_ns = clock_uptime_ns();
    let step_ns = 33_333_333u64;

    // Stream remaining 14 frames at 30fps: middle frames green, final frames blue.
    for i in 1..15u64 {
        let slot = if i >= 12 { 2 } else { 1 };
        let frame = ring.frame_info(1, i + 1, slot, base_pts_ns + i * step_ns);
        let ev = serde_json::json!({ "event": "frame", "frame": frame });
        writeln!(stream, "{ev}").expect("write frame event");
        std::thread::sleep(Duration::from_millis(25));
    }
    stream.flush().expect("flush frames");
    // Give the detached encoder a brief moment to ingest the final frame before SIGTERM.
    std::thread::sleep(Duration::from_millis(250));

    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }

    let output = child.wait_with_output().expect("wait for recorder child");
    assert!(
        output.status.success(),
        "recorder failed on SIGTERM ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    let stats_raw = std::fs::read_to_string(&stats_path).expect("read stats.json");
    let stats: RecorderStats = serde_json::from_str(&stats_raw).expect("parse RecorderStats");
    assert_eq!(stats.codec, "hevc");
    assert_eq!(stats.width, 640);
    assert_eq!(stats.height, 360);
    assert!(stats.hardware_accelerated, "expected HW HEVC encoder");
    assert!(
        stats.frames_encoded >= 12,
        "expected >= 12 encoded frames, got {}",
        stats.frames_encoded
    );

    let probe = probe_video_file(&mp4_path).expect("probe HEVC MP4 via AVAssetReader");
    assert_eq!(probe.codec_fourcc, "hvc1");
    assert_eq!(probe.width, 640);
    assert_eq!(probe.height, 360);
    assert!(
        probe.decoded_frames >= 12,
        "expected >= 12 decoded frames, got {}",
        probe.decoded_frames
    );
    assert!(
        probe.duration_ms >= 300 && probe.duration_ms < 10_000,
        "unexpected HEVC MP4 duration_ms={} (clock-domain bug?)",
        probe.duration_ms
    );
    assert!(
        probe.first_frame_rgb[0] > 150 && probe.first_frame_rgb[2] < 80,
        "expected red first frame, got {:?}",
        probe.first_frame_rgb
    );
    assert!(
        probe.last_frame_rgb[2] > 150 && probe.last_frame_rgb[0] < 80,
        "expected blue last frame, got {:?}",
        probe.last_frame_rgb
    );

    let _ = std::fs::remove_file(&sock_path);
    let _ = std::fs::remove_dir_all(&out_dir);
}

#[test]
fn test_out_of_process_recorder_eof_flushes_scaled_h264_mp4() {
    record_scaled_h264("eof-h264", false);
}

#[test]
fn faststart_writes_one_moov_before_media_without_fragments() {
    record_scaled_h264("faststart", true);
}

fn record_scaled_h264(tag: &str, faststart: bool) {
    let sock_path = short_sock(tag);
    let out_dir = temp_out_dir(tag);
    let mp4_path = out_dir.join("scaled.mp4");
    let stats_path = out_dir.join("stats.json");

    let ring = TestSurfaceRing::new(640, 360);
    ring.fill(0, [25, 200, 40], 100, 80); // green
    ring.fill(1, [230, 40, 30], 260, 80); // red
    ring.fill(2, [30, 70, 230], 420, 80); // blue

    let listener = UnixListener::bind(&sock_path).expect("bind mock ctrl.sock");

    let mut cmd = Command::new(bin_path());
    if faststart {
        cmd.arg("--record-faststart");
    }
    let child = cmd
        .arg("--recorder-for")
        .arg(&sock_path)
        .arg("--record")
        .arg(&mp4_path)
        .arg("--record-codec")
        .arg("h264")
        .arg("--record-fps")
        .arg("30")
        .arg("--record-width")
        .arg("320")
        .arg("--record-height")
        .arg("180")
        .arg("--record-stats-json")
        .arg(&stats_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn nai-vmm --recorder-for");

    let (mut stream, _) = listener.accept().expect("accept recorder");
    let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
    let mut req_line = String::new();
    reader.read_line(&mut req_line).expect("read subscribe");
    let req: Value = serde_json::from_str(&req_line).expect("parse subscribe");
    writeln!(
        stream,
        "{}",
        serde_json::json!({ "id": req["id"], "result": { "subscribed": true } })
    )
    .expect("write ack");

    let mut base_pts_ns = clock_uptime_ns();
    let step_ns = 33_333_333u64;
    for i in 0..12u64 {
        let slot = (i % 3) as u32;
        let frame = ring.frame_info(2, i + 1, slot, base_pts_ns + i * step_ns);
        writeln!(
            stream,
            "{}",
            serde_json::json!({ "event": "frame", "frame": frame })
        )
        .expect("write frame");
        if i == 0 {
            wait_for_writer(&mp4_path);
            base_pts_ns = clock_uptime_ns();
        }
    }
    stream.flush().expect("flush");
    // Abruptly close socket (simulates `nai-manager stop_vm` SIGKILLing `nai-vmm`).
    drop(reader);
    drop(stream);
    drop(listener);

    let output = child.wait_with_output().expect("wait for recorder");
    assert!(
        output.status.success(),
        "recorder failed on EOF ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    let stats: RecorderStats =
        serde_json::from_str(&std::fs::read_to_string(&stats_path).expect("read stats"))
            .expect("parse stats");
    assert_eq!(stats.codec, "h264");
    assert_eq!(stats.width, 320);
    assert_eq!(stats.height, 180);
    assert!(stats.hardware_accelerated);
    assert!(stats.frames_encoded >= 10);

    if faststart {
        assert_faststart(&mp4_path);
    }
    let probe = probe_video_file(&mp4_path).expect("probe scaled H.264 MP4");
    assert_eq!(probe.codec_fourcc, "avc1");
    assert_eq!(probe.width, 320);
    assert_eq!(probe.height, 180);
    assert!(probe.decoded_frames >= 10);
    assert!(
        probe.duration_ms >= 300 && probe.duration_ms < 10_000,
        "unexpected H.264 MP4 duration_ms={}",
        probe.duration_ms
    );

    let _ = std::fs::remove_file(&sock_path);
    let _ = std::fs::remove_dir_all(&out_dir);
}

#[test]
fn test_concurrent_four_vm_hardware_recorders() {
    const N: usize = 4;
    let out_dir = temp_out_dir("multi4");
    let start = Instant::now();

    let handles: Vec<_> = (0..N)
        .map(|idx| {
            let out_dir = out_dir.clone();
            std::thread::spawn(move || {
                let tag = format!("m4-{idx}");
                let sock_path = short_sock(&tag);
                let mp4_path = out_dir.join(format!("vm-{idx}.mp4"));
                let stats_path = out_dir.join(format!("vm-{idx}.stats.json"));

                let ring = TestSurfaceRing::new(1280, 720);
                ring.fill(0, [220, 30, 30], 100, 80);
                ring.fill(1, [30, 210, 40], 400, 80);
                ring.fill(2, [30, 60, 230], 700, 80);

                let listener = UnixListener::bind(&sock_path).expect("bind sock");
                let child = Command::new(bin_path())
                    .arg("--recorder-for")
                    .arg(&sock_path)
                    .arg("--record")
                    .arg(&mp4_path)
                    .arg("--record-codec")
                    .arg("hevc")
                    .arg("--record-fps")
                    .arg("30")
                    .arg("--record-stats-json")
                    .arg(&stats_path)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .spawn()
                    .expect("spawn recorder");

                let (mut stream, _) = listener.accept().expect("accept");
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut req_line = String::new();
                reader.read_line(&mut req_line).expect("read req");
                let req: Value = serde_json::from_str(&req_line).expect("parse req");
                writeln!(
                    stream,
                    "{}",
                    serde_json::json!({ "id": req["id"], "result": { "subscribed": true } })
                )
                .expect("write ack");

                let mut base_pts_ns = clock_uptime_ns();
                let step_ns = 33_333_333u64;
                for f in 0..20u64 {
                    let frame =
                        ring.frame_info(1, f + 1, (f % 3) as u32, base_pts_ns + f * step_ns);
                    writeln!(
                        stream,
                        "{}",
                        serde_json::json!({ "event": "frame", "frame": frame })
                    )
                    .expect("write frame");
                    if f == 0 {
                        wait_for_writer(&mp4_path);
                        base_pts_ns = clock_uptime_ns();
                    }
                }
                stream.flush().expect("flush");
                drop(reader);
                drop(stream);
                drop(listener);

                let output = child.wait_with_output().expect("wait");
                assert!(
                    output.status.success(),
                    "vm-{idx} recorder failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );

                let stats: RecorderStats = serde_json::from_str(
                    &std::fs::read_to_string(&stats_path).expect("read stats"),
                )
                .expect("parse stats");
                assert!(stats.hardware_accelerated);
                assert!(
                    stats.frames_encoded >= 18,
                    "vm-{idx} encoded {}",
                    stats.frames_encoded
                );

                let probe = probe_video_file(&mp4_path).expect("probe vm mp4");
                assert_eq!(probe.codec_fourcc, "hvc1");
                assert_eq!(probe.width, 1280);
                assert_eq!(probe.height, 720);
                assert!(probe.decoded_frames >= 18);
                assert!(
                    probe.duration_ms >= 500 && probe.duration_ms < 10_000,
                    "vm-{idx} unexpected duration_ms={}",
                    probe.duration_ms
                );

                let _ = std::fs::remove_file(&sock_path);
                (stats, probe)
            })
        })
        .collect();

    for (idx, h) in handles.into_iter().enumerate() {
        let (stats, probe) = h
            .join()
            .unwrap_or_else(|_| panic!("vm-{idx} thread panicked"));
        eprintln!(
            "vm-{idx}: {}x{} {} hw={} encoded={} decoded={} duration={}ms",
            probe.width,
            probe.height,
            probe.codec_fourcc,
            stats.hardware_accelerated,
            stats.frames_encoded,
            probe.decoded_frames,
            probe.duration_ms
        );
    }
    eprintln!(
        "4 concurrent 720p HEVC out-of-process recorders completed in {:?}",
        start.elapsed()
    );
    let _ = std::fs::remove_dir_all(&out_dir);
}
