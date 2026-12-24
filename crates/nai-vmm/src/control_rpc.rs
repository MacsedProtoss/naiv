use crate::recorder_supervisor::{RecorderSupervisor, StartRecordingParams};
use anyhow::Result;
use nai_devices::{
    ascii_char_to_evdev, key_name_to_evdev, macos_vk_to_evdev, pixels_to_abs, GesturePhase,
    MouseButton, ScrollMomentum, SwipeDirection, SwipeKind,
};
use nai_gpu::recorder::VideoCodec;
use nai_machine::{HostPressureLevel, VmMachine};
use nai_net::VmUserspaceNat;
use nai_protocol::{
    AgentMemStats, DiskMountMode, MemoryReclaimMode, RpcRequest, RpcResponse, SnapshotCommitMode,
    VmNetworkPolicy, VmNetworkRoutingSnapshot, NAI_AGENT_GUEST_PORT,
};
use nai_snapshot::SnapshotStore;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

pub(crate) async fn query_agent_mem_stats_quiet(
    dial_sock: &std::path::Path,
) -> Option<AgentMemStats> {
    let mut stream = tokio::time::timeout(
        Duration::from_millis(500),
        nai_net::dial_guest_tcp_quiet(dial_sock, NAI_AGENT_GUEST_PORT),
    )
    .await
    .ok()?
    .ok()?;
    tokio::time::timeout(
        Duration::from_millis(500),
        stream.write_all(b"{\"op\":\"mem_stats\"}\n"),
    )
    .await
    .ok()?
    .ok()?;
    let mut line = String::new();
    let mut reader = BufReader::new(stream);
    tokio::time::timeout(Duration::from_millis(500), reader.read_line(&mut line))
        .await
        .ok()?
        .ok()?;
    let val: serde_json::Value = serde_json::from_str(line.trim()).ok()?;
    if !val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        return None;
    }
    serde_json::from_value(val.get("mem_stats")?.clone()).ok()
}

async fn request_agent_quiesce_trim_ubc(dial_sock: &std::path::Path) {
    let Ok(Ok(mut stream)) = tokio::time::timeout(
        Duration::from_millis(500),
        nai_net::dial_guest_tcp_quiet(dial_sock, NAI_AGENT_GUEST_PORT),
    )
    .await
    else {
        return;
    };
    let payload = b"{\"op\":\"quiesce_fs\",\"trim_ubc\":true}\n";
    if tokio::time::timeout(Duration::from_millis(500), stream.write_all(payload))
        .await
        .is_ok()
    {
        let mut line = String::new();
        let mut reader = BufReader::new(stream);
        let _ =
            tokio::time::timeout(Duration::from_millis(5000), reader.read_line(&mut line)).await;
    }
}

pub(crate) async fn serve_control_sock(
    listener: UnixListener,
    machine: Arc<VmMachine>,
    store: Arc<SnapshotStore>,
    run_dir: PathBuf,
    recorder: Arc<RecorderSupervisor>,
    startup_recorder: Option<Arc<nai_storage::StartupTraceRecorder>>,
    nat: Arc<VmUserspaceNat>,
) {
    while !machine.shutdown_flag.load(Ordering::Relaxed) {
        let Ok((stream, _)) = listener.accept().await else {
            break;
        };
        let machine = Arc::clone(&machine);
        let store = Arc::clone(&store);
        let run_dir = run_dir.clone();
        let recorder = Arc::clone(&recorder);
        let startup_recorder = startup_recorder.clone();
        let nat = Arc::clone(&nat);
        tokio::spawn(async move {
            let (rd, mut wr) = stream.into_split();
            let mut lines = BufReader::new(rd).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let req: RpcRequest = match serde_json::from_str(&line) {
                    Ok(r) => r,
                    Err(e) => {
                        let resp = RpcResponse::err(0, -32700, format!("parse error: {e}"));
                        let _ = wr
                            .write_all(
                                format!("{}\n", serde_json::to_string(&resp).unwrap()).as_bytes(),
                            )
                            .await;
                        continue;
                    }
                };
                if req.method == "display_subscribe" {
                    let Some(ref gpu) = machine.gpu else {
                        let resp = RpcResponse::err(
                            req.id,
                            -32000,
                            "VM has no active ParavirtualizedGraphics display",
                        );
                        let _ = wr
                            .write_all(
                                format!("{}\n", serde_json::to_string(&resp).unwrap()).as_bytes(),
                            )
                            .await;
                        continue;
                    };
                    let max_fps = req
                        .params
                        .get("max_fps")
                        .and_then(|v| v.as_u64())
                        .and_then(|n| u32::try_from(n).ok())
                        .filter(|&n| n > 0);
                    let send_cursor = req
                        .params
                        .get("cursor")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true);
                    let is_recorder = req
                        .params
                        .get("recorder")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let _recorder_guard = is_recorder.then(|| recorder.acquire_external_guard());
                    let _viewer_guard = gpu.attach_viewer_paced(max_fps);
                    machine.reclaim.note_activity();
                    let mut frame_rx = gpu.subscribe_frames();
                    let mut cursor_rx = gpu.subscribe_cursor();
                    let mut last_sent_glyph_hash: u64 = 0;

                    if let Ok(info) = gpu.display_info() {
                        let msg = serde_json::json!({ "event": "frame", "frame": info });
                        if wr.write_all(format!("{msg}\n").as_bytes()).await.is_err() {
                            break;
                        }
                    }
                    if send_cursor {
                        let initial_cursor = cursor_rx.borrow_and_update().clone();
                        if initial_cursor.seq > 0 || initial_cursor.has_glyph {
                            if initial_cursor.has_glyph {
                                last_sent_glyph_hash = initial_cursor.glyph_hash;
                            }
                            let msg =
                                serde_json::json!({ "event": "cursor", "cursor": initial_cursor });
                            if wr.write_all(format!("{msg}\n").as_bytes()).await.is_err() {
                                break;
                            }
                        }
                    }
                    loop {
                        tokio::select! {
                            changed = frame_rx.changed() => {
                                if changed.is_err() {
                                    break;
                                }
                                let info = *frame_rx.borrow();
                                let msg = serde_json::json!({ "event": "frame", "frame": info });
                                if wr.write_all(format!("{msg}\n").as_bytes()).await.is_err() {
                                    break;
                                }
                            }
                            changed = cursor_rx.changed(), if send_cursor => {
                                if changed.is_err() {
                                    break;
                                }
                                let mut cursor = cursor_rx.borrow().clone();
                                if cursor.has_glyph && cursor.glyph_hash == last_sent_glyph_hash {
                                    cursor.rgba_b64.clear();
                                } else if cursor.has_glyph && !cursor.rgba_b64.is_empty() {
                                    last_sent_glyph_hash = cursor.glyph_hash;
                                }
                                let msg = serde_json::json!({ "event": "cursor", "cursor": cursor });
                                if wr.write_all(format!("{msg}\n").as_bytes()).await.is_err() {
                                    break;
                                }
                            }
                            client_line = lines.next_line() => {
                                match client_line {
                                    Ok(None) | Err(_) => break,
                                    Ok(Some(_)) => {}
                                }
                            }
                        }
                    }
                    break;
                }
                let resp = handle_control_rpc(
                    req,
                    &machine,
                    &store,
                    &run_dir,
                    &recorder,
                    startup_recorder.as_ref(),
                    &nat,
                )
                .await;
                let _ = wr
                    .write_all(format!("{}\n", serde_json::to_string(&resp).unwrap()).as_bytes())
                    .await;
            }
        });
    }
}

fn parse_mouse_button(val: Option<&serde_json::Value>) -> MouseButton {
    match val {
        Some(v) if v.is_u64() => match v.as_u64().unwrap_or(0) {
            1 => MouseButton::Right,
            2 => MouseButton::Middle,
            3 => MouseButton::Side,
            4 => MouseButton::Extra,
            _ => MouseButton::Left,
        },
        Some(v) if v.is_string() => {
            match v.as_str().unwrap_or("left").to_ascii_lowercase().as_str() {
                "right" | "r" | "secondary" | "2" => MouseButton::Right,
                "middle" | "m" | "3" => MouseButton::Middle,
                "side" | "back" | "4" => MouseButton::Side,
                "extra" | "forward" | "5" => MouseButton::Extra,
                _ => MouseButton::Left,
            }
        }
        _ => MouseButton::Left,
    }
}

fn resolve_abs_coords(params: &serde_json::Value, machine: &VmMachine) -> Option<(u32, u32)> {
    if let (Some(xn), Some(yn)) = (
        params.get("x_norm").and_then(|v| v.as_u64()),
        params.get("y_norm").and_then(|v| v.as_u64()),
    ) {
        return Some((
            xn.min(nai_devices::ABS_COORD_MAX as u64) as u32,
            yn.min(nai_devices::ABS_COORD_MAX as u64) as u32,
        ));
    }
    if let (Some(x), Some(y)) = (
        params.get("x").and_then(|v| v.as_f64()),
        params.get("y").and_then(|v| v.as_f64()),
    ) {
        let (w, h) = machine
            .gpu_stats()
            .filter(|s| s.width > 0 && s.height > 0)
            .map(|s| (s.width, s.height))
            .unwrap_or((
                machine.config.display_width.unwrap_or(1280),
                machine.config.display_height.unwrap_or(800),
            ));
        return Some(pixels_to_abs(x, y, w, h));
    }
    None
}

async fn handle_control_rpc(
    req: RpcRequest,
    machine: &Arc<VmMachine>,
    store: &Arc<SnapshotStore>,
    run_dir: &std::path::Path,
    recorder: &Arc<RecorderSupervisor>,
    startup_recorder: Option<&Arc<nai_storage::StartupTraceRecorder>>,
    nat: &Arc<VmUserspaceNat>,
) -> RpcResponse {
    match req.method.as_str() {
        "status" => {
            let gpu = machine.gpu_stats().map(|s| {
                serde_json::json!({
                    "width": s.width,
                    "height": s.height,
                    "guest_present_count": s.guest_present_count,
                    "host_present_count": s.host_present_count,
                    "gfx_irq_count": s.gfx_irq_count,
                    "iosfc_irq_count": s.iosfc_irq_count,
                    "frame_seq": s.frame_seq,
                    "epoch": s.epoch,
                })
            });
            RpcResponse::ok(
                req.id,
                serde_json::json!({
                    "vm_id": machine.config.vm_id,
                    "profile": machine.config.profile,
                    "cpus": machine.config.cpus,
                    "memory_mib": machine.config.memory_mib,
                    "running": !machine.shutdown_flag.load(Ordering::Relaxed),
                    "paused": machine.control.is_paused(),
                    "panicked": machine.pvpanic.has_panicked(),
                    "gpu": gpu,
                    "input": {
                        "keyboard": machine.input_kbd.is_some(),
                        "trackpad": machine.input_trackpad().is_some(),
                        "pointer": machine.input_ptr.is_some(),
                    },
                    "camera": machine.xhci.as_ref().map(|x| x.camera_status()),
                    "memory_reclaim": machine.reclaim.summary(),
                }),
            )
        }
        "display_info" => {
            let Some(ref gpu) = machine.gpu else {
                return RpcResponse::err(
                    req.id,
                    -32000,
                    "VM has no active ParavirtualizedGraphics display",
                );
            };
            match gpu.display_info() {
                Ok(info) => RpcResponse::ok(req.id, serde_json::to_value(info).unwrap()),
                Err(e) => RpcResponse::err(req.id, -32000, format!("display_info failed: {e:#}")),
            }
        }
        "display_resize" => {
            let Some(ref gpu) = machine.gpu else {
                return RpcResponse::err(
                    req.id,
                    -32000,
                    "VM has no active ParavirtualizedGraphics display",
                );
            };
            if recorder.is_recording() {
                return RpcResponse::err(
                    req.id,
                    -32000,
                    "cannot resize display while screen recording is active",
                );
            }
            let req_w = req.params.get("width").and_then(|v| v.as_u64());
            let req_h = req.params.get("height").and_then(|v| v.as_u64());
            let hidpi_opt = req.params.get("hidpi").and_then(|v| v.as_bool());
            let scale_opt = match req.params.get("scale") {
                None | Some(serde_json::Value::Null) => None,
                Some(v) => match v.as_u64() {
                    Some(s @ 1..=3) => Some(s as u32),
                    _ => {
                        return RpcResponse::err(
                            req.id,
                            -32602,
                            "'scale' must be an integer in 1..=3",
                        );
                    }
                },
            };
            let explicit_scale = scale_opt.or_else(|| hidpi_opt.map(|h| if h { 2 } else { 1 }));
            if (req_w.is_some() != req_h.is_some()) || (req_w.is_none() && explicit_scale.is_none())
            {
                return RpcResponse::err(
                    req.id,
                    -32602,
                    "specify both 'width' and 'height' (in logical points), and/or 'scale' (1..=3) / 'hidpi' (bool)",
                );
            }
            let stats = gpu.stats();
            let cur_scale = stats.scale_factor.clamp(1, 3);
            let new_scale = explicit_scale.unwrap_or(cur_scale);
            let effective_hidpi = new_scale >= 2;
            let logical_w = req_w.map(|v| v as u32).unwrap_or_else(|| {
                if stats.width > 0 {
                    (stats.width + cur_scale / 2) / cur_scale
                } else {
                    1280
                }
            });
            let logical_h = req_h.map(|v| v as u32).unwrap_or_else(|| {
                if stats.height > 0 {
                    (stats.height + cur_scale / 2) / cur_scale
                } else {
                    800
                }
            });
            let refresh_hz = req
                .params
                .get("refresh_hz")
                .and_then(|v| v.as_u64())
                .unwrap_or(60) as u32;
            let (phys_w, phys_h) =
                nai_gpu::logical_to_physical_dims_scaled(logical_w, logical_h, new_scale);
            match gpu.reconfigure_display_scaled(phys_w, phys_h, refresh_hz, explicit_scale) {
                Ok(()) => RpcResponse::ok(
                    req.id,
                    serde_json::json!({
                        "ok": true,
                        "width": phys_w,
                        "height": phys_h,
                        "logical_width": phys_w / new_scale,
                        "logical_height": phys_h / new_scale,
                        "scale_factor": new_scale,
                        "hidpi": effective_hidpi,
                        "refresh_hz": refresh_hz,
                    }),
                ),
                Err(e) => RpcResponse::err(req.id, -32000, format!("display_resize failed: {e:#}")),
            }
        }
        "input_key" => {
            let Some(ref kbd) = machine.input_kbd else {
                return RpcResponse::err(req.id, -32000, "virtio-input keyboard not attached");
            };
            let pressed_opt = req.params.get("pressed").and_then(|v| v.as_bool());
            if let Some(vk) = req.params.get("macos_vk").and_then(|v| v.as_u64()) {
                let Some(code) = macos_vk_to_evdev(vk as u16) else {
                    return RpcResponse::ok(
                        req.id,
                        serde_json::json!({ "ok": true, "ignored": true, "macos_vk": vk }),
                    );
                };
                let sent = match pressed_opt {
                    Some(p) => kbd.send_key(code, p),
                    None => kbd.send_key_tap(code),
                };
                return RpcResponse::ok(
                    req.id,
                    serde_json::json!({ "ok": true, "code": code, "sent": sent }),
                );
            }
            if let Some(code) = req.params.get("code").and_then(|v| v.as_u64()) {
                let code = code as u16;
                let sent = match pressed_opt {
                    Some(p) => kbd.send_key(code, p),
                    None => kbd.send_key_tap(code),
                };
                return RpcResponse::ok(
                    req.id,
                    serde_json::json!({ "ok": true, "code": code, "sent": sent }),
                );
            }
            if let Some(key_str) = req.params.get("key").and_then(|v| v.as_str()) {
                if key_str.contains('+') && pressed_opt.is_none() {
                    let mut codes = Vec::new();
                    for part in key_str.split('+') {
                        let Some(c) = key_name_to_evdev(part.trim()) else {
                            return RpcResponse::err(
                                req.id,
                                -32602,
                                format!("unknown key name in combo: {part:?}"),
                            );
                        };
                        codes.push(c);
                    }
                    let sent = if let Some((&last, mods)) = codes.split_last() {
                        kbd.send_key_combo(mods, last)
                    } else {
                        0
                    };
                    return RpcResponse::ok(
                        req.id,
                        serde_json::json!({ "ok": true, "codes": codes, "sent": sent }),
                    );
                }
                let Some(code) = key_name_to_evdev(key_str) else {
                    return RpcResponse::err(
                        req.id,
                        -32602,
                        format!("unknown key name: {key_str:?}"),
                    );
                };
                let sent = match pressed_opt {
                    Some(p) => kbd.send_key(code, p),
                    None => kbd.send_key_tap(code),
                };
                return RpcResponse::ok(
                    req.id,
                    serde_json::json!({ "ok": true, "code": code, "sent": sent }),
                );
            }
            RpcResponse::err(
                req.id,
                -32602,
                "input_key requires one of: code, key, or macos_vk",
            )
        }
        "input_text" => {
            let Some(ref kbd) = machine.input_kbd else {
                return RpcResponse::err(req.id, -32000, "virtio-input keyboard not attached");
            };
            let text = req
                .params
                .get("text")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let delay_ms = req
                .params
                .get("delay_ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(15);
            let kbd = kbd.clone();
            let typed = tokio::task::spawn_blocking(move || {
                let mut count = 0usize;
                for ch in text.chars() {
                    if let Some((code, shift)) = ascii_char_to_evdev(ch) {
                        if shift {
                            kbd.send_key(42 /* KEY_LEFTSHIFT */, true);
                        }
                        kbd.send_key(code, true);
                        if delay_ms > 0 {
                            std::thread::sleep(Duration::from_millis(delay_ms / 2));
                        }
                        kbd.send_key(code, false);
                        if shift {
                            kbd.send_key(42 /* KEY_LEFTSHIFT */, false);
                        }
                        if delay_ms > 0 {
                            std::thread::sleep(Duration::from_millis(delay_ms));
                        }
                        count += 1;
                    }
                }
                count
            })
            .await
            .unwrap_or(0);
            RpcResponse::ok(req.id, serde_json::json!({ "ok": true, "typed": typed }))
        }
        "input_mouse_move" => {
            let Some(ref ptr) = machine.input_ptr else {
                return RpcResponse::err(req.id, -32000, "virtio-input pointer not attached");
            };
            let Some((x_norm, y_norm)) = resolve_abs_coords(&req.params, machine) else {
                return RpcResponse::err(
                    req.id,
                    -32602,
                    "input_mouse_move requires (x, y) or (x_norm, y_norm)",
                );
            };
            ptr.send_mouse_abs(x_norm, y_norm);
            RpcResponse::ok(
                req.id,
                serde_json::json!({ "ok": true, "x_norm": x_norm, "y_norm": y_norm }),
            )
        }
        "input_mouse_button" => {
            let Some(ref ptr) = machine.input_ptr else {
                return RpcResponse::err(req.id, -32000, "virtio-input pointer not attached");
            };
            let btn = parse_mouse_button(req.params.get("button"));
            let coords = resolve_abs_coords(&req.params, machine);
            let pressed_opt = req.params.get("pressed").and_then(|v| v.as_bool());
            match pressed_opt {
                Some(pressed) => {
                    ptr.send_mouse_button(btn, pressed, coords);
                }
                None => {
                    // Full click: move (if coords given), press, short settle, release.
                    let ptr = ptr.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        if let Some((xn, yn)) = coords {
                            ptr.send_mouse_abs(xn, yn);
                            std::thread::sleep(Duration::from_millis(12));
                        }
                        ptr.send_mouse_button(btn, true, coords);
                        std::thread::sleep(Duration::from_millis(25));
                        ptr.send_mouse_button(btn, false, coords);
                    })
                    .await;
                }
            }
            RpcResponse::ok(req.id, serde_json::json!({ "ok": true }))
        }
        "input_mouse_scroll" => {
            let Some(ref ptr) = machine.input_ptr else {
                return RpcResponse::err(req.id, -32000, "virtio-input pointer not attached");
            };
            let dx = req.params.get("dx").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            let dy = req.params.get("dy").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            ptr.send_mouse_scroll(dx, dy);
            RpcResponse::ok(
                req.id,
                serde_json::json!({ "ok": true, "dx": dx, "dy": dy }),
            )
        }
        "input_scroll_precise" => {
            let Some(tp) = machine.input_trackpad() else {
                return RpcResponse::err(req.id, -32000, "avp-hid virtual trackpad not attached");
            };
            let dx_px = req
                .params
                .get("dx_pixels")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            let dy_px = req
                .params
                .get("dy_pixels")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            let dx_lines = req
                .params
                .get("dx_lines")
                .and_then(|v| v.as_f64())
                .unwrap_or(dx_px / 10.0);
            let dy_lines = req
                .params
                .get("dy_lines")
                .and_then(|v| v.as_f64())
                .unwrap_or(dy_px / 10.0);
            let phase_opt = req.params.get("phase").and_then(|v| {
                v.as_u64()
                    .map(|n| GesturePhase::from_u8(n as u8))
                    .or_else(|| v.as_str().and_then(GesturePhase::from_name))
            });
            let momentum = req
                .params
                .get("momentum")
                .and_then(|v| {
                    v.as_u64()
                        .map(|n| ScrollMomentum::from_u8(n as u8))
                        .or_else(|| v.as_str().and_then(ScrollMomentum::from_name))
                })
                .unwrap_or(ScrollMomentum::None);

            if let Some(phase) = phase_opt {
                tp.send_scroll_precise(dx_lines, dy_lines, dx_px, dy_px, phase, momentum);
                RpcResponse::ok(
                    req.id,
                    serde_json::json!({
                        "ok": true,
                        "dx_pixels": dx_px,
                        "dy_pixels": dy_px,
                        "phase": phase.as_str(),
                        "momentum": momentum.as_str(),
                    }),
                )
            } else {
                let steps = req
                    .params
                    .get("steps")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(4)
                    .clamp(1, 60) as usize;
                let tp = tp.clone();
                let sx_px = dx_px / (steps as f64);
                let sy_px = dy_px / (steps as f64);
                let sx_ln = dx_lines / (steps as f64);
                let sy_ln = dy_lines / (steps as f64);
                let _ = tokio::task::spawn_blocking(move || {
                    tp.send_scroll_precise(
                        0.0,
                        0.0,
                        0.0,
                        0.0,
                        GesturePhase::MayBegin,
                        ScrollMomentum::None,
                    );
                    std::thread::sleep(Duration::from_millis(8));
                    tp.send_scroll_precise(
                        sx_ln,
                        sy_ln,
                        sx_px,
                        sy_px,
                        GesturePhase::Began,
                        ScrollMomentum::None,
                    );
                    for _ in 1..steps {
                        std::thread::sleep(Duration::from_millis(12));
                        tp.send_scroll_precise(
                            sx_ln,
                            sy_ln,
                            sx_px,
                            sy_px,
                            GesturePhase::Changed,
                            ScrollMomentum::None,
                        );
                    }
                    std::thread::sleep(Duration::from_millis(8));
                    tp.send_scroll_precise(
                        0.0,
                        0.0,
                        0.0,
                        0.0,
                        GesturePhase::Ended,
                        ScrollMomentum::None,
                    );
                })
                .await;
                RpcResponse::ok(
                    req.id,
                    serde_json::json!({ "ok": true, "dx_pixels": dx_px, "dy_pixels": dy_px, "steps": steps }),
                )
            }
        }
        "input_magnify" => {
            let Some(tp) = machine.input_trackpad() else {
                return RpcResponse::err(req.id, -32000, "avp-hid virtual trackpad not attached");
            };
            let mag = req
                .params
                .get("magnification")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            let phase_opt = req.params.get("phase").and_then(|v| {
                v.as_u64()
                    .map(|n| GesturePhase::from_u8(n as u8))
                    .or_else(|| v.as_str().and_then(GesturePhase::from_name))
            });
            if let Some(phase) = phase_opt {
                tp.send_magnify(mag, phase);
                RpcResponse::ok(
                    req.id,
                    serde_json::json!({ "ok": true, "magnification": mag, "phase": phase.as_str() }),
                )
            } else {
                let tp = tp.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    tp.send_magnify(0.0, GesturePhase::Began);
                    std::thread::sleep(Duration::from_millis(12));
                    tp.send_magnify(mag, GesturePhase::Changed);
                    std::thread::sleep(Duration::from_millis(12));
                    tp.send_magnify(0.0, GesturePhase::Ended);
                })
                .await;
                RpcResponse::ok(
                    req.id,
                    serde_json::json!({ "ok": true, "magnification": mag }),
                )
            }
        }
        "input_rotate" => {
            let Some(tp) = machine.input_trackpad() else {
                return RpcResponse::err(req.id, -32000, "avp-hid virtual trackpad not attached");
            };
            let rot = req
                .params
                .get("rotation")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            let phase_opt = req.params.get("phase").and_then(|v| {
                v.as_u64()
                    .map(|n| GesturePhase::from_u8(n as u8))
                    .or_else(|| v.as_str().and_then(GesturePhase::from_name))
            });
            if let Some(phase) = phase_opt {
                tp.send_rotate(rot, phase);
                RpcResponse::ok(
                    req.id,
                    serde_json::json!({ "ok": true, "rotation": rot, "phase": phase.as_str() }),
                )
            } else {
                let tp = tp.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    tp.send_rotate(0.0, GesturePhase::Began);
                    std::thread::sleep(Duration::from_millis(12));
                    tp.send_rotate(rot, GesturePhase::Changed);
                    std::thread::sleep(Duration::from_millis(12));
                    tp.send_rotate(0.0, GesturePhase::Ended);
                })
                .await;
                RpcResponse::ok(req.id, serde_json::json!({ "ok": true, "rotation": rot }))
            }
        }
        "input_smart_magnify" => {
            let Some(tp) = machine.input_trackpad() else {
                return RpcResponse::err(req.id, -32000, "avp-hid virtual trackpad not attached");
            };
            tp.send_smart_magnify();
            RpcResponse::ok(req.id, serde_json::json!({ "ok": true }))
        }
        "input_swipe" => {
            let Some(tp) = machine.input_trackpad() else {
                return RpcResponse::err(req.id, -32000, "avp-hid virtual trackpad not attached");
            };
            let kind = req
                .params
                .get("kind")
                .and_then(|v| {
                    v.as_u64()
                        .and_then(|n| SwipeKind::from_u8(n as u8))
                        .or_else(|| v.as_str().and_then(SwipeKind::from_name))
                })
                .unwrap_or(SwipeKind::Navigation);
            let Some(direction) = req.params.get("direction").and_then(|v| {
                v.as_u64()
                    .and_then(|n| SwipeDirection::from_u8(n as u8))
                    .or_else(|| v.as_str().and_then(SwipeDirection::from_name))
            }) else {
                return RpcResponse::err(
                    req.id,
                    -32602,
                    "input_swipe requires direction (up|down|left|right or 1|2|4|8)",
                );
            };
            let progress = req
                .params
                .get("progress")
                .and_then(|v| v.as_f64())
                .unwrap_or(1.0);
            let phase_opt = req.params.get("phase").and_then(|v| {
                v.as_u64()
                    .map(|n| GesturePhase::from_u8(n as u8))
                    .or_else(|| v.as_str().and_then(GesturePhase::from_name))
            });
            if let Some(phase) = phase_opt {
                tp.send_swipe(kind, direction, phase, progress);
                RpcResponse::ok(
                    req.id,
                    serde_json::json!({
                        "ok": true,
                        "kind": kind.as_str(),
                        "direction": direction.as_str(),
                        "phase": phase.as_str(),
                        "progress": progress,
                    }),
                )
            } else {
                let tp = tp.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    tp.send_swipe(kind, direction, GesturePhase::Began, 0.0);
                    std::thread::sleep(Duration::from_millis(16));
                    tp.send_swipe(kind, direction, GesturePhase::Changed, progress * 0.5);
                    std::thread::sleep(Duration::from_millis(16));
                    tp.send_swipe(kind, direction, GesturePhase::Ended, progress);
                })
                .await;
                RpcResponse::ok(
                    req.id,
                    serde_json::json!({
                        "ok": true,
                        "kind": kind.as_str(),
                        "direction": direction.as_str(),
                        "progress": progress,
                    }),
                )
            }
        }
        "screenshot" => {
            let out_path = req
                .params
                .get("path")
                .and_then(|v| v.as_str())
                .map(PathBuf::from)
                .unwrap_or_else(|| run_dir.join("screenshot.png"));
            let m = Arc::clone(machine);
            let out_for_task = out_path.clone();
            let res = tokio::task::spawn_blocking(
                move || -> Result<(u32, u32, u64, Option<nai_gpu::GpuDisplayStats>)> {
                    if let Some(parent) = out_for_task.parent() {
                        if !parent.as_os_str().is_empty() {
                            std::fs::create_dir_all(parent)?;
                        }
                    }
                    let (w, h) = m.capture_screenshot_png(&out_for_task)?;
                    let bytes = std::fs::metadata(&out_for_task)?.len();
                    Ok((w, h, bytes, m.gpu_stats()))
                },
            )
            .await;
            match res {
                Ok(Ok((w, h, bytes, stats))) => RpcResponse::ok(
                    req.id,
                    serde_json::json!({
                        "ok": true,
                        "path": out_path,
                        "bytes": bytes,
                        "width": w,
                        "height": h,
                        "guest_present_count": stats.map(|s| s.guest_present_count).unwrap_or(0),
                        "host_present_count": stats.map(|s| s.host_present_count).unwrap_or(0),
                    }),
                ),
                Ok(Err(e)) => RpcResponse::err(req.id, -32000, format!("screenshot failed: {e:#}")),
                Err(e) => RpcResponse::err(req.id, -32000, format!("screenshot join failed: {e}")),
            }
        }
        "snapshot" => {
            let snap_id = req
                .params
                .get("snapshot_id")
                .and_then(|v| v.as_str())
                .unwrap_or("snap-live")
                .to_string();
            let parent_id = req
                .params
                .get("parent_id")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .or_else(|| machine.config.snapshot_parent_id.clone());
            let mode = match req.params.get("mode").and_then(|v| v.as_str()) {
                Some("committed") => SnapshotCommitMode::Committed,
                _ => SnapshotCommitMode::Sealed,
            };
            let reclaim_before_save = req
                .params
                .get("reclaim_before_save")
                .and_then(|v| v.as_bool())
                .unwrap_or_else(|| {
                    matches!(
                        machine.reclaim.active_mode(),
                        MemoryReclaimMode::Balloon | MemoryReclaimMode::Hvc
                    )
                });
            let reclaim_timeout = req
                .params
                .get("reclaim_timeout_ms")
                .and_then(|v| v.as_u64())
                .map(|ms| Duration::from_millis(ms.clamp(200, 60_000)));

            let was_paused = machine.control.is_paused();
            let dial_sock = if machine.config.dial_sock.as_os_str().is_empty() {
                run_dir.join(format!("vm-{}.dial.sock", machine.config.vm_id))
            } else {
                machine.config.dial_sock.clone()
            };
            // Flush cold guest UBC file cache (`vm.naios_reclaim_now=1` on `naios-xnu`, or
            // `/usr/sbin/purge` on Stock macOS) BEFORE querying `mem_stats` and inflating Balloon
            // so newly freed pages are immediately visible and reclaimable.
            if !was_paused
                && reclaim_before_save
                && matches!(
                    machine.reclaim.active_mode(),
                    MemoryReclaimMode::Hvc | MemoryReclaimMode::Balloon
                )
            {
                request_agent_quiesce_trim_ubc(&dial_sock).await;
            }
            let pre_save_agent_stats = if !was_paused
                && reclaim_before_save
                && machine.reclaim.active_mode() == MemoryReclaimMode::Balloon
            {
                query_agent_mem_stats_quiet(&dial_sock).await
            } else {
                None
            };

            let m = Arc::clone(machine);
            let s = Arc::clone(store);
            let res = tokio::task::spawn_blocking(move || {
                let was_paused = m.control.is_paused();
                m.reclaim.prepare_for_snapshot(
                    reclaim_before_save,
                    was_paused,
                    pre_save_agent_stats.as_ref(),
                    reclaim_timeout,
                );
                if !was_paused {
                    tracing::info!(snapshot_id = %snap_id, "pausing all vCPUs for live snapshot");
                    m.control.pause_all();
                }
                let saved = m.save_snapshot(&s, &snap_id, parent_id, mode);
                if !was_paused {
                    m.control.resume_all();
                    tracing::info!(snapshot_id = %snap_id, ok = saved.is_ok(), "resumed all vCPUs after live snapshot");
                }
                m.reclaim.finish_snapshot();
                saved
            })
            .await;
            match res {
                Ok(Ok(manifest)) => {
                    RpcResponse::ok(req.id, serde_json::to_value(manifest).unwrap())
                }
                Ok(Err(e)) => RpcResponse::err(req.id, -32000, format!("snapshot failed: {e:#}")),
                Err(e) => RpcResponse::err(req.id, -32000, format!("snapshot join failed: {e}")),
            }
        }
        "seal_layer" => {
            let Some(dest_path) = req
                .params
                .get("dest_path")
                .and_then(|v| v.as_str())
                .map(PathBuf::from)
            else {
                return RpcResponse::err(req.id, -32602, "missing dest_path");
            };
            let compression = req
                .params
                .get("compression")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let disk_id = req
                .params
                .get("disk_id")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let m = Arc::clone(machine);
            let res = tokio::task::spawn_blocking(move || -> anyhow::Result<serde_json::Value> {
                let target_disk: Arc<dyn nai_storage::BlockBackend> = match disk_id.as_deref() {
                    None | Some("root") => Arc::clone(&m.root_disk),
                    Some(id) => m
                        .data_disks
                        .iter()
                        .find(|d| d.spec.id == id)
                        .map(|d| Arc::clone(&d.backend))
                        .ok_or_else(|| anyhow::anyhow!("unknown data disk id '{id}'"))?,
                };
                let was_paused = m.control.is_paused();
                if !was_paused {
                    tracing::info!(dest = %dest_path.display(), "pausing all vCPUs for live seal_layer");
                    m.control.pause_all();
                }
                let seal_res = (|| -> anyhow::Result<nai_storage::SealResult> {
                    target_disk.flush()?;
                    target_disk.seal_layer(&dest_path, compression.as_deref())
                })();
                if !was_paused {
                    m.control.resume_all();
                    tracing::info!(
                        dest = %dest_path.display(),
                        ok = seal_res.is_ok(),
                        "resumed all vCPUs after live seal_layer"
                    );
                }
                let outcome = seal_res?;
                let lower_layers: Vec<String> = target_disk
                    .lower_layers()
                    .into_iter()
                    .map(|p| p.display().to_string())
                    .collect();
                Ok(match outcome {
                    nai_storage::SealResult::Empty => serde_json::json!({
                        "sealed": false,
                        "empty": true,
                        "lower_layers": lower_layers,
                    }),
                    nai_storage::SealResult::Sealed {
                        path,
                        size_bytes,
                        sha256,
                    } => serde_json::json!({
                        "sealed": true,
                        "empty": false,
                        "path": path.display().to_string(),
                        "size_bytes": size_bytes,
                        "sha256": sha256,
                        "lower_layers": lower_layers,
                    }),
                })
            })
            .await;
            match res {
                Ok(Ok(val)) => RpcResponse::ok(req.id, val),
                Ok(Err(e)) => RpcResponse::err(req.id, -32000, format!("seal_layer failed: {e:#}")),
                Err(e) => RpcResponse::err(req.id, -32000, format!("seal_layer join failed: {e}")),
            }
        }
        "repoint_lower_layer" => {
            let Some(old_path) = req
                .params
                .get("old_path")
                .and_then(|v| v.as_str())
                .map(PathBuf::from)
            else {
                return RpcResponse::err(req.id, -32602, "missing old_path");
            };
            let Some(new_path) = req
                .params
                .get("new_path")
                .and_then(|v| v.as_str())
                .map(PathBuf::from)
            else {
                return RpcResponse::err(req.id, -32602, "missing new_path");
            };
            let disk_id = req
                .params
                .get("disk_id")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let target_disk: Arc<dyn nai_storage::BlockBackend> = match disk_id.as_deref() {
                None | Some("root") => Arc::clone(&machine.root_disk),
                Some(id) => match machine.data_disks.iter().find(|d| d.spec.id == id) {
                    Some(d) => Arc::clone(&d.backend),
                    None => {
                        return RpcResponse::err(
                            req.id,
                            -32000,
                            format!("unknown data disk id '{id}'"),
                        )
                    }
                },
            };
            match target_disk.repoint_lower_layer(&old_path, &new_path) {
                Ok(updated) => RpcResponse::ok(
                    req.id,
                    serde_json::json!({
                        "updated": updated,
                        "lower_layers": target_disk
                            .lower_layers()
                            .into_iter()
                            .map(|p| p.display().to_string())
                            .collect::<Vec<_>>(),
                    }),
                ),
                Err(e) => {
                    RpcResponse::err(req.id, -32000, format!("repoint_lower_layer failed: {e:#}"))
                }
            }
        }
        "mounts" => {
            let fs_list: Vec<serde_json::Value> = machine
                .virtio_fs
                .iter()
                .map(|fs| {
                    serde_json::json!({
                        "kind": "virtio-fs",
                        "slot_index": fs.slot_index,
                        "pci_dev_index": fs.pci_dev_index,
                        "tag": fs.tag,
                        "host_path": fs.host_path,
                        "guest_path": fs.guest_path,
                        "read_only": fs.read_only,
                        "bound": fs.host_path.is_some(),
                    })
                })
                .collect();
            let disk_list: Vec<serde_json::Value> = machine
                .data_disks
                .iter()
                .map(|d| {
                    serde_json::json!({
                        "kind": "virtio-blk",
                        "slot_index": d.slot_index,
                        "pci_dev_index": d.pci_dev_index,
                        "id": d.spec.id,
                        "serial": d.serial,
                        "source_path": d.spec.source_path,
                        "guest_path": d.spec.guest_path,
                        "mode": d.spec.mode,
                        "read_only": d.spec.mode == DiskMountMode::ReadOnly || d.backend.is_read_only(),
                        "snapshot": d.spec.snapshot,
                        "capacity_bytes": d.backend.capacity_bytes(),
                    })
                })
                .collect();
            RpcResponse::ok(
                req.id,
                serde_json::json!({
                    "virtio_fs": fs_list,
                    "data_disks": disk_list,
                }),
            )
        }
        "uart_input" => {
            let text = req
                .params
                .get("text")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            machine.uart.push_rx(text.as_bytes());
            RpcResponse::ok(req.id, serde_json::json!({ "ok": true, "len": text.len() }))
        }
        "camera_status" => {
            let Some(ref xhci) = machine.xhci else {
                return RpcResponse::err(
                    req.id,
                    -32000,
                    "VM has no virtual xHCI USB camera controller (requires macos-gui profile)",
                );
            };
            RpcResponse::ok(req.id, serde_json::to_value(xhci.camera_status()).unwrap())
        }
        "camera_attach" => {
            let Some(ref xhci) = machine.xhci else {
                return RpcResponse::err(
                    req.id,
                    -32000,
                    "VM has no virtual xHCI USB camera controller (requires macos-gui profile)",
                );
            };
            let Some(source_str) = req.params.get("source").and_then(|v| v.as_str()) else {
                return RpcResponse::err(req.id, -32602, "missing 'source' parameter");
            };
            let label = req.params.get("label").and_then(|v| v.as_str());
            let spec = match nai_devices::CameraSourceSpec::parse(source_str) {
                Ok(s) => s,
                Err(e) => return RpcResponse::err(req.id, -32602, format!("{e:#}")),
            };
            match xhci.attach_camera(spec, label) {
                Ok(status) => RpcResponse::ok(req.id, serde_json::to_value(status).unwrap()),
                Err(e) => RpcResponse::err(req.id, -32000, format!("camera_attach failed: {e:#}")),
            }
        }
        "camera_set_label" => {
            let Some(ref xhci) = machine.xhci else {
                return RpcResponse::err(
                    req.id,
                    -32000,
                    "VM has no virtual xHCI USB camera controller (requires macos-gui profile)",
                );
            };
            let label = req.params.get("label").and_then(|v| v.as_str());
            xhci.set_label(label);
            RpcResponse::ok(req.id, serde_json::to_value(xhci.camera_status()).unwrap())
        }
        "camera_detach" => {
            let Some(ref xhci) = machine.xhci else {
                return RpcResponse::err(
                    req.id,
                    -32000,
                    "VM has no virtual xHCI USB camera controller (requires macos-gui profile)",
                );
            };
            xhci.detach_camera();
            RpcResponse::ok(req.id, serde_json::to_value(xhci.camera_status()).unwrap())
        }
        "record_start" => {
            if machine.gpu.is_none() {
                return RpcResponse::err(
                    req.id,
                    -32000,
                    "VM has no active ParavirtualizedGraphics display (requires macos-gui profile)",
                );
            }
            let Some(output_str) = req
                .params
                .get("output")
                .or_else(|| req.params.get("path"))
                .and_then(|v| v.as_str())
            else {
                return RpcResponse::err(req.id, -32602, "missing 'output' parameter");
            };
            let codec_str = req
                .params
                .get("codec")
                .and_then(|v| v.as_str())
                .unwrap_or("hevc");
            let codec = match VideoCodec::parse(codec_str) {
                Ok(c) => c,
                Err(e) => return RpcResponse::err(req.id, -32602, format!("{e:#}")),
            };
            let fps_raw = req
                .params
                .get("fps")
                .or_else(|| req.params.get("max_fps"))
                .and_then(|v| v.as_u64())
                .unwrap_or(30);
            let max_fps = if fps_raw == 0 {
                None
            } else {
                Some(u32::try_from(fps_raw).unwrap_or(u32::MAX))
            };
            let bitrate_bps = req
                .params
                .get("bitrate_bps")
                .or_else(|| req.params.get("bitrate"))
                .and_then(|v| v.as_u64())
                .and_then(|n| u32::try_from(n).ok())
                .unwrap_or(0);
            let width = req
                .params
                .get("width")
                .and_then(|v| v.as_u64())
                .and_then(|n| u32::try_from(n).ok())
                .unwrap_or(0);
            let height = req
                .params
                .get("height")
                .and_then(|v| v.as_u64())
                .and_then(|n| u32::try_from(n).ok())
                .unwrap_or(0);
            let max_duration_secs = req
                .params
                .get("max_duration_secs")
                .or_else(|| req.params.get("duration_secs"))
                .and_then(|v| v.as_u64())
                .filter(|&d| d > 0);
            let faststart = req
                .params
                .get("faststart")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let params = StartRecordingParams {
                output: PathBuf::from(output_str),
                codec,
                max_fps,
                bitrate_bps,
                width,
                height,
                max_duration_secs,
                faststart,
            };
            let sup = Arc::clone(recorder);
            match tokio::task::spawn_blocking(move || sup.start(params)).await {
                Ok(Ok(val)) => RpcResponse::ok(req.id, val),
                Ok(Err(e)) => {
                    RpcResponse::err(req.id, -32000, format!("record_start failed: {e:#}"))
                }
                Err(e) => RpcResponse::err(req.id, -32000, format!("record_start join error: {e}")),
            }
        }
        "record_stop" => {
            let timeout_secs = req
                .params
                .get("timeout_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(5)
                .clamp(1, 60);
            let sup = Arc::clone(recorder);
            match tokio::task::spawn_blocking(move || sup.stop(Duration::from_secs(timeout_secs)))
                .await
            {
                Ok(Ok(val)) => RpcResponse::ok(req.id, val),
                Ok(Err(e)) => {
                    RpcResponse::err(req.id, -32000, format!("record_stop failed: {e:#}"))
                }
                Err(e) => RpcResponse::err(req.id, -32000, format!("record_stop join error: {e}")),
            }
        }
        "record_status" => RpcResponse::ok(req.id, recorder.status()),
        "pause" => {
            let m = Arc::clone(machine);
            match tokio::task::spawn_blocking(move || {
                if !m.control.is_paused() {
                    tracing::info!("pausing VM vCPUs and GPU via control RPC");
                    m.control.pause_all();
                    if let Some(ref gpu) = m.gpu {
                        gpu.pause();
                    }
                }
            })
            .await
            {
                Ok(()) => RpcResponse::ok(req.id, serde_json::json!({ "paused": true })),
                Err(e) => RpcResponse::err(req.id, -32000, format!("pause join failed: {e}")),
            }
        }
        "resume" => {
            let m = Arc::clone(machine);
            match tokio::task::spawn_blocking(move || {
                if m.control.is_paused() {
                    tracing::info!("resuming VM GPU and vCPUs via control RPC");
                    if let Some(ref gpu) = m.gpu {
                        gpu.unpause();
                    }
                    m.control.resume_all();
                }
                m.reclaim.note_activity();
            })
            .await
            {
                Ok(()) => RpcResponse::ok(req.id, serde_json::json!({ "paused": false })),
                Err(e) => RpcResponse::err(req.id, -32000, format!("resume join failed: {e}")),
            }
        }
        "balloon_set_target" => {
            let Some(target_mib) = req.params.get("target_mib").and_then(|v| v.as_u64()) else {
                return RpcResponse::err(req.id, -32602, "missing 'target_mib' parameter");
            };
            match machine.reclaim.set_balloon_target_mib(target_mib) {
                Ok(clamped) => RpcResponse::ok(
                    req.id,
                    serde_json::json!({
                        "ok": true,
                        "target_mib": clamped,
                        "memory_reclaim": machine.reclaim.summary(),
                    }),
                ),
                Err(e) => {
                    RpcResponse::err(req.id, -32000, format!("balloon_set_target failed: {e:#}"))
                }
            }
        }
        "reclaim_set_host_pressure" => {
            let level_str = req
                .params
                .get("level")
                .and_then(|v| v.as_str())
                .unwrap_or("normal");
            machine
                .reclaim
                .set_host_pressure(HostPressureLevel::parse(level_str));
            RpcResponse::ok(
                req.id,
                serde_json::json!({ "ok": true, "level": level_str }),
            )
        }
        "export_startup_manifest" => {
            let Some(rec) = startup_recorder else {
                return RpcResponse::err(
                    req.id,
                    -32000,
                    "startup manifest recording was not enabled on this VM",
                );
            };
            let out_path = req
                .params
                .get("output_path")
                .and_then(|v| v.as_str())
                .map(PathBuf::from)
                .unwrap_or_else(|| run_dir.join("startup-manifest.json"));
            let manifest = rec.stop();
            let ranges = manifest.ranges.len();
            let covered_bytes = manifest.total_covered_bytes();
            let tmp_path = out_path.with_extension("json.tmp");
            match manifest
                .write_to_file(&tmp_path)
                .and_then(|(digest, bytes)| {
                    std::fs::rename(&tmp_path, &out_path)?;
                    Ok((digest, bytes))
                }) {
                Ok((digest, bytes)) => RpcResponse::ok(
                    req.id,
                    serde_json::json!({
                        "ok": true,
                        "path": out_path,
                        "digest": digest,
                        "bytes": bytes,
                        "ranges": ranges,
                        "covered_bytes": covered_bytes,
                    }),
                ),
                Err(e) => RpcResponse::err(
                    req.id,
                    -32000,
                    format!("export startup manifest failed: {e:#}"),
                ),
            }
        }
        "network_sync" => match serde_json::from_value::<VmNetworkRoutingSnapshot>(req.params) {
            Ok(snapshot) => match nat.sync_routing(snapshot) {
                Ok(()) => RpcResponse::ok(req.id, serde_json::json!({ "ok": true })),
                Err(e) => RpcResponse::err(
                    req.id,
                    -32602,
                    format!("invalid network_sync snapshot: {e:#}"),
                ),
            },
            Err(e) => RpcResponse::err(req.id, -32602, format!("parse network_sync params: {e}")),
        },
        "network_update_policy" => {
            let policy: VmNetworkPolicy = match req.params.get("policy") {
                Some(v) => match serde_json::from_value(v.clone()) {
                    Ok(p) => p,
                    Err(e) => {
                        return RpcResponse::err(
                            req.id,
                            -32602,
                            format!("parse network_update_policy `policy`: {e}"),
                        );
                    }
                },
                None => nat.current_policy().raw_policy.clone(),
            };
            let airgapped = req.params.get("airgapped").and_then(|v| v.as_bool());
            let terminate_existing = req
                .params
                .get("terminate_existing")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            match nat
                .update_policy_applied(policy, airgapped, terminate_existing)
                .await
            {
                Ok(snap) => RpcResponse::ok(
                    req.id,
                    serde_json::json!({
                        "ok": true,
                        "generation": snap.generation,
                        "airgapped": snap.airgapped,
                        "policy": snap.policy,
                    }),
                ),
                Err(e) => {
                    RpcResponse::err(req.id, -32602, format!("invalid network policy: {e:#}"))
                }
            }
        }
        "network_stats" => {
            let stats = nat.stats();
            RpcResponse::ok(req.id, serde_json::to_value(stats).unwrap_or_default())
        }
        "shutdown" => {
            machine.control.request_shutdown();
            RpcResponse::ok(req.id, serde_json::json!({ "ok": true }))
        }
        other => RpcResponse::err(req.id, -32601, format!("unknown control method: {other}")),
    }
}
