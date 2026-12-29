//! Line-delimited JSON-RPC 2.0 server over `control.sock` aligned with `nai-vmm`
//! (`status`, `display_info`, `display_subscribe`, `screenshot`,
//! `balloon_set_target`, `pause`, `resume`, `input_*`, and `shutdown`).

use crate::ffi::{save_surface_png, stop_main_runloop};
use crate::input::{dispatch_host_input, macos_vk_to_key_name, resolve_norm_coords};
use crate::state::RuntimeState;
use anyhow::Context as _;
use nai_protocol::{RpcRequest, RpcResponse};
use nai_storage::{repoint_lower_layer_json, seal_layer_json, BlockBackend};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

fn build_display_frame_info(state: &RuntimeState) -> Value {
    let fi = state.current_frame_info();
    let slots = if fi.surface_ids.iter().any(|&s| s != 0) {
        fi.surface_ids
    } else {
        [fi.iosurface_id, 0, 0]
    };
    json!({
        "iosurface_id": fi.iosurface_id,
        "width": fi.width,
        "height": fi.height,
        "scale": state.screen_scale,
        "scale_factor": state.screen_scale,
        "frame_seq": fi.frame_seq,
        "epoch": u64::from(fi.iosurface_id != 0),
        "pts_ns": SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0),
        "active_slot": fi.active_slot,
        "surface_ids": slots,
    })
}

fn build_status_json(state: &RuntimeState) -> Value {
    let fi = state.current_frame_info();
    let (running, paused, balloon) = match state.session.lock().as_ref() {
        Some(s) => (
            s.is_running(),
            s.is_paused(),
            serde_json::to_value(s.balloon_query()).unwrap_or_default(),
        ),
        None => (fi.iosurface_id != 0, false, json!({})),
    };
    json!({
        "vm_id": state.vm_id,
        "machine_type": state.machine_type,
        "running": running,
        "paused": paused,
        "state": if paused {"paused"} else if running {"running"} else {"stopped"},
        "pid": std::process::id(),
        "engine": "nai-vmm-vphone",
        "cpus": state.cpus,
        "memory_mib": state.memory_mib,
        "screen_width": fi.width,
        "screen_height": fi.height,
        "screen_scale": state.screen_scale,
        "screen_ppi": state.screen_ppi,
        "boot_mode": if state.snapshot_ctx.as_ref().is_some_and(|c| c.restored_from_snapshot) { "warm" } else { "cold" },
        "parent_snapshot": state.snapshot_ctx.as_ref().and_then(|c| c.parent_snapshot_id.clone()),
        "iosurface_id": fi.iosurface_id,
        "frame_seq": fi.frame_seq,
        "vmm_init_ms": state.vmm_init_ms,
        "uptime_ms": state.started_at.elapsed().as_secs_f64() * 1000.0,
        "balloon": balloon,
    })
}

/// Probe whether the peer has closed its read side without writing any bytes.
/// Tolerates clients that only half-close their request/write side after
/// sending `display_subscribe`.
fn subscriber_disconnected(wr: &tokio::net::unix::OwnedWriteHalf) -> bool {
    use std::io::ErrorKind::*;
    matches!(
        wr.try_write(&[]).map_err(|err| err.kind()),
        Err(BrokenPipe | NotConnected | ConnectionReset | ConnectionAborted)
    )
}

async fn stream_display_subscribe(
    mut lines: tokio::io::Lines<BufReader<tokio::net::unix::OwnedReadHalf>>,
    mut wr: tokio::net::unix::OwnedWriteHalf,
    state: Arc<RuntimeState>,
    req: RpcRequest,
) {
    let max_fps = req
        .params
        .get("max_fps")
        .and_then(Value::as_u64)
        .unwrap_or(60)
        .clamp(1, 120);
    let tick = Duration::from_micros(1_000_000 / max_fps);

    let init = build_display_frame_info(&state);
    let mut last_seq = init.get("frame_seq").and_then(Value::as_u64).unwrap_or(0);
    let mut ack = serde_json::to_vec(&RpcResponse::ok(req.id, init)).unwrap_or_default();
    ack.push(b'\n');
    if wr.write_all(&ack).await.is_err() {
        return;
    }

    if last_seq > 0 {
        let mut ev = serde_json::to_vec(&json!({
            "event": "frame",
            "frame": build_display_frame_info(&state),
        }))
        .unwrap_or_default();
        ev.push(b'\n');
        if wr.write_all(&ev).await.is_err() {
            return;
        }
    }

    let mut rd_closed = false;
    loop {
        tokio::select! {
            _ = tokio::time::sleep(tick) => {
                if rd_closed && subscriber_disconnected(&wr) {
                    break;
                }
            }
            res = lines.next_line(), if !rd_closed => {
                match res {
                    Ok(None) | Err(_) => {
                        if subscriber_disconnected(&wr) {
                            break;
                        }
                        // Peer half-closed its write side but may still be reading frames.
                        rd_closed = true;
                        continue;
                    }
                    Ok(Some(_)) => continue,
                }
            }
        }
        let info = build_display_frame_info(&state);
        let seq = info.get("frame_seq").and_then(Value::as_u64).unwrap_or(0);
        if seq == 0 || seq == last_seq {
            continue;
        }
        last_seq = seq;
        let mut ev = serde_json::to_vec(&json!({
            "event": "frame",
            "frame": info,
        }))
        .unwrap_or_default();
        ev.push(b'\n');
        if wr.write_all(&ev).await.is_err() {
            break;
        }
    }
}

pub async fn serve_nai_control_sock(listener: UnixListener, state: Arc<RuntimeState>) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            break;
        };
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let (rd, mut wr) = stream.into_split();
            let mut lines = BufReader::new(rd).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(req) = serde_json::from_str::<RpcRequest>(trimmed) else {
                    let _ = wr
                        .write_all(b"{\"id\":0,\"result\":null,\"error\":{\"code\":-32700,\"message\":\"parse error\"}}\n")
                        .await;
                    continue;
                };
                if req.method == "display_subscribe" {
                    stream_display_subscribe(lines, wr, st, req).await;
                    return;
                }
                let resp = handle_nai_rpc(&st, req).await;
                if let Ok(mut raw) = serde_json::to_vec(&resp) {
                    raw.push(b'\n');
                    if wr.write_all(&raw).await.is_err() {
                        break;
                    }
                }
            }
        });
    }
}

fn ok_or_rpc_err(id: u64, res: anyhow::Result<()>) -> RpcResponse {
    match res {
        Ok(()) => RpcResponse::ok(id, json!({ "ok": true })),
        Err(e) => RpcResponse::err(id, -32000, format!("{e:#}")),
    }
}

async fn handle_nai_rpc(state: &Arc<RuntimeState>, req: RpcRequest) -> RpcResponse {
    match req.method.as_str() {
        "network_sync" | "network_update_policy" | "network_stats" => {
            nai_net::network_rpc(&state.nat, req).await
        }
        "status" => RpcResponse::ok(req.id, build_status_json(state)),
        "display_info" => RpcResponse::ok(req.id, build_display_frame_info(state)),
        "screenshot" => {
            let out_path = req
                .params
                .get("path")
                .and_then(Value::as_str)
                .map(PathBuf::from)
                .unwrap_or_else(|| state.run_dir.join("screenshot.png"));
            let sid = state.current_frame_info().iosurface_id;
            let path_for_task = out_path.clone();
            match tokio::task::spawn_blocking(move || save_surface_png(sid, &path_for_task)).await {
                Ok(Ok((w, h))) => RpcResponse::ok(
                    req.id,
                    json!({
                        "ok": true,
                        "path": out_path.display().to_string(),
                        "width": w,
                        "height": h,
                    }),
                ),
                Ok(Err(e)) => RpcResponse::err(req.id, -32000, format!("screenshot failed: {e:#}")),
                Err(e) => RpcResponse::err(req.id, -32000, format!("screenshot join failed: {e}")),
            }
        }
        "pause" => match state.session.lock().as_ref().map(|s| s.pause()) {
            Some(Ok(())) => RpcResponse::ok(req.id, json!({ "paused": true })),
            Some(Err(e)) => RpcResponse::err(req.id, -32000, format!("{e:#}")),
            None => RpcResponse::err(req.id, -32000, "VMM session not active"),
        },
        "resume" => match state.session.lock().as_ref().map(|s| s.resume()) {
            Some(Ok(())) => RpcResponse::ok(req.id, json!({ "paused": false })),
            Some(Err(e)) => RpcResponse::err(req.id, -32000, format!("{e:#}")),
            None => RpcResponse::err(req.id, -32000, "VMM session not active"),
        },
        "balloon_set_target" => {
            let target_mb = req
                .params
                .get("target_mb")
                .and_then(Value::as_i64)
                .or_else(|| {
                    req.params
                        .get("target_bytes")
                        .and_then(Value::as_i64)
                        .map(|b| b / (1024 * 1024))
                })
                .unwrap_or(0);
            let min_mb = req
                .params
                .get("min_mb")
                .and_then(Value::as_i64)
                .unwrap_or(-1);
            let auto_mode = req
                .params
                .get("auto")
                .and_then(Value::as_bool)
                .map(i32::from)
                .unwrap_or(0);
            let ok = state
                .session
                .lock()
                .as_ref()
                .is_some_and(|s| s.balloon_configure(target_mb, min_mb, auto_mode));
            if ok {
                RpcResponse::ok(req.id, json!({ "ok": true, "target_mb": target_mb }))
            } else {
                RpcResponse::err(req.id, -32000, "balloon_set_target failed")
            }
        }
        "snapshot" => {
            let Some(ref ctx) = state.snapshot_ctx else {
                return RpcResponse::err(
                    req.id,
                    -32000,
                    "snapshot context is not initialized on this VMM instance",
                );
            };
            let Ok(permit) = Arc::clone(&ctx.save_permits).try_acquire_owned() else {
                return RpcResponse::err(req.id, -32000, "snapshot save already in progress");
            };
            let st = Arc::clone(state);
            let params = req.params.clone();
            let res = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let ctx = st.snapshot_ctx.as_ref().expect("snapshot_ctx present");
                crate::snapshot::save_vphone_snapshot_guarded(&st, ctx, &params)
            })
            .await;
            match res {
                Ok(Ok(manifest)) => RpcResponse::ok(
                    req.id,
                    serde_json::to_value(manifest).unwrap_or(Value::Null),
                ),
                Ok(Err(e)) => RpcResponse::err(req.id, -32000, format!("snapshot failed: {e:#}")),
                Err(e) => RpcResponse::err(req.id, -32000, format!("snapshot join failed: {e}")),
            }
        }
        "seal_layer" => {
            let Some(dest_path) = req
                .params
                .get("dest_path")
                .and_then(Value::as_str)
                .map(PathBuf::from)
            else {
                return RpcResponse::err(req.id, -32602, "missing dest_path");
            };
            let compression = req
                .params
                .get("compression")
                .and_then(Value::as_str)
                .map(str::to_string);
            let Some(disk) = state.root_disk.clone().or_else(|| {
                state
                    .snapshot_ctx
                    .as_ref()
                    .map(|c| Arc::clone(&c.root_disk))
            }) else {
                return RpcResponse::err(req.id, -32000, "root_disk backend unavailable");
            };
            let permit = match state.snapshot_ctx.as_ref() {
                Some(ctx) => match Arc::clone(&ctx.save_permits).try_acquire_owned() {
                    Ok(p) => Some(p),
                    Err(_) => {
                        return RpcResponse::err(
                            req.id,
                            -32000,
                            "snapshot or layer seal already in progress",
                        );
                    }
                },
                None => None,
            };
            let st_c = Arc::clone(state);
            let res = tokio::task::spawn_blocking(move || -> anyhow::Result<Value> {
                let _permit = permit;
                let sess_guard = st_c.session.lock();
                let sess = sess_guard.as_ref().context("VMM session is not active")?;
                crate::snapshot::run_while_paused(sess, "seal_layer", |_drv| {
                    seal_layer_json(
                        disk.as_ref() as &dyn BlockBackend,
                        &dest_path,
                        compression.as_deref(),
                    )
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
                .and_then(Value::as_str)
                .map(PathBuf::from)
            else {
                return RpcResponse::err(req.id, -32602, "missing old_path");
            };
            let Some(new_path) = req
                .params
                .get("new_path")
                .and_then(Value::as_str)
                .map(PathBuf::from)
            else {
                return RpcResponse::err(req.id, -32602, "missing new_path");
            };
            let Some(disk) = state
                .root_disk
                .as_ref()
                .or_else(|| state.snapshot_ctx.as_ref().map(|c| &c.root_disk))
            else {
                return RpcResponse::err(req.id, -32000, "root_disk backend unavailable");
            };
            let permit = match state.snapshot_ctx.as_ref() {
                Some(ctx) => match Arc::clone(&ctx.save_permits).try_acquire_owned() {
                    Ok(p) => Some(p),
                    Err(_) => {
                        return RpcResponse::err(
                            req.id,
                            -32000,
                            "snapshot or layer seal already in progress",
                        );
                    }
                },
                None => None,
            };
            let _permit = permit;
            match repoint_lower_layer_json(disk.as_ref() as &dyn BlockBackend, &old_path, &new_path)
            {
                Ok(val) => RpcResponse::ok(req.id, val),
                Err(e) => {
                    RpcResponse::err(req.id, -32000, format!("repoint_lower_layer failed: {e:#}"))
                }
            }
        }
        "input_mouse_button" => {
            let (nx, ny) = resolve_norm_coords(state, &req.params);
            let p = match req
                .params
                .get("pressed")
                .or_else(|| req.params.get("down"))
                .and_then(Value::as_bool)
            {
                Some(down) => {
                    state.mouse_dragging.store(down, Ordering::Relaxed);
                    json!({ "type": "touch", "phase": if down { "down" } else { "up" }, "x": nx, "y": ny })
                }
                None => json!({ "type": "tap", "x": nx, "y": ny }),
            };
            ok_or_rpc_err(req.id, dispatch_host_input(state, &p).await)
        }
        "input_mouse_move" => {
            if !state.mouse_dragging.load(Ordering::Relaxed)
                && req.params.get("down").and_then(Value::as_bool) != Some(true)
            {
                return RpcResponse::ok(req.id, json!({ "ok": true, "ignored": true }));
            }
            let (nx, ny) = resolve_norm_coords(state, &req.params);
            let p = json!({ "type": "touch", "phase": "move", "x": nx, "y": ny });
            ok_or_rpc_err(req.id, dispatch_host_input(state, &p).await)
        }
        "input_mouse_scroll" | "input_scroll_precise" => {
            let dy = req
                .params
                .get("dy_lines")
                .or_else(|| req.params.get("dy"))
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            if dy.abs() < 0.05 {
                return RpcResponse::ok(req.id, json!({ "ok": true }));
            }
            let dir = if dy < 0.0 { "up" } else { "down" };
            let p = json!({ "type": "swipe", "direction": dir, "duration_ms": 120 });
            ok_or_rpc_err(req.id, dispatch_host_input(state, &p).await)
        }
        "input_key" => {
            if req
                .params
                .get("pressed")
                .or_else(|| req.params.get("down"))
                .and_then(Value::as_bool)
                == Some(false)
            {
                return RpcResponse::ok(req.id, json!({ "ok": true }));
            }
            if let Some(vk) = req.params.get("macos_vk").and_then(Value::as_u64) {
                let Some(name) = macos_vk_to_key_name(vk as u16) else {
                    return RpcResponse::ok(req.id, json!({ "ok": true, "ignored": true }));
                };
                return ok_or_rpc_err(
                    req.id,
                    dispatch_host_input(state, &json!({ "type": "key", "name": name })).await,
                );
            }
            let mut p = req.params;
            if let Some(obj) = p.as_object_mut() {
                obj.insert("type".to_string(), json!("key"));
            }
            ok_or_rpc_err(req.id, dispatch_host_input(state, &p).await)
        }
        m @ ("input" | "input_touch" | "input_tap" | "input_click" | "input_swipe"
        | "input_button" | "input_text") => {
            let mut p = req.params;
            if m != "input" {
                let kind = match m {
                    "input_touch" => "touch",
                    "input_swipe" => "swipe",
                    "input_button" => "button",
                    "input_text" => "text",
                    _ => "tap",
                };
                if let Some(obj) = p.as_object_mut() {
                    obj.insert("type".to_string(), json!(kind));
                }
            }
            ok_or_rpc_err(req.id, dispatch_host_input(state, &p).await)
        }
        "shutdown" => {
            // Keep destruction on the main thread, before NBD shutdown.
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(30)).await;
                stop_main_runloop();
            });
            RpcResponse::ok(req.id, json!({ "shutting_down": true }))
        }
        other => RpcResponse::err(req.id, -32601, format!("method not found: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixStream;

    #[tokio::test]
    async fn display_subscribe_exits_promptly_on_client_close_with_static_screen() {
        use nai_net::VmUserspaceNat;
        use nai_protocol::MachineType;
        use parking_lot::Mutex;
        use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};
        use std::time::Instant;

        let dir = tempfile::tempdir().unwrap();
        let (server, mut client) = UnixStream::pair().unwrap();
        let (rd, wr) = server.into_split();
        let lines = BufReader::new(rd).lines();
        let state = Arc::new(RuntimeState {
            vm_id: "test-vm-sub".to_string(),
            machine_type: MachineType::Vphone600apV1,
            session: Mutex::new(None),
            nbd_disk: Mutex::new(None),
            root_disk: None,
            snapshot_ctx: None,
            memory_mib: 6144,
            storaged_sock: None,
            run_dir: dir.path().to_path_buf(),
            vsock_sock: dir.path().join("vsock.sock"),
            control_sock: dir.path().join("control.sock"),
            disk_path: dir.path().join("disk.obd"),
            cpus: 2,
            screen_width: 360,
            screen_height: 640,
            screen_scale: 2,
            screen_ppi: 326,
            vmm_init_ms: 1.0,
            started_at: Instant::now(),
            mouse_dragging: AtomicBool::new(false),
            mock_surface_id: AtomicU32::new(0),
            mock_frame_seq: AtomicU64::new(0),
            nat: VmUserspaceNat::new(dir.path().join("dial.sock")),
        });
        let req = RpcRequest {
            id: 1,
            method: "display_subscribe".to_string(),
            // Use 1 fps (1000ms tick) so exiting in <100ms proves 0 extra poll ticks.
            params: json!({ "max_fps": 1 }),
        };

        let task = tokio::spawn(stream_display_subscribe(lines, wr, state, req));

        // Read the initial ack line while frame_seq remains 0 (static screen).
        let (client_rd, _client_wr) = client.split();
        let mut client_lines = BufReader::new(client_rd).lines();
        let ack = tokio::time::timeout(Duration::from_millis(200), client_lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(ack.contains("\"frame_seq\":0"), "unexpected ack: {ack}");

        // Drop the client completely; stream_display_subscribe must exit well before the 1s tick.
        drop(client_lines);
        drop(client);
        tokio::time::timeout(Duration::from_millis(100), task)
            .await
            .expect("stream_display_subscribe must exit promptly on peer close")
            .unwrap();
    }
}
