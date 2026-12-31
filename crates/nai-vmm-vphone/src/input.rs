//! Single-path iOS 27.1+ input dispatcher for `nai-vmm-vphone`:
//! All touch, swipe, button, key, and text events route strictly through `vphoned` JSON-RPC over `vsock.sock`.

use crate::state::RuntimeState;
use anyhow::{bail, Result};
use serde_json::{json, Value};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

const ABS_MAX: f64 = 32767.0;

pub fn normalize_coord(
    x: f64,
    y: f64,
    space: Option<&str>,
    disp_w: u32,
    disp_h: u32,
    scale: u32,
) -> (f64, f64) {
    let s = f64::from(scale.max(1));
    let (w, h) = match space.unwrap_or("normalized") {
        sp if sp.eq_ignore_ascii_case("pixels") => {
            (f64::from(disp_w.max(1)), f64::from(disp_h.max(1)))
        }
        sp if sp.eq_ignore_ascii_case("points") => (
            (f64::from(disp_w) / s).max(1.0),
            (f64::from(disp_h) / s).max(1.0),
        ),
        _ => (1.0, 1.0),
    };
    ((x / w).clamp(0.0, 1.0), (y / h).clamp(0.0, 1.0))
}

pub fn resolve_norm_coords(state: &RuntimeState, params: &Value) -> (f64, f64) {
    if let (Some(xn), Some(yn)) = (
        params.get("x_norm").and_then(Value::as_f64),
        params.get("y_norm").and_then(Value::as_f64),
    ) {
        return (
            (xn / ABS_MAX).clamp(0.0, 1.0),
            (yn / ABS_MAX).clamp(0.0, 1.0),
        );
    }
    let x = params.get("x").and_then(Value::as_f64).unwrap_or(0.5);
    let y = params.get("y").and_then(Value::as_f64).unwrap_or(0.5);
    let (dw, dh) = state.current_display_dims();
    normalize_coord(
        x,
        y,
        params.get("space").and_then(Value::as_str),
        dw,
        dh,
        state.screen_scale,
    )
}

pub fn parse_button_name(name: &str) -> Option<&'static str> {
    match name.trim().to_ascii_lowercase().as_str() {
        "home" => Some("home"),
        "power" | "lock" | "wake" => Some("power"),
        "volup" | "volumeup" | "volume_up" | "volume-up" => Some("volume-up"),
        "voldown" | "volumedown" | "volume_down" | "volume-down" => Some("volume-down"),
        "mute" => Some("mute"),
        _ => None,
    }
}

pub fn macos_vk_to_key_name(vk: u16) -> Option<&'static str> {
    match vk {
        0x00 => Some("a"),
        0x01 => Some("s"),
        0x02 => Some("d"),
        0x03 => Some("f"),
        0x04 => Some("h"),
        0x05 => Some("g"),
        0x06 => Some("z"),
        0x07 => Some("x"),
        0x08 => Some("c"),
        0x09 => Some("v"),
        0x0B => Some("b"),
        0x0C => Some("q"),
        0x0D => Some("w"),
        0x0E => Some("e"),
        0x0F => Some("r"),
        0x10 => Some("y"),
        0x11 => Some("t"),
        0x12 => Some("1"),
        0x13 => Some("2"),
        0x14 => Some("3"),
        0x15 => Some("4"),
        0x16 => Some("6"),
        0x17 => Some("5"),
        0x19 => Some("9"),
        0x1A => Some("7"),
        0x1C => Some("8"),
        0x1D => Some("0"),
        0x1F => Some("o"),
        0x20 => Some("u"),
        0x22 => Some("i"),
        0x23 => Some("p"),
        0x24 | 0x4C => Some("return"),
        0x25 => Some("l"),
        0x26 => Some("j"),
        0x28 => Some("k"),
        0x2D => Some("n"),
        0x2E => Some("m"),
        0x30 => Some("tab"),
        0x31 => Some("space"),
        0x33 => Some("backspace"),
        0x35 => Some("escape"),
        0x7B => Some("left"),
        0x7C => Some("right"),
        0x7D => Some("down"),
        0x7E => Some("up"),
        _ => None,
    }
}

async fn vphoned_rpc(state: &RuntimeState, method: &str, params: Value) -> Result<()> {
    let res: Result<()> = async {
        let mut stream = tokio::time::timeout(
            Duration::from_millis(250),
            UnixStream::connect(&state.vsock_sock),
        )
        .await??;
        let body = serde_json::to_vec(&json!({ "id": "in", "method": method, "params": params }))?;
        let hdr = format!(
            "POST /v1/rpc HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(hdr.as_bytes()).await?;
        stream.write_all(&body).await?;

        let (status, resp_bytes) = tokio::time::timeout(Duration::from_millis(500), async {
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            if reader.read_line(&mut line).await? == 0 {
                bail!("EOF before vphoned response");
            }
            let code = line
                .split_whitespace()
                .nth(1)
                .and_then(|c| c.parse::<u16>().ok())
                .unwrap_or(502);
            let mut clen = 0usize;
            loop {
                line.clear();
                if reader.read_line(&mut line).await? == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        clen = v.trim().parse::<usize>().unwrap_or(0);
                    }
                }
            }
            let mut buf = vec![0u8; clen];
            if clen > 0 {
                reader.read_exact(&mut buf).await?;
            }
            Ok::<(u16, Vec<u8>), anyhow::Error>((code, buf))
        })
        .await??;

        if !(200..300).contains(&status) {
            bail!("vphoned {method} HTTP {status}");
        }
        let parsed: Value = serde_json::from_slice(&resp_bytes)?;
        if parsed.get("error").is_some_and(|e| !e.is_null()) {
            bail!("vphoned {method} error: {}", parsed["error"]);
        }
        Ok(())
    }
    .await;

    res
}

async fn touch_phase(state: &RuntimeState, phase: &str, nx: f64, ny: f64) -> Result<()> {
    vphoned_rpc(
        state,
        "input.touch",
        json!({ "phase": phase, "x": nx, "y": ny, "normalized": true }),
    )
    .await
}

pub async fn dispatch_host_input(state: &RuntimeState, payload: &Value) -> Result<()> {
    match payload.get("type").and_then(Value::as_str).unwrap_or("") {
        "tap" => {
            let (nx, ny) = resolve_norm_coords(state, payload);
            touch_phase(state, "down", nx, ny).await?;
            tokio::time::sleep(Duration::from_millis(35)).await;
            touch_phase(state, "up", nx, ny).await
        }
        "touch" => {
            let (nx, ny) = resolve_norm_coords(state, payload);
            let phase = match payload.get("phase").and_then(Value::as_str) {
                Some("down" | "began") => "down",
                Some("move" | "moved") => "move",
                Some("up" | "ended" | "cancelled") => "up",
                _ if payload.get("down").and_then(Value::as_bool) == Some(true) => "down",
                _ => "up",
            };
            touch_phase(state, phase, nx, ny).await
        }
        "swipe" => {
            let dur = payload
                .get("duration_ms")
                .and_then(Value::as_u64)
                .unwrap_or(220)
                .clamp(30, 5_000);
            let ((nx1, ny1), (nx2, ny2)) =
                if let Some(dir) = payload.get("direction").and_then(Value::as_str) {
                    match dir.to_ascii_lowercase().as_str() {
                        "up" => ((0.5, 0.78), (0.5, 0.22)),
                        "down" => ((0.5, 0.22), (0.5, 0.78)),
                        "left" => ((0.82, 0.5), (0.18, 0.5)),
                        "right" => ((0.18, 0.5), (0.82, 0.5)),
                        other => bail!("unsupported swipe direction: {other}"),
                    }
                } else {
                    let space = payload.get("space").and_then(Value::as_str);
                    let (dw, dh) = state.current_display_dims();
                    let x1 = payload.get("x1").and_then(Value::as_f64).unwrap_or(0.5);
                    let y1 = payload.get("y1").and_then(Value::as_f64).unwrap_or(0.7);
                    let x2 = payload.get("x2").and_then(Value::as_f64).unwrap_or(0.5);
                    let y2 = payload.get("y2").and_then(Value::as_f64).unwrap_or(0.3);
                    (
                        normalize_coord(x1, y1, space, dw, dh, state.screen_scale),
                        normalize_coord(x2, y2, space, dw, dh, state.screen_scale),
                    )
                };
            let steps = (dur / 16).clamp(4, 60);
            let step_wait = Duration::from_millis(dur / steps);
            let started = Instant::now();
            touch_phase(state, "down", nx1, ny1).await?;
            for i in 1..=steps {
                tokio::time::sleep_until(
                    next_swipe_step(started, Instant::now(), step_wait, i as u32).into(),
                )
                .await;
                let t = (i as f64) / (steps as f64);
                touch_phase(state, "move", nx1 + (nx2 - nx1) * t, ny1 + (ny2 - ny1) * t).await?;
            }
            touch_phase(state, "up", nx2, ny2).await
        }
        "button" => {
            let name = payload
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("home");
            let Some(canonical) = parse_button_name(name) else {
                bail!("unsupported button name: {name}");
            };
            if payload.get("down").and_then(Value::as_bool) == Some(true) {
                return Ok(());
            }
            vphoned_rpc(state, "input.button", json!({ "name": canonical })).await
        }
        "text" => {
            let Some(text) = payload.get("text").and_then(Value::as_str) else {
                return Ok(());
            };
            vphoned_rpc(state, "input.type", json!({ "text": text })).await
        }
        "key" => {
            if payload.get("down").and_then(Value::as_bool) == Some(false) {
                return Ok(());
            }
            if let Some(text) = payload.get("text").and_then(Value::as_str) {
                return vphoned_rpc(state, "input.type", json!({ "text": text })).await;
            }
            let Some(key) = payload
                .get("name")
                .or_else(|| payload.get("key"))
                .and_then(Value::as_str)
            else {
                return Ok(());
            };
            if let Some(btn) = parse_button_name(key) {
                vphoned_rpc(state, "input.button", json!({ "name": btn })).await
            } else {
                vphoned_rpc(
                    state,
                    "input.key",
                    json!({ "name": key.to_ascii_lowercase() }),
                )
                .await
            }
        }
        other => bail!("unsupported input action type: '{other}'"),
    }
}

/// Compute the target deadline for swipe step `step` (1-indexed) from `started`.
/// Keeps at least half an interval after a slow RPC so intermediate points do not
/// collapse into an instantaneous flick when the guest vsock is contended.
fn next_swipe_step(started: Instant, now: Instant, interval: Duration, step: u32) -> Instant {
    (started + interval.saturating_mul(step)).max(now + interval / 2)
}

#[cfg(test)]
mod swipe_pacing_tests {
    use super::*;

    #[test]
    fn swipe_step_tracks_deadline_without_bunching_after_stalls() {
        let t0 = Instant::now();
        let step = Duration::from_millis(16);
        assert_eq!(next_swipe_step(t0, t0 + Duration::from_millis(3), step, 1), t0 + step);
        let late = t0 + Duration::from_millis(24);
        assert_eq!(next_swipe_step(t0, late, step, 1), late + Duration::from_millis(8));
        assert_eq!(next_swipe_step(t0, t0 + Duration::from_millis(26), step, 2), t0 + Duration::from_millis(34));
        assert_eq!(next_swipe_step(t0, t0 + Duration::from_millis(37), step, 3), t0 + step * 3);
    }
}
