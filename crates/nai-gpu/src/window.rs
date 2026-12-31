//! Native macOS AppKit `NSWindow` + `CAMetalLayer` zero-copy Metal viewer.
//!
//! Maps `IOSurfaceID`s exported by `nai-vmm`'s `PGDisplay` ring directly as
//! `MTLTexture`s in unified memory (zero CPU pixel copies) and forwards live
//! keyboard, mouse, and scroll events back to `nai-vmm`'s `virtio-input`.

use crate::{b64_decode, CursorState, DisplayFrameInfo};
use anyhow::{bail, Result};
use std::ffi::{c_char, c_void, CStr, CString};
use std::sync::Arc;

#[repr(C)]
struct NaiMetalWindow {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct RawWindowInputEvent {
    kind: u32,
    a: i32,
    b: i32,
    c: i32,
    d: i32,
    f0: f64,
    f1: f64,
    f2: f64,
    f3: f64,
}

type NaiWindowInputCallback = extern "C" fn(ctx: *mut c_void, ev: *const RawWindowInputEvent);

#[repr(C)]
struct NaiMetalWindowConfig {
    title_utf8: *const c_char,
    initial_width: u32,
    initial_height: u32,
    initial_scale_factor: u32,
    input_cb: NaiWindowInputCallback,
    input_ctx: *mut c_void,
}

unsafe extern "C" {
    fn nai_metal_window_create(
        cfg: *const NaiMetalWindowConfig,
        err_buf: *mut c_char,
        err_buf_len: usize,
    ) -> *mut NaiMetalWindow;
    fn nai_metal_window_update_frame(w: *mut NaiMetalWindow, info: *const DisplayFrameInfo);
    fn nai_metal_window_update_cursor(
        w: *mut NaiMetalWindow,
        visible: bool,
        has_glyph: bool,
        non_premultiplied: bool,
        width: u32,
        height: u32,
        hot_x: u32,
        hot_y: u32,
        glyph_hash: u64,
        rgba_data: *const u8,
        rgba_len: usize,
    );
    fn nai_metal_window_set_title(w: *mut NaiMetalWindow, title_utf8: *const c_char);
    fn nai_metal_window_set_boot_status(
        w: *mut NaiMetalWindow,
        headline_utf8: *const c_char,
        detail_utf8: *const c_char,
    );
    fn nai_metal_window_append_boot_log(
        w: *mut NaiMetalWindow,
        text_utf8: *const c_char,
        color_rgb: u32,
        bold: bool,
    );
    fn nai_metal_window_is_boot_overlay_dismissed(w: *mut NaiMetalWindow) -> bool;
    fn nai_metal_window_close(w: *mut NaiMetalWindow);
    fn nai_metal_window_run(w: *mut NaiMetalWindow);
    fn nai_metal_window_destroy(w: *mut NaiMetalWindow);
}

/// Live user input event captured inside the native Metal viewer window.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum WindowInputEvent {
    /// macOS Carbon/AppKit virtual keyCode (`kVK_*`) press/release.
    Key { macos_vk: u16, pressed: bool },
    /// Absolute normalized pointer coordinates `(0..=32767, 0..=32767)`.
    MouseMove { x_norm: u32, y_norm: u32 },
    /// Mouse button (`0=left, 1=right, 2=middle, 3=side, 4=extra`) at normalized coords.
    MouseButton {
        button: u8,
        pressed: bool,
        x_norm: u32,
        y_norm: u32,
    },
    /// Discrete mouse scroll wheel delta (`dy > 0` scrolls up).
    MouseScroll { dx: i32, dy: i32 },
    /// Native macOS trackpad smooth scroll (line + pixel deltas, IOHID phase & momentum bits).
    ScrollPrecise {
        dx_lines: f64,
        dy_lines: f64,
        dx_pixels: f64,
        dy_pixels: f64,
        phase: u8,
        momentum: u8,
    },
    /// Native macOS trackpad pinch-to-zoom (`magnification` delta + IOHID phase).
    Magnify { magnification: f64, phase: u8 },
    /// Native macOS trackpad two-finger rotation (`rotation_deg` + IOHID phase).
    Rotate { rotation_deg: f64, phase: u8 },
    /// Native macOS trackpad two-finger double-tap Smart Zoom (`ZoomToggle`).
    SmartMagnify,
    /// Native macOS multi-finger swipe (`kind`: 1=Navigation, 2=Dock; `direction`: 1=U,2=D,4=L,8=R).
    Swipe {
        kind: u8,
        direction: u8,
        phase: u8,
        progress: f64,
    },
    /// User finished resizing or entering/exiting fullscreen on the host window.
    DisplayResize { width: u32, height: u32 },
}

struct InputCtx {
    handler: Box<dyn Fn(WindowInputEvent) + Send + Sync + 'static>,
}

extern "C" fn on_window_input(ctx: *mut c_void, raw: *const RawWindowInputEvent) {
    if ctx.is_null() || raw.is_null() {
        return;
    }
    let ctx = unsafe { &*(ctx as *const InputCtx) };
    let r = unsafe { *raw };
    let ev = match r.kind {
        1 => WindowInputEvent::Key {
            macos_vk: r.a as u16,
            pressed: r.b != 0,
        },
        2 => WindowInputEvent::MouseMove {
            x_norm: r.a.max(0) as u32,
            y_norm: r.b.max(0) as u32,
        },
        3 => WindowInputEvent::MouseButton {
            button: r.a.max(0) as u8,
            pressed: r.b != 0,
            x_norm: r.c.max(0) as u32,
            y_norm: r.d.max(0) as u32,
        },
        4 => WindowInputEvent::MouseScroll { dx: r.a, dy: r.b },
        5 => WindowInputEvent::ScrollPrecise {
            dx_lines: r.f0,
            dy_lines: r.f1,
            dx_pixels: r.f2,
            dy_pixels: r.f3,
            phase: r.a.max(0) as u8,
            momentum: r.b.max(0) as u8,
        },
        6 => WindowInputEvent::Magnify {
            magnification: r.f0,
            phase: r.a.max(0) as u8,
        },
        7 => WindowInputEvent::Rotate {
            rotation_deg: r.f0,
            phase: r.a.max(0) as u8,
        },
        8 => WindowInputEvent::SmartMagnify,
        9 => WindowInputEvent::Swipe {
            kind: r.a.max(0) as u8,
            direction: r.b.max(0) as u8,
            phase: r.c.max(0) as u8,
            progress: r.f0,
        },
        10 => WindowInputEvent::DisplayResize {
            width: r.a.max(640) as u32,
            height: r.b.max(400) as u32,
        },
        _ => return,
    };
    (ctx.handler)(ev);
}

/// Thread-safe handle for pushing zero-copy `IOSurface` frame updates or closing
/// an active `MetalWindow` from background tasks.
#[derive(Clone)]
pub struct MetalWindowHandle {
    inner: Arc<WindowHandleInner>,
}

struct WindowHandleInner {
    ptr: parking_lot::Mutex<*mut NaiMetalWindow>,
}

unsafe impl Send for WindowHandleInner {}
unsafe impl Sync for WindowHandleInner {}

impl MetalWindowHandle {
    pub fn update_frame(&self, info: &DisplayFrameInfo) {
        let g = self.inner.ptr.lock();
        if !g.is_null() {
            unsafe { nai_metal_window_update_frame(*g, info as *const DisplayFrameInfo) };
        }
    }

    pub fn update_cursor(&self, cursor: &CursorState) {
        let rgba = if cursor.has_glyph && !cursor.rgba_b64.is_empty() {
            b64_decode(&cursor.rgba_b64).unwrap_or_default()
        } else {
            Vec::new()
        };
        let has_glyph_bytes = cursor.has_glyph && !rgba.is_empty();
        let g = self.inner.ptr.lock();
        if !g.is_null() {
            unsafe {
                nai_metal_window_update_cursor(
                    *g,
                    cursor.visible,
                    has_glyph_bytes,
                    cursor.non_premultiplied,
                    cursor.width,
                    cursor.height,
                    cursor.hot_x,
                    cursor.hot_y,
                    cursor.glyph_hash,
                    if has_glyph_bytes {
                        rgba.as_ptr()
                    } else {
                        std::ptr::null()
                    },
                    rgba.len(),
                );
            }
        }
    }

    /// Update hardware cursor directly from raw RGBA8888 pixels (zero Base64 round-trip for
    /// binary WebSocket display streams).
    #[allow(clippy::too_many_arguments)]
    pub fn update_cursor_raw(
        &self,
        visible: bool,
        has_glyph: bool,
        non_premultiplied: bool,
        width: u32,
        height: u32,
        hot_x: u32,
        hot_y: u32,
        glyph_hash: u64,
        rgba: &[u8],
    ) {
        let g = self.inner.ptr.lock();
        if !g.is_null() {
            let has_glyph_bytes = has_glyph && !rgba.is_empty();
            unsafe {
                nai_metal_window_update_cursor(
                    *g,
                    visible,
                    has_glyph_bytes,
                    non_premultiplied,
                    width,
                    height,
                    hot_x,
                    hot_y,
                    glyph_hash,
                    if has_glyph_bytes {
                        rgba.as_ptr()
                    } else {
                        std::ptr::null()
                    },
                    rgba.len(),
                );
            }
        }
    }

    pub fn set_title(&self, title: &str) {
        if let Ok(c) = CString::new(title) {
            let g = self.inner.ptr.lock();
            if !g.is_null() {
                unsafe { nai_metal_window_set_title(*g, c.as_ptr()) };
            }
        }
    }

    pub fn set_boot_status(&self, headline: Option<&str>, detail: Option<&str>) {
        let g = self.inner.ptr.lock();
        if g.is_null() {
            return;
        }
        match headline {
            None => unsafe {
                nai_metal_window_set_boot_status(*g, std::ptr::null(), std::ptr::null())
            },
            Some(h) => {
                let Ok(ch) = CString::new(h) else {
                    return;
                };
                let cd = detail.and_then(|d| CString::new(d).ok());
                let detail_ptr = cd.as_ref().map_or(std::ptr::null(), |c| c.as_ptr());
                unsafe { nai_metal_window_set_boot_status(*g, ch.as_ptr(), detail_ptr) };
            }
        }
    }

    pub fn append_boot_log(&self, text: &str, color_rgb: u32, bold: bool) {
        if text.is_empty() {
            return;
        }
        let g = self.inner.ptr.lock();
        if g.is_null() {
            return;
        }
        if let Ok(c) = CString::new(text) {
            unsafe { nai_metal_window_append_boot_log(*g, c.as_ptr(), color_rgb, bold) };
        }
    }

    pub fn is_boot_overlay_dismissed(&self) -> bool {
        let g = self.inner.ptr.lock();
        if g.is_null() {
            return true;
        }
        unsafe { nai_metal_window_is_boot_overlay_dismissed(*g) }
    }

    pub fn close(&self) {
        let g = self.inner.ptr.lock();
        if !g.is_null() {
            unsafe { nai_metal_window_close(*g) };
        }
    }
}

/// Main-thread native macOS Metal window owner.
pub struct MetalWindow {
    raw: *mut NaiMetalWindow,
    input_ctx: *mut InputCtx,
    handle: MetalWindowHandle,
}

impl MetalWindow {
    /// Create and show the native Metal window. MUST be called on the main thread.
    pub fn create<F>(
        title: &str,
        initial_width: u32,
        initial_height: u32,
        initial_scale_factor: u32,
        on_input: F,
    ) -> Result<Self>
    where
        F: Fn(WindowInputEvent) + Send + Sync + 'static,
    {
        let ctitle = CString::new(title)?;
        let input_ctx = Box::into_raw(Box::new(InputCtx {
            handler: Box::new(on_input),
        }));
        let cfg = NaiMetalWindowConfig {
            title_utf8: ctitle.as_ptr(),
            initial_width,
            initial_height,
            initial_scale_factor: initial_scale_factor.max(1),
            input_cb: on_window_input,
            input_ctx: input_ctx as *mut c_void,
        };
        let mut err_buf = [0 as c_char; 512];
        let raw = unsafe { nai_metal_window_create(&cfg, err_buf.as_mut_ptr(), err_buf.len()) };
        if raw.is_null() {
            unsafe { drop(Box::from_raw(input_ctx)) };
            let msg = unsafe { CStr::from_ptr(err_buf.as_ptr()) }.to_string_lossy();
            bail!("Metal window creation failed: {msg}");
        }
        let handle = MetalWindowHandle {
            inner: Arc::new(WindowHandleInner {
                ptr: parking_lot::Mutex::new(raw),
            }),
        };
        Ok(Self {
            raw,
            input_ctx,
            handle,
        })
    }

    pub fn handle(&self) -> MetalWindowHandle {
        self.handle.clone()
    }

    /// Run the macOS AppKit event loop on the main thread until the window closes.
    pub fn run(&self) {
        unsafe { nai_metal_window_run(self.raw) };
    }
}

impl Drop for MetalWindow {
    fn drop(&mut self) {
        {
            let mut g = self.handle.inner.ptr.lock();
            *g = std::ptr::null_mut();
        }
        unsafe {
            nai_metal_window_destroy(self.raw);
            drop(Box::from_raw(self.input_ctx));
        }
    }
}

/// Connect to a running `nai-vmm` control socket and run a zero-copy native Metal window
/// on the **main thread** with live keyboard/mouse/scroll forwarding.
///
/// Uses two lightweight Unix socket connections:
/// - Stream 1 (`display_subscribe`): push-driven zero-polling `IOSurface` ring frame updates.
/// - Stream 2 (`input_*`): non-blocking fire-and-drain live input RPC forwarding.
pub fn run_viewer_on_ctrl_sock(
    ctrl_sock: &std::path::Path,
    title_override: Option<&str>,
) -> Result<()> {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    // Wait briefly for ctrl.sock if launched concurrently with `nai-vmm --window`.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut probe_stream = loop {
        match UnixStream::connect(ctrl_sock) {
            Ok(s) => break s,
            Err(e) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
                let _ = e;
            }
            Err(e) => bail!("failed to connect to {}: {e}", ctrl_sock.display()),
        }
    };

    // Query initial `display_info` + `status` to get exact VM id and resolution.
    writeln!(
        probe_stream,
        "{}",
        serde_json::json!({ "id": 1, "method": "display_info", "params": {} })
    )?;
    probe_stream.flush()?;
    let mut probe_reader = BufReader::new(probe_stream);
    let mut line = String::new();
    probe_reader.read_line(&mut line)?;
    let resp: serde_json::Value = serde_json::from_str(&line)?;
    if let Some(err) = resp.get("error").filter(|v| !v.is_null()) {
        bail!("display_info failed: {err}");
    }
    let initial: DisplayFrameInfo = serde_json::from_value(
        resp.get("result")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({})),
    )?;
    drop(probe_reader);

    let base_title = title_override.map(|s| s.to_string()).unwrap_or_else(|| {
        format!(
            "naiv Metal — {}",
            ctrl_sock
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("vm")
        )
    });

    let stop = Arc::new(AtomicBool::new(false));
    let (input_tx, input_rx) = std::sync::mpsc::channel::<WindowInputEvent>();

    let initial_scale = initial.scale_factor.max(1);
    let scale_tag = if initial_scale >= 2 { " @ 2x" } else { "" };
    let window = MetalWindow::create(
        &format!(
            "{base_title} ({}x{}{scale_tag}) [Ctrl+Opt+Q to close]",
            initial.width, initial.height
        ),
        initial.width.max(640),
        initial.height.max(400),
        initial_scale,
        move |ev| {
            let _ = input_tx.send(ev);
        },
    )?;
    let handle = window.handle();
    let live_lazy_rate_bps = Arc::new(std::sync::atomic::AtomicU64::new(0));
    if initial.epoch > 0 && initial.frame_seq > 0 && initial.surface_ids[0] != 0 {
        handle.update_frame(&initial);
    }

    // Background thread 1: push-driven zero-copy `display_subscribe` reader.
    let sub_sock = ctrl_sock.to_path_buf();
    let sub_handle = handle.clone();
    let sub_stop = Arc::clone(&stop);
    let sub_title = base_title.clone();
    let sub_lazy_rate = Arc::clone(&live_lazy_rate_bps);
    let sub_stream_slot: Arc<parking_lot::Mutex<Option<UnixStream>>> =
        Arc::new(parking_lot::Mutex::new(None));
    let sub_stream_slot_bg = Arc::clone(&sub_stream_slot);
    let sub_thread = std::thread::Builder::new()
        .name("nai-metal-sub".into())
        .spawn(move || {
            let Ok(mut stream) = UnixStream::connect(&sub_sock) else {
                sub_handle.close();
                return;
            };
            if let Ok(cloned) = stream.try_clone() {
                *sub_stream_slot_bg.lock() = Some(cloned);
            }
            let _ = writeln!(
                stream,
                "{}",
                serde_json::json!({ "id": 1, "method": "display_subscribe", "params": {} })
            );
            let _ = stream.flush();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            let mut fps_frames: u64 = 0;
            let mut fps_window = Instant::now();
            while !sub_stop.load(Ordering::Relaxed) {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) {
                            if let Some(cv) = v.get("cursor") {
                                if let Ok(cursor) = serde_json::from_value::<CursorState>(cv.clone())
                                {
                                    sub_handle.update_cursor(&cursor);
                                }
                                continue;
                            }
                            let frame_val = v.get("frame").or_else(|| v.get("result"));
                            if let Some(fv) = frame_val {
                                if let Ok(info) = serde_json::from_value::<DisplayFrameInfo>(fv.clone()) {
                                    if info.epoch == 0 || info.frame_seq == 0 {
                                        continue;
                                    }
                                    sub_handle.update_frame(&info);
                                    if !sub_handle.is_boot_overlay_dismissed() {
                                        fps_frames = 0;
                                        fps_window = Instant::now();
                                        continue;
                                    }
                                    fps_frames += 1;
                                    let dt = fps_window.elapsed();
                                    if dt >= Duration::from_secs(1) {
                                        let fps = (fps_frames as f64) / dt.as_secs_f64();
                                        let stag = if info.scale_factor >= 2 {
                                            format!(" @ {}x", info.scale_factor)
                                        } else {
                                            String::new()
                                        };
                                        let lazy_bps = sub_lazy_rate.load(Ordering::Relaxed);
                                        let lazy_tag = if lazy_bps >= 128 * 1024 {
                                            format!(
                                                " · ↓ lazy {:.1} MiB/s",
                                                lazy_bps as f64 / (1024.0 * 1024.0)
                                            )
                                        } else {
                                            String::new()
                                        };
                                        sub_handle.set_title(&format!(
                                            "{sub_title} ({}x{}{stag} · {:.0} fps · zero-copy IOSurface{lazy_tag}) [Ctrl+Opt+Q to close]",
                                            info.width, info.height, fps
                                        ));
                                        fps_frames = 0;
                                        fps_window = Instant::now();
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if !sub_stop.load(Ordering::Relaxed) {
                sub_handle.close();
            }
        })?;

    // Background thread 2: full-window boot serial console (vte-parsed incremental tail)
    // + top status bar & live lazy block-pull rate monitor.
    let status_stop = Arc::clone(&stop);
    let status_handle = handle.clone();
    let status_title = base_title.clone();
    let status_lazy_rate = Arc::clone(&live_lazy_rate_bps);
    let serial_log_path = ctrl_sock.parent().map(|p| p.join("serial.log"));
    let api_sock_path = ctrl_sock
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .map(|p| p.join("nai.sock"));
    let status_thread = std::thread::Builder::new()
        .name("nai-metal-boot-status".into())
        .spawn(move || {
            let started = Instant::now();
            let base_bytes = api_sock_path
                .as_deref()
                .and_then(query_manager_storage_bytes)
                .unwrap_or(0);
            let mut prev_bytes = base_bytes;
            let mut prev_sample = Instant::now();
            let mut log_parser = crate::boot_log::BootLogParser::new();
            let mut serial_offset: u64 = 0;
            let mut last_header_refresh = Instant::now() - Duration::from_secs(1);

            while !status_stop.load(Ordering::Relaxed) {
                let first_seen = status_handle.is_boot_overlay_dismissed();
                if !first_seen {
                    if let Some(ref log_path) = serial_log_path {
                        if let Some(new_bytes) =
                            read_serial_incremental(log_path, &mut serial_offset)
                        {
                            for chunk in log_parser.feed(&new_bytes) {
                                status_handle.append_boot_log(
                                    &chunk.text,
                                    chunk.color_rgb,
                                    chunk.bold,
                                );
                            }
                        }
                    }

                    if last_header_refresh.elapsed() >= Duration::from_millis(400) {
                        last_header_refresh = Instant::now();
                        let (delta_bytes, rate_bps) = match api_sock_path
                            .as_deref()
                            .and_then(query_manager_storage_bytes)
                        {
                            Some(cur_bytes) => {
                                let dt = prev_sample.elapsed().as_secs_f64().max(0.05);
                                let step = cur_bytes.saturating_sub(prev_bytes);
                                let rate = (step as f64 / dt) as u64;
                                prev_bytes = cur_bytes;
                                prev_sample = Instant::now();
                                (cur_bytes.saturating_sub(base_bytes), rate)
                            }
                            None => (0, 0),
                        };
                        status_lazy_rate.store(rate_bps, Ordering::Relaxed);

                        let stage = log_parser.stage();
                        let secs = started.elapsed().as_secs();
                        let detail = format_viewer_boot_detail(secs, delta_bytes, rate_bps);
                        status_handle.set_boot_status(Some(stage), Some(&detail));
                        let lazy_tag = if delta_bytes > 0 {
                            if rate_bps >= 1024 {
                                format!(
                                    " · ↓ {:.1} MiB ({:.1} MiB/s)",
                                    delta_bytes as f64 / (1024.0 * 1024.0),
                                    rate_bps as f64 / (1024.0 * 1024.0)
                                )
                            } else {
                                format!(" · ↓ {:.1} MiB", delta_bytes as f64 / (1024.0 * 1024.0))
                            }
                        } else {
                            String::new()
                        };
                        status_handle.set_title(&format!(
                            "{status_title} · {stage} ({secs}s{lazy_tag}) [Ctrl+Opt+Q to close]"
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(150));
                } else {
                    if let Some(cur_bytes) = api_sock_path
                        .as_deref()
                        .and_then(query_manager_storage_bytes)
                    {
                        let dt = prev_sample.elapsed().as_secs_f64().max(0.05);
                        let step = cur_bytes.saturating_sub(prev_bytes);
                        let rate = (step as f64 / dt) as u64;
                        prev_bytes = cur_bytes;
                        prev_sample = Instant::now();
                        status_lazy_rate.store(rate, Ordering::Relaxed);
                    }
                    std::thread::sleep(Duration::from_millis(1000));
                }
            }
        })?;

    // Background thread 2: low-latency live input forwarding over ctrl.sock.
    let inp_sock = ctrl_sock.to_path_buf();
    let inp_stop = Arc::clone(&stop);
    let inp_thread = std::thread::Builder::new()
        .name("nai-metal-input".into())
        .spawn(move || {
            let Ok(mut wr) = UnixStream::connect(&inp_sock) else {
                return;
            };
            let rd = match wr.try_clone() {
                Ok(s) => s,
                Err(_) => return,
            };
            // Drain RPC responses asynchronously so the socket buffer never fills up.
            std::thread::spawn(move || {
                let mut br = BufReader::new(rd);
                let mut sink = String::new();
                while let Ok(n) = br.read_line(&mut sink) {
                    if n == 0 {
                        break;
                    }
                    sink.clear();
                }
            });

            let mut next_id: u64 = 1;
            while let Ok(mut ev) = input_rx.recv() {
                if inp_stop.load(Ordering::Relaxed) {
                    break;
                }
                // Coalesce back-to-back MouseMove events if queued so pointer motion stays crisp.
                if matches!(ev, WindowInputEvent::MouseMove { .. }) {
                    while let Ok(next) = input_rx.try_recv() {
                        if matches!(next, WindowInputEvent::MouseMove { .. }) {
                            ev = next;
                        } else {
                            // Flush coalesced move then process the non-move event immediately.
                            let _ = send_input_rpc(&mut wr, &mut next_id, ev);
                            ev = next;
                            break;
                        }
                    }
                }
                if send_input_rpc(&mut wr, &mut next_id, ev).is_err() {
                    break;
                }
            }
        })?;

    // Blocks on main thread until window closes (user clicks red close button,
    // presses Ctrl+Option+Q, or VM exits).
    window.run();
    stop.store(true, Ordering::Relaxed);
    if let Some(s) = sub_stream_slot.lock().take() {
        let _ = s.shutdown(std::net::Shutdown::Both);
    }
    drop(window);
    let _ = sub_thread.join();
    let _ = status_thread.join();
    let _ = inp_thread.join();
    Ok(())
}

fn send_input_rpc(
    wr: &mut std::os::unix::net::UnixStream,
    next_id: &mut u64,
    ev: WindowInputEvent,
) -> std::io::Result<()> {
    use std::io::Write;
    let id = *next_id;
    *next_id += 1;
    let req = match ev {
        WindowInputEvent::Key { macos_vk, pressed } => serde_json::json!({
            "id": id,
            "method": "input_key",
            "params": { "macos_vk": macos_vk, "pressed": pressed }
        }),
        WindowInputEvent::MouseMove { x_norm, y_norm } => serde_json::json!({
            "id": id,
            "method": "input_mouse_move",
            "params": { "x_norm": x_norm, "y_norm": y_norm }
        }),
        WindowInputEvent::MouseButton {
            button,
            pressed,
            x_norm,
            y_norm,
        } => serde_json::json!({
            "id": id,
            "method": "input_mouse_button",
            "params": { "button": button, "pressed": pressed, "x_norm": x_norm, "y_norm": y_norm }
        }),
        WindowInputEvent::MouseScroll { dx, dy } => serde_json::json!({
            "id": id,
            "method": "input_mouse_scroll",
            "params": { "dx": dx, "dy": dy }
        }),
        WindowInputEvent::ScrollPrecise {
            dx_lines,
            dy_lines,
            dx_pixels,
            dy_pixels,
            phase,
            momentum,
        } => serde_json::json!({
            "id": id,
            "method": "input_scroll_precise",
            "params": {
                "dx_lines": dx_lines,
                "dy_lines": dy_lines,
                "dx_pixels": dx_pixels,
                "dy_pixels": dy_pixels,
                "phase": phase,
                "momentum": momentum,
            }
        }),
        WindowInputEvent::Magnify {
            magnification,
            phase,
        } => serde_json::json!({
            "id": id,
            "method": "input_magnify",
            "params": { "magnification": magnification, "phase": phase }
        }),
        WindowInputEvent::Rotate {
            rotation_deg,
            phase,
        } => serde_json::json!({
            "id": id,
            "method": "input_rotate",
            "params": { "rotation": rotation_deg, "phase": phase }
        }),
        WindowInputEvent::SmartMagnify => serde_json::json!({
            "id": id,
            "method": "input_smart_magnify",
            "params": {}
        }),
        WindowInputEvent::Swipe {
            kind,
            direction,
            phase,
            progress,
        } => serde_json::json!({
            "id": id,
            "method": "input_swipe",
            "params": {
                "kind": kind,
                "direction": direction,
                "phase": phase,
                "progress": progress,
            }
        }),
        WindowInputEvent::DisplayResize { width, height } => serde_json::json!({
            "id": id,
            "method": "display_resize",
            "params": {
                "width": width,
                "height": height,
                "refresh_hz": 60,
            }
        }),
    };
    writeln!(wr, "{req}")?;
    wr.flush()
}

/// Query `GET /v1/storage/cached` on `<data_dir>/nai.sock` using a short-timeout UnixStream to
/// read total cached bytes from `nai-storaged` without adding extra crate dependencies.
fn query_manager_storage_bytes(api_sock: &std::path::Path) -> Option<u64> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    let mut stream = UnixStream::connect(api_sock).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
    stream
        .write_all(
            b"GET /v1/storage/cached HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .ok()?;
    let mut buf = Vec::with_capacity(2048);
    let _ = stream.read_to_end(&mut buf);
    parse_http_storage_bytes(&buf)
}

fn parse_http_storage_bytes(raw_http: &[u8]) -> Option<u64> {
    let split = raw_http.windows(4).position(|w| w == b"\r\n\r\n")?;
    let body = &raw_http[split + 4..];
    let val: serde_json::Value = serde_json::from_slice(body).ok()?;
    if !val
        .get("connected")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        return None;
    }
    val.get("stats")?.get("bytes_used").and_then(|v| v.as_u64())
}

fn read_serial_incremental(path: &std::path::Path, offset: &mut u64) -> Option<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};

    let mut f = std::fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    if len < *offset {
        *offset = 0;
    }
    if len == *offset {
        return None;
    }
    f.seek(SeekFrom::Start(*offset)).ok()?;
    let to_read = (len - *offset).min(256 * 1024) as usize;
    let mut buf = vec![0u8; to_read];
    let n = f.read(&mut buf).ok()?;
    if n == 0 {
        return None;
    }
    buf.truncate(n);
    *offset += n as u64;
    Some(buf)
}

fn format_viewer_boot_detail(
    elapsed_secs: u64,
    lazy_delta_bytes: u64,
    lazy_rate_bps: u64,
) -> String {
    if lazy_delta_bytes > 0 {
        let mib = lazy_delta_bytes as f64 / (1024.0 * 1024.0);
        if lazy_rate_bps >= 1024 {
            let rate_mib = lazy_rate_bps as f64 / (1024.0 * 1024.0);
            format!("Elapsed {elapsed_secs}s · ↓ lazy +{mib:.1} MiB ({rate_mib:.1} MiB/s)")
        } else {
            format!("Elapsed {elapsed_secs}s · ↓ lazy +{mib:.1} MiB")
        }
    } else {
        format!("Elapsed {elapsed_secs}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_http_storage_bytes_reads_connected_stats() {
        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"connected\":true,\"stats\":{\"bytes_used\":52428800}}";
        assert_eq!(parse_http_storage_bytes(resp), Some(52_428_800));

        let dis = b"HTTP/1.1 200 OK\r\n\r\n{\"connected\":false}";
        assert_eq!(parse_http_storage_bytes(dis), None);
    }

    #[test]
    fn format_viewer_boot_detail_formats_elapsed_and_lazy_rate() {
        let d1 = format_viewer_boot_detail(5, 0, 0);
        assert_eq!(d1, "Elapsed 5s");

        let d2 = format_viewer_boot_detail(14, 32 * 1024 * 1024, 8 * 1024 * 1024);
        assert_eq!(d2, "Elapsed 14s · ↓ lazy +32.0 MiB (8.0 MiB/s)");
    }
}
