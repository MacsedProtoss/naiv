//! Minimal C FFI bindings for `nai-storage` (`OverlayBdBackend`).
//!
//! Supports local `.obd` stacks, multi-layer mixed local + remote (`oci://`, `oci+http://`,
//! `s3://`, `oss://`, `http://`, `https://`) stacks, explicit `layer_specs` arrays, and
//! optional node-level `nai-storaged` `SplitDaemon` attachment with `device_key` QoS gating.

use nai_storage::{is_remote_layer_uri, BlockBackend, OverlayBdBackend, StorageDaemonClient};
use std::any::Any;
use std::cell::RefCell;
use std::ffi::{c_char, c_int, CStr, CString};
use std::mem::{offset_of, size_of};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::ptr::addr_of;
use std::slice;
use std::sync::OnceLock;
use tokio::runtime::{Handle, Runtime};

thread_local! {
    static LAST_ERROR: RefCell<Option<CString>> = const { RefCell::new(None) };
}

static SHARED_RT: OnceLock<Result<Runtime, String>> = OnceLock::new();

fn shared_runtime_handle() -> Result<Handle, String> {
    if let Ok(h) = Handle::try_current() {
        return Ok(h);
    }
    let res = SHARED_RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| format!("failed to build Tokio runtime: {e}"))
    });
    res.as_ref()
        .map(|rt| rt.handle().clone())
        .map_err(Clone::clone)
}

fn set_error(msg: impl Into<String>) {
    let s = msg.into().replace('\0', " ");
    LAST_ERROR.with(|c| *c.borrow_mut() = CString::new(s).ok());
}

fn clear_error() {
    LAST_ERROR.with(|c| *c.borrow_mut() = None);
}

fn set_panic_error(payload: Box<dyn Any + Send>) {
    let detail = if let Some(s) = payload.downcast_ref::<&str>() {
        *s
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.as_str()
    } else {
        "unknown Rust panic"
    };
    set_error(format!("panic across FFI boundary: {detail}"));
}

pub struct NaiStorageHandle {
    backend: OverlayBdBackend,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NaiStorageConfig {
    pub layers: *const c_char,
    pub upper_dir: *const c_char,
    pub cache_dir: *const c_char,
    pub virtual_size: u64,
    pub read_only: c_int,
}

#[repr(C)]
pub struct NaiStorageConfigEx {
    pub struct_size: usize,
    pub base: NaiStorageConfig,
    pub storaged_sock: *const c_char,
    pub require_daemon: c_int,
    pub layer_specs: *const *const c_char,
    pub layer_count: usize,
    pub device_key: *const c_char,
}

const CONFIG_EX_V1_MIN_SIZE: usize =
    offset_of!(NaiStorageConfigEx, require_daemon) + size_of::<c_int>();
const CONFIG_EX_LAYER_SPECS_END: usize =
    offset_of!(NaiStorageConfigEx, layer_count) + size_of::<usize>();
const CONFIG_EX_DEVICE_KEY_END: usize =
    offset_of!(NaiStorageConfigEx, device_key) + size_of::<*const c_char>();

unsafe fn opt_cstr<'a>(p: *const c_char, field: &str) -> Result<Option<&'a str>, String> {
    if p.is_null() {
        return Ok(None);
    }
    let s = CStr::from_ptr(p)
        .to_str()
        .map_err(|_| format!("NaiStorageConfig.{field} is not valid UTF-8"))?
        .trim();
    Ok((!s.is_empty()).then_some(s))
}

unsafe fn parse_explicit_layer_specs(
    layer_specs: *const *const c_char,
    layer_count: usize,
) -> Result<Vec<String>, String> {
    if layer_count == 0 {
        return Ok(Vec::new());
    }
    if layer_specs.is_null() {
        return Err("NaiStorageConfigEx.layer_specs is null with layer_count > 0".to_string());
    }
    if layer_count > (isize::MAX as usize) / size_of::<*const c_char>() {
        return Err("NaiStorageConfigEx.layer_count is out of range".to_string());
    }
    let raw_slice = slice::from_raw_parts(layer_specs, layer_count);
    let mut out = Vec::with_capacity(layer_count);
    for (idx, &ptr) in raw_slice.iter().enumerate() {
        if ptr.is_null() {
            return Err(format!("NaiStorageConfigEx.layer_specs[{idx}] is null"));
        }
        let s = CStr::from_ptr(ptr)
            .to_str()
            .map_err(|_| format!("NaiStorageConfigEx.layer_specs[{idx}] is not valid UTF-8"))?
            .trim();
        if s.is_empty() {
            return Err(format!("NaiStorageConfigEx.layer_specs[{idx}] is empty"));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

/// Parse a `layers` specification string into ordered layer specs (bottom -> top).
///
/// - If `raw` contains `,` or `\n`, split on those delimiters (supporting mixed local
///   paths and remote URIs whose schemes/ports/tags contain `:`).
/// - Otherwise, if `raw` is a single remote URI (`oci://`, `s3://`, `http(s)://`, ...),
///   keep it intact.
/// - Otherwise, split on `:` for backward compatibility with colon-separated local `.obd` paths.
fn parse_layer_specs(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if trimmed.contains(',') || trimmed.contains('\n') {
        trimmed
            .split([',', '\n'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect()
    } else if is_remote_layer_uri(trimmed) {
        vec![trimmed.to_string()]
    } else {
        trimmed
            .split(':')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect()
    }
}

fn env_storaged_sock() -> Option<PathBuf> {
    std::env::var("NAI_STORAGED_SOCK")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

fn env_storaged_required() -> bool {
    std::env::var("NAI_STORAGED_REQUIRED")
        .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
        .unwrap_or(false)
}

fn open_local_stack(
    specs: &[String],
    upper_opt: Option<&Path>,
    virtual_size: u64,
    read_only: bool,
    rt: Option<Handle>,
) -> Result<OverlayBdBackend, String> {
    let lowers: Vec<PathBuf> = specs.iter().map(PathBuf::from).collect();
    if read_only {
        OverlayBdBackend::open_read_only(&lowers, 512, rt)
            .map_err(|e| format!("nai_storage_open failed: {e:#}"))
    } else {
        let Some(udir) = upper_opt else {
            return Err("writable mode requires upper_dir".to_string());
        };
        let vsize = if virtual_size > 0 {
            virtual_size
        } else {
            OverlayBdBackend::probe_layer_virtual_size(&lowers[0])
                .map_err(|e| format!("probe_layer_virtual_size failed: {e:#}"))?
        };
        OverlayBdBackend::create_and_open(udir, &lowers, vsize, 512, "zstd", rt)
            .map_err(|e| format!("nai_storage_open failed: {e:#}"))
    }
}

unsafe fn open_impl(
    c: &NaiStorageConfig,
    explicit_layers: Option<Vec<String>>,
    explicit_sock: Option<&Path>,
    explicit_require_daemon: bool,
    device_key: Option<&str>,
) -> *mut NaiStorageHandle {
    let specs = match explicit_layers {
        Some(v) if !v.is_empty() => v,
        _ => {
            let layers_raw = match opt_cstr(c.layers, "layers") {
                Ok(Some(s)) => s,
                Ok(None) => {
                    set_error("NaiStorageConfig.layers is empty");
                    return std::ptr::null_mut();
                }
                Err(e) => {
                    set_error(e);
                    return std::ptr::null_mut();
                }
            };
            parse_layer_specs(layers_raw)
        }
    };
    if specs.is_empty() {
        set_error("no lower layers specified");
        return std::ptr::null_mut();
    }

    let upper_opt = match opt_cstr(c.upper_dir, "upper_dir") {
        Ok(v) => v.map(Path::new),
        Err(e) => {
            set_error(e);
            return std::ptr::null_mut();
        }
    };
    let cache_opt = match opt_cstr(c.cache_dir, "cache_dir") {
        Ok(v) => v.map(Path::new),
        Err(e) => {
            set_error(e);
            return std::ptr::null_mut();
        }
    };
    let rt = match shared_runtime_handle() {
        Ok(h) => Some(h),
        Err(e) => {
            set_error(e);
            return std::ptr::null_mut();
        }
    };

    let read_only = c.read_only != 0;
    let has_remote = specs.iter().any(|s| is_remote_layer_uri(s));
    let sock_path = explicit_sock
        .map(Path::to_path_buf)
        .or_else(env_storaged_sock);
    let require_daemon = explicit_require_daemon || env_storaged_required();

    let res: Result<OverlayBdBackend, String> = if has_remote || explicit_sock.is_some() {
        if let Some(ref sock) = sock_path {
            match OverlayBdBackend::open_remote_via_daemon_with_device(
                sock,
                &specs,
                upper_opt,
                read_only,
                512,
                rt.clone(),
                device_key,
            ) {
                Ok(backend) => Ok(backend),
                Err(e) if require_daemon => Err(format!("nai_storage_open failed: {e:#}")),
                Err(_) if !has_remote => {
                    open_local_stack(&specs, upper_opt, c.virtual_size, read_only, rt)
                }
                Err(e) => {
                    let Some(cache_dir) = cache_opt else {
                        set_error(format!(
                            "nai-storaged unavailable ({e:#}) and NaiStorageConfig.cache_dir is not set for fallback"
                        ));
                        return std::ptr::null_mut();
                    };
                    OverlayBdBackend::open_remote(&specs, cache_dir, upper_opt, read_only, 512, rt)
                        .map_err(|fe| format!("nai_storage_open failed: {fe:#}"))
                }
            }
        } else if require_daemon {
            set_error(
                "nai-storaged required but no storaged_sock / NAI_STORAGED_SOCK was provided",
            );
            return std::ptr::null_mut();
        } else if !has_remote {
            open_local_stack(&specs, upper_opt, c.virtual_size, read_only, rt)
        } else {
            let Some(cache_dir) = cache_opt else {
                set_error("NaiStorageConfig.cache_dir is required for remote layers");
                return std::ptr::null_mut();
            };
            OverlayBdBackend::open_remote(&specs, cache_dir, upper_opt, read_only, 512, rt)
                .map_err(|e| format!("nai_storage_open failed: {e:#}"))
        }
    } else {
        open_local_stack(&specs, upper_opt, c.virtual_size, read_only, rt)
    };

    match res {
        Ok(backend) => Box::into_raw(Box::new(NaiStorageHandle { backend })),
        Err(msg) => {
            set_error(msg);
            std::ptr::null_mut()
        }
    }
}

/// # Safety
/// `cfg` must be null or a valid pointer to `NaiStorageConfig`.
#[no_mangle]
pub unsafe extern "C" fn nai_storage_open(cfg: *const NaiStorageConfig) -> *mut NaiStorageHandle {
    clear_error();
    match catch_unwind(AssertUnwindSafe(|| {
        if cfg.is_null() {
            set_error("NaiStorageConfig is null");
            return std::ptr::null_mut();
        }
        open_impl(&*cfg, None, None, false, None)
    })) {
        Ok(ptr) => ptr,
        Err(p) => {
            set_panic_error(p);
            std::ptr::null_mut()
        }
    }
}

/// # Safety
/// `cfg` must be null or a valid pointer to at least `sizeof(size_t)` bytes whose leading
/// `struct_size` field accurately describes the caller's allocated prefix of `NaiStorageConfigEx`.
#[no_mangle]
pub unsafe extern "C" fn nai_storage_open_ex(
    cfg: *const NaiStorageConfigEx,
) -> *mut NaiStorageHandle {
    clear_error();
    match catch_unwind(AssertUnwindSafe(|| {
        if cfg.is_null() {
            set_error("NaiStorageConfigEx is null");
            return std::ptr::null_mut();
        }
        // Read only `struct_size` before touching any other field so smaller prefix
        // structs from older callers never trigger UB.
        let struct_size = addr_of!((*cfg).struct_size).read();
        if struct_size < CONFIG_EX_V1_MIN_SIZE {
            set_error(format!(
                "NaiStorageConfigEx.struct_size too small: got {struct_size}, minimum {CONFIG_EX_V1_MIN_SIZE}"
            ));
            return std::ptr::null_mut();
        }
        let base = addr_of!((*cfg).base).read();
        let storaged_sock_ptr = addr_of!((*cfg).storaged_sock).read();
        let require_daemon = addr_of!((*cfg).require_daemon).read() != 0;

        let sock_opt = match opt_cstr(storaged_sock_ptr, "storaged_sock") {
            Ok(v) => v.map(Path::new),
            Err(e) => {
                set_error(e);
                return std::ptr::null_mut();
            }
        };

        let explicit_layers = if struct_size >= CONFIG_EX_LAYER_SPECS_END {
            let specs_ptr = addr_of!((*cfg).layer_specs).read();
            let count = addr_of!((*cfg).layer_count).read();
            if count > 0 {
                match parse_explicit_layer_specs(specs_ptr, count) {
                    Ok(v) => Some(v),
                    Err(e) => {
                        set_error(e);
                        return std::ptr::null_mut();
                    }
                }
            } else {
                None
            }
        } else {
            None
        };

        let device_key = if struct_size >= CONFIG_EX_DEVICE_KEY_END {
            let dk_ptr = addr_of!((*cfg).device_key).read();
            match opt_cstr(dk_ptr, "device_key") {
                Ok(v) => v,
                Err(e) => {
                    set_error(e);
                    return std::ptr::null_mut();
                }
            }
        } else {
            None
        };

        open_impl(&base, explicit_layers, sock_opt, require_daemon, device_key)
    })) {
        Ok(ptr) => ptr,
        Err(p) => {
            set_panic_error(p);
            std::ptr::null_mut()
        }
    }
}

/// # Safety
/// `storaged_sock` (if non-null) and `device_key` must be valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn nai_storage_notify_vm_ready(
    storaged_sock: *const c_char,
    device_key: *const c_char,
) -> i32 {
    clear_error();
    match catch_unwind(AssertUnwindSafe(|| {
        let sock_opt = match opt_cstr(storaged_sock, "storaged_sock") {
            Ok(v) => v.map(PathBuf::from).or_else(env_storaged_sock),
            Err(e) => {
                set_error(e);
                return -1;
            }
        };
        let Some(sock) = sock_opt else {
            set_error("storaged_sock is null/empty and NAI_STORAGED_SOCK is unset");
            return -1;
        };
        let dk = match opt_cstr(device_key, "device_key") {
            Ok(Some(v)) => v,
            Ok(None) => {
                set_error("device_key is null or empty");
                return -1;
            }
            Err(e) => {
                set_error(e);
                return -1;
            }
        };
        let rt = match shared_runtime_handle() {
            Ok(h) => h,
            Err(e) => {
                set_error(e);
                return -1;
            }
        };
        let res = rt.block_on(async {
            let client = StorageDaemonClient::connect(&sock).await?;
            client.notify_vm_ready(dk).await
        });
        match res {
            Ok(()) => 0,
            Err(e) => {
                set_error(format!("nai_storage_notify_vm_ready failed: {e:#}"));
                -1
            }
        }
    })) {
        Ok(rc) => rc,
        Err(p) => {
            set_panic_error(p);
            -1
        }
    }
}

/// # Safety
/// `h` must be null or a valid handle.
#[no_mangle]
pub unsafe extern "C" fn nai_storage_capacity_bytes(h: *const NaiStorageHandle) -> u64 {
    match catch_unwind(AssertUnwindSafe(|| {
        if h.is_null() {
            0
        } else {
            (*h).backend.capacity_bytes()
        }
    })) {
        Ok(v) => v,
        Err(p) => {
            set_panic_error(p);
            0
        }
    }
}

/// # Safety
/// `h` must be valid and `buf` writable for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn nai_storage_read(
    h: *const NaiStorageHandle,
    offset: u64,
    buf: *mut u8,
    len: usize,
) -> i32 {
    clear_error();
    match catch_unwind(AssertUnwindSafe(|| {
        if h.is_null() || (buf.is_null() && len > 0) {
            set_error("invalid handle or buffer");
            return -1;
        }
        if len > isize::MAX as usize {
            set_error("read length exceeds isize::MAX");
            return -1;
        }
        if len == 0 {
            return 0;
        }
        match (*h)
            .backend
            .read_at(offset, slice::from_raw_parts_mut(buf, len))
        {
            Ok(()) => 0,
            Err(e) => {
                set_error(format!("read failed: {e:#}"));
                -1
            }
        }
    })) {
        Ok(rc) => rc,
        Err(p) => {
            set_panic_error(p);
            -1
        }
    }
}

/// # Safety
/// `h` must be valid and `buf` readable for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn nai_storage_write(
    h: *const NaiStorageHandle,
    offset: u64,
    buf: *const u8,
    len: usize,
) -> i32 {
    clear_error();
    match catch_unwind(AssertUnwindSafe(|| {
        if h.is_null() || (buf.is_null() && len > 0) {
            set_error("invalid handle or buffer");
            return -1;
        }
        if len > isize::MAX as usize {
            set_error("write length exceeds isize::MAX");
            return -1;
        }
        if len == 0 {
            return 0;
        }
        match (*h)
            .backend
            .write_at(offset, slice::from_raw_parts(buf, len))
        {
            Ok(()) => 0,
            Err(e) => {
                set_error(format!("write failed: {e:#}"));
                -1
            }
        }
    })) {
        Ok(rc) => rc,
        Err(p) => {
            set_panic_error(p);
            -1
        }
    }
}

/// # Safety
/// `h` must be valid.
#[no_mangle]
pub unsafe extern "C" fn nai_storage_discard(
    h: *const NaiStorageHandle,
    offset: u64,
    len: usize,
) -> i32 {
    clear_error();
    match catch_unwind(AssertUnwindSafe(|| {
        if h.is_null() {
            set_error("null handle");
            return -1;
        }
        if len == 0 {
            return 0;
        }
        match (*h).backend.discard(offset, len) {
            Ok(()) => 0,
            Err(e) => {
                set_error(format!("discard failed: {e:#}"));
                -1
            }
        }
    })) {
        Ok(rc) => rc,
        Err(p) => {
            set_panic_error(p);
            -1
        }
    }
}

/// # Safety
/// `h` must be valid.
#[no_mangle]
pub unsafe extern "C" fn nai_storage_flush(h: *const NaiStorageHandle) -> i32 {
    clear_error();
    match catch_unwind(AssertUnwindSafe(|| {
        if h.is_null() {
            set_error("null handle");
            return -1;
        }
        match (*h).backend.flush() {
            Ok(()) => 0,
            Err(e) => {
                set_error(format!("flush failed: {e:#}"));
                -1
            }
        }
    })) {
        Ok(rc) => rc,
        Err(p) => {
            set_panic_error(p);
            -1
        }
    }
}

/// # Safety
/// `h` must be null or a valid unclosed handle with no concurrent I/O in flight.
#[no_mangle]
pub unsafe extern "C" fn nai_storage_close(h: *mut NaiStorageHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !h.is_null() {
            let disk = Box::from_raw(h);
            let _ = disk.backend.flush();
            drop(disk);
        }
    }))
    .map_err(set_panic_error);
}

#[no_mangle]
pub extern "C" fn nai_storage_last_error() -> *const c_char {
    LAST_ERROR.with(|c| c.borrow().as_ref().map_or(std::ptr::null(), |s| s.as_ptr()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nai_storage::{serve_storaged_connection, SharedRemotePool, SharedRemotePoolConfig};
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::ptr;
    use std::sync::Arc;
    use std::thread;
    use tokio::net::UnixListener;

    fn spawn_range_http_server(files: HashMap<String, Vec<u8>>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let files = Arc::new(files);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let files = Arc::clone(&files);
                thread::spawn(move || {
                    let mut s = stream;
                    let mut b = [0u8; 4096];
                    let Ok(n) = s.read(&mut b) else { return };
                    let req = String::from_utf8_lossy(&b[..n]);
                    let mut first = req.lines().next().unwrap_or("").split_whitespace();
                    let method = first.next().unwrap_or("");
                    let path = first.next().unwrap_or("");
                    let Some(blob) = files.get(path) else {
                        let _ = write!(
                            s,
                            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        return;
                    };
                    if method == "HEAD" {
                        let _ = write!(
                            s,
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n",
                            blob.len()
                        );
                        return;
                    }
                    if let Some(rng) = req
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                    {
                        let (_, se) = rng.split_once("bytes=").unwrap();
                        let (st, en) = se.trim().split_once('-').unwrap();
                        let st: usize = st.parse().unwrap();
                        let en: usize = en.parse::<usize>().unwrap().min(blob.len() - 1);
                        let slice = &blob[st..=en];
                        let _ = write!(
                            s,
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            st,
                            st + slice.len() - 1,
                            blob.len(),
                            slice.len()
                        );
                        let _ = s.write_all(slice);
                    } else {
                        let _ = write!(
                            s,
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n",
                            blob.len()
                        );
                        let _ = s.write_all(blob);
                    }
                });
            }
        });
        format!("http://127.0.0.1:{port}")
    }

    #[test]
    fn parse_layer_specs_handles_local_remote_and_mixed() {
        assert_eq!(
            parse_layer_specs("/a/base.obd: /b/delta.obd"),
            vec!["/a/base.obd", "/b/delta.obd"]
        );
        assert_eq!(
            parse_layer_specs("oci+http://127.0.0.1:5000/org/img:v1"),
            vec!["oci+http://127.0.0.1:5000/org/img:v1"]
        );
        assert_eq!(
            parse_layer_specs("/local/base.obd, http://127.0.0.1:8080/delta.obd"),
            vec!["/local/base.obd", "http://127.0.0.1:8080/delta.obd"]
        );
        assert_eq!(
            parse_layer_specs("s3://bucket/base.obd\nhttps://cdn.example.com/top.obd\n"),
            vec!["s3://bucket/base.obd", "https://cdn.example.com/top.obd"]
        );
    }

    #[test]
    fn ffi_open_read_write_discard_trim_and_validation() {
        let tmp = tempfile::tempdir().unwrap();
        let raw_path = tmp.path().join("disk.raw");
        let l0 = tmp.path().join("base.obd");
        let l1 = tmp.path().join("delta.obd");
        let upper_dir = tmp.path().join("upper");

        let mut raw = vec![0u8; 1024 * 1024];
        raw[..4096].fill(0x42);
        std::fs::write(&raw_path, &raw).unwrap();
        nai_storage::import_raw_to_layer(&raw_path, &l0, "zstd").unwrap();
        {
            let d = OverlayBdBackend::create_and_open(
                &tmp.path().join("u0"),
                std::slice::from_ref(&l0),
                1024 * 1024,
                512,
                "zstd",
                None,
            )
            .unwrap();
            d.write_at(8192, &[0x77; 4096]).unwrap();
            d.flush().unwrap();
            d.export_snapshot_layer(&l1).unwrap();
        }

        let layers_c = CString::new(format!("{}:  {}", l0.display(), l1.display())).unwrap();
        let upper_c = CString::new(upper_dir.to_str().unwrap()).unwrap();

        unsafe {
            assert!(nai_storage_open(ptr::null()).is_null());
            assert!(!nai_storage_last_error().is_null());

            let bad_utf8: [u8; 3] = [0xFF, 0xFE, 0x00];
            let bad_cfg = NaiStorageConfig {
                layers: bad_utf8.as_ptr().cast(),
                upper_dir: ptr::null(),
                cache_dir: ptr::null(),
                virtual_size: 0,
                read_only: 1,
            };
            assert!(nai_storage_open(&bad_cfg).is_null());
            let err_msg = CStr::from_ptr(nai_storage_last_error()).to_string_lossy();
            assert!(err_msg.contains("UTF-8"), "unexpected error: {err_msg}");

            let cfg = NaiStorageConfig {
                layers: layers_c.as_ptr(),
                upper_dir: upper_c.as_ptr(),
                cache_dir: ptr::null(),
                virtual_size: 0,
                read_only: 0,
            };
            let h = nai_storage_open(&cfg);
            assert!(!h.is_null());
            assert_eq!(nai_storage_capacity_bytes(h), 1024 * 1024);

            let mut dummy = 0u8;
            assert_eq!(
                nai_storage_read(h, 0, &mut dummy, (isize::MAX as usize) + 1),
                -1
            );

            let mut buf = vec![0u8; 4096];
            assert_eq!(nai_storage_read(h, 0, buf.as_mut_ptr(), buf.len()), 0);
            assert!(buf.iter().all(|&b| b == 0x42));
            assert_eq!(nai_storage_read(h, 8192, buf.as_mut_ptr(), buf.len()), 0);
            assert!(buf.iter().all(|&b| b == 0x77));

            let wr = [0x99u8; 4096];
            assert_eq!(nai_storage_write(h, 4096, wr.as_ptr(), wr.len()), 0);
            assert_eq!(nai_storage_read(h, 4096, buf.as_mut_ptr(), buf.len()), 0);
            assert!(buf.iter().all(|&b| b == 0x99));

            assert_eq!(nai_storage_discard(h, 4096, 4096), 0);
            assert_eq!(nai_storage_flush(h), 0);
            nai_storage_close(h);
        }
    }

    #[test]
    fn ffi_open_ex_prefix_abi_local_fallback_and_error_preservation() {
        #[repr(C)]
        struct LegacyConfigExV1 {
            struct_size: usize,
            base: NaiStorageConfig,
            storaged_sock: *const c_char,
            require_daemon: c_int,
        }

        let tmp = tempfile::tempdir().unwrap();
        let raw_path = tmp.path().join("disk.raw");
        // Filename with a comma to also exercise explicit layer_specs without delimiter splitting.
        let l0 = tmp.path().join("base,v1.obd");
        let mut raw = vec![0u8; 1024 * 1024];
        raw[..4096].fill(0x61);
        std::fs::write(&raw_path, &raw).unwrap();
        nai_storage::import_raw_to_layer(&raw_path, &l0, "zstd").unwrap();

        let missing_sock_c =
            CString::new(tmp.path().join("missing.sock").to_str().unwrap()).unwrap();
        let upper_c = CString::new(tmp.path().join("upper-v1").to_str().unwrap()).unwrap();
        let l0_c = CString::new(l0.to_str().unwrap()).unwrap();
        let remote_c = CString::new("http://127.0.0.1:1/missing.obd").unwrap();

        unsafe {
            // 1. Legacy v1 prefix struct (smaller than full NaiStorageConfigEx) with unreachable
            //    storaged_sock, require_daemon=0, cache_dir=NULL -> falls back to local open cleanly.
            let plain_path = tmp.path().join("plain.obd");
            std::fs::copy(&l0, &plain_path).unwrap();
            let plain_c = CString::new(plain_path.to_str().unwrap()).unwrap();
            let legacy = LegacyConfigExV1 {
                struct_size: size_of::<LegacyConfigExV1>(),
                base: NaiStorageConfig {
                    layers: plain_c.as_ptr(),
                    upper_dir: upper_c.as_ptr(),
                    cache_dir: ptr::null(),
                    virtual_size: 1024 * 1024,
                    read_only: 0,
                },
                storaged_sock: missing_sock_c.as_ptr(),
                require_daemon: 0,
            };
            let h = nai_storage_open_ex((&legacy as *const LegacyConfigExV1).cast());
            assert!(
                !h.is_null(),
                "legacy prefix local fallback failed: {:?}",
                CStr::from_ptr(nai_storage_last_error())
            );
            let mut buf = vec![0u8; 4096];
            assert_eq!(nai_storage_read(h, 0, buf.as_mut_ptr(), buf.len()), 0);
            assert!(buf.iter().all(|&b| b == 0x61));
            nai_storage_close(h);

            // 2. Remote layer + unreachable storaged_sock + require_daemon=0 + cache_dir=NULL
            //    must preserve the underlying daemon error in nai_storage_last_error().
            let ex_remote = NaiStorageConfigEx {
                struct_size: size_of::<NaiStorageConfigEx>(),
                base: NaiStorageConfig {
                    layers: remote_c.as_ptr(),
                    upper_dir: ptr::null(),
                    cache_dir: ptr::null(),
                    virtual_size: 0,
                    read_only: 1,
                },
                storaged_sock: missing_sock_c.as_ptr(),
                require_daemon: 0,
                layer_specs: ptr::null(),
                layer_count: 0,
                device_key: ptr::null(),
            };
            assert!(nai_storage_open_ex(&ex_remote).is_null());
            let err = CStr::from_ptr(nai_storage_last_error())
                .to_string_lossy()
                .into_owned();
            assert!(
                err.contains("cache_dir") && err.contains("unavailable ("),
                "expected preserved daemon error, got: {err}"
            );

            // 3. Explicit layer_specs handles filenames containing commas without splitting.
            let specs_arr = [l0_c.as_ptr()];
            let ex_comma = NaiStorageConfigEx {
                struct_size: size_of::<NaiStorageConfigEx>(),
                base: NaiStorageConfig {
                    layers: ptr::null(),
                    upper_dir: ptr::null(),
                    cache_dir: ptr::null(),
                    virtual_size: 0,
                    read_only: 1,
                },
                storaged_sock: ptr::null(),
                require_daemon: 0,
                layer_specs: specs_arr.as_ptr(),
                layer_count: specs_arr.len(),
                device_key: ptr::null(),
            };
            let hc = nai_storage_open_ex(&ex_comma);
            assert!(
                !hc.is_null(),
                "explicit layer_specs with comma failed: {:?}",
                CStr::from_ptr(nai_storage_last_error())
            );
            assert_eq!(nai_storage_read(hc, 0, buf.as_mut_ptr(), buf.len()), 0);
            assert!(buf.iter().all(|&b| b == 0x61));
            nai_storage_close(hc);
        }
    }

    #[test]
    fn ffi_open_oci_read_only() {
        let tmp = tempfile::tempdir().unwrap();
        let raw_path = tmp.path().join("disk.raw");
        let layer_path = tmp.path().join("base.obd");
        let mut raw = vec![0u8; 1024 * 1024];
        raw[..4096].fill(0x3C);
        std::fs::write(&raw_path, &raw).unwrap();
        nai_storage::import_raw_to_layer(&raw_path, &layer_path, "zstd").unwrap();
        let blob = std::fs::read(&layer_path).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let blob = blob.clone();
                thread::spawn(move || {
                    let mut s = stream;
                    let mut b = [0u8; 2048];
                    let Ok(n) = s.read(&mut b) else { return };
                    let req = String::from_utf8_lossy(&b[..n]);
                    let mut first = req.lines().next().unwrap_or("").split_whitespace();
                    let method = first.next().unwrap_or("");
                    let path = first.next().unwrap_or("");
                    if path.starts_with("/v2/org/ro/manifests/") {
                        let body = format!(
                            r#"{{"layers":[{{"mediaType":"application/vnd.nai.overlaybd.layer.v1+zstd","digest":"sha256:abcd1234","size":{}}}]}}"#,
                            blob.len()
                        );
                        let _ = write!(
                            s,
                            "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.oci.image.manifest.v1+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                    } else if path.starts_with("/v2/org/ro/blobs/") {
                        let _ = write!(
                            s,
                            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port}/blob\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                    } else if path == "/blob" {
                        if method == "HEAD" {
                            let _ = write!(
                                s,
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n",
                                blob.len()
                            );
                            return;
                        }
                        let rng = req
                            .lines()
                            .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                            .unwrap();
                        let (_, se) = rng.split_once("bytes=").unwrap();
                        let (st, en) = se.trim().split_once('-').unwrap();
                        let st: usize = st.parse().unwrap();
                        let en: usize = en.parse::<usize>().unwrap().min(blob.len() - 1);
                        let slice = &blob[st..=en];
                        let _ = write!(
                            s,
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            st,
                            st + slice.len() - 1,
                            blob.len(),
                            slice.len()
                        );
                        let _ = s.write_all(slice);
                    }
                });
            }
        });

        let uri_c = CString::new(format!("oci+http://127.0.0.1:{port}/org/ro:v1")).unwrap();
        let cache_c = CString::new(tmp.path().join("cache").to_str().unwrap()).unwrap();

        unsafe {
            let cfg = NaiStorageConfig {
                layers: uri_c.as_ptr(),
                upper_dir: ptr::null(),
                cache_dir: cache_c.as_ptr(),
                virtual_size: 0,
                read_only: 1,
            };
            let h = nai_storage_open(&cfg);
            assert!(!h.is_null());
            assert_eq!(nai_storage_capacity_bytes(h), 1024 * 1024);

            let mut buf = vec![0u8; 4096];
            assert_eq!(nai_storage_read(h, 0, buf.as_mut_ptr(), buf.len()), 0);
            assert!(buf.iter().all(|&x| x == 0x3C));

            assert_eq!(nai_storage_write(h, 0, buf.as_ptr(), buf.len()), -1);
            assert!(!nai_storage_last_error().is_null());

            assert_eq!(nai_storage_flush(h), 0);
            nai_storage_close(h);
        }
    }

    #[test]
    fn ffi_open_multilayer_mixed_local_and_http_remote() {
        let tmp = tempfile::tempdir().unwrap();
        let raw_path = tmp.path().join("disk.raw");
        let l0 = tmp.path().join("base.obd");
        let l1 = tmp.path().join("delta.obd");

        let mut raw = vec![0u8; 1024 * 1024];
        raw[..4096].fill(0x21);
        std::fs::write(&raw_path, &raw).unwrap();
        nai_storage::import_raw_to_layer(&raw_path, &l0, "zstd").unwrap();
        {
            let d = OverlayBdBackend::create_and_open(
                &tmp.path().join("u0"),
                std::slice::from_ref(&l0),
                1024 * 1024,
                512,
                "zstd",
                None,
            )
            .unwrap();
            d.write_at(16384, &[0x5A; 4096]).unwrap();
            d.flush().unwrap();
            d.export_snapshot_layer(&l1).unwrap();
        }

        let mut files = HashMap::new();
        files.insert("/delta.obd".to_string(), std::fs::read(&l1).unwrap());
        let base_url = spawn_range_http_server(files);

        let layers_c = CString::new(format!("{}, {base_url}/delta.obd", l0.display())).unwrap();
        let upper_c = CString::new(tmp.path().join("upper").to_str().unwrap()).unwrap();
        let cache_c = CString::new(tmp.path().join("cache").to_str().unwrap()).unwrap();

        unsafe {
            let cfg = NaiStorageConfig {
                layers: layers_c.as_ptr(),
                upper_dir: upper_c.as_ptr(),
                cache_dir: cache_c.as_ptr(),
                virtual_size: 0,
                read_only: 0,
            };
            let h = nai_storage_open(&cfg);
            assert!(
                !h.is_null(),
                "open failed: {:?}",
                CStr::from_ptr(nai_storage_last_error())
            );
            assert_eq!(nai_storage_capacity_bytes(h), 1024 * 1024);

            let mut buf = vec![0u8; 4096];
            assert_eq!(nai_storage_read(h, 0, buf.as_mut_ptr(), buf.len()), 0);
            assert!(buf.iter().all(|&b| b == 0x21));
            assert_eq!(nai_storage_read(h, 16384, buf.as_mut_ptr(), buf.len()), 0);
            assert!(buf.iter().all(|&b| b == 0x5A));

            let wr = [0xC3u8; 4096];
            assert_eq!(nai_storage_write(h, 32768, wr.as_ptr(), wr.len()), 0);
            assert_eq!(nai_storage_read(h, 32768, buf.as_mut_ptr(), buf.len()), 0);
            assert!(buf.iter().all(|&b| b == 0xC3));
            assert_eq!(nai_storage_flush(h), 0);
            nai_storage_close(h);
        }
    }

    #[test]
    fn ffi_open_ex_via_storaged_split_daemon_and_notify_vm_ready() {
        let tmp = tempfile::tempdir().unwrap();
        let raw_path = tmp.path().join("disk.raw");
        let l0 = tmp.path().join("base.obd");
        let l1 = tmp.path().join("delta.obd");

        let mut raw = vec![0u8; 1024 * 1024];
        raw[..4096].fill(0x11);
        std::fs::write(&raw_path, &raw).unwrap();
        nai_storage::import_raw_to_layer(&raw_path, &l0, "zstd").unwrap();
        {
            let d = OverlayBdBackend::create_and_open(
                &tmp.path().join("u0"),
                std::slice::from_ref(&l0),
                1024 * 1024,
                512,
                "zstd",
                None,
            )
            .unwrap();
            d.write_at(8192, &[0x22; 4096]).unwrap();
            d.flush().unwrap();
            d.export_snapshot_layer(&l1).unwrap();
        }

        let mut files = HashMap::new();
        files.insert("/base.obd".to_string(), std::fs::read(&l0).unwrap());
        files.insert("/delta.obd".to_string(), std::fs::read(&l1).unwrap());
        let base_url = spawn_range_http_server(files);

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let sock_path = tmp.path().join("storaged.sock");
        let pool_dir = tmp.path().join("pool");
        let _pool = rt.block_on(async {
            let cfg = SharedRemotePoolConfig::from_env(&pool_dir);
            let pool = SharedRemotePool::new(cfg).await.unwrap();
            let shm_dir = pool_dir.join("shm");
            std::fs::create_dir_all(&shm_dir).unwrap();
            let listener = UnixListener::bind(&sock_path).unwrap();
            let pool_srv = Arc::clone(&pool);
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let p = Arc::clone(&pool_srv);
                    let s = shm_dir.clone();
                    tokio::spawn(async move {
                        let _ = serve_storaged_connection(stream, p, s).await;
                    });
                }
            });
            pool
        });

        let l0_url = CString::new(format!("{base_url}/base.obd")).unwrap();
        let l1_url = CString::new(format!("{base_url}/delta.obd")).unwrap();
        let specs_arr = [l0_url.as_ptr(), l1_url.as_ptr()];
        let sock_c = CString::new(sock_path.to_str().unwrap()).unwrap();
        let upper1_c = CString::new(tmp.path().join("vm1-upper").to_str().unwrap()).unwrap();
        let upper2_c = CString::new(tmp.path().join("vm2-upper").to_str().unwrap()).unwrap();
        let dk1_c = CString::new("vm-ffi-01").unwrap();
        let dk2_c = CString::new("vm-ffi-02").unwrap();

        unsafe {
            // Struct size below minimum is rejected cleanly without UB.
            let bad_size: usize = 1;
            assert!(nai_storage_open_ex((&bad_size as *const usize).cast()).is_null());

            // Missing socket with require_daemon=1 fails cleanly.
            let missing_c =
                CString::new(tmp.path().join("nonexistent.sock").to_str().unwrap()).unwrap();
            let missing_ex = NaiStorageConfigEx {
                struct_size: size_of::<NaiStorageConfigEx>(),
                base: NaiStorageConfig {
                    layers: ptr::null(),
                    upper_dir: upper1_c.as_ptr(),
                    cache_dir: ptr::null(),
                    virtual_size: 0,
                    read_only: 0,
                },
                storaged_sock: missing_c.as_ptr(),
                require_daemon: 1,
                layer_specs: specs_arr.as_ptr(),
                layer_count: specs_arr.len(),
                device_key: dk1_c.as_ptr(),
            };
            assert!(nai_storage_open_ex(&missing_ex).is_null());

            // Open two VMs sharing the same nai-storaged lower stack with explicit layer_specs & device_key.
            let ex1 = NaiStorageConfigEx {
                struct_size: size_of::<NaiStorageConfigEx>(),
                base: NaiStorageConfig {
                    layers: ptr::null(),
                    upper_dir: upper1_c.as_ptr(),
                    cache_dir: ptr::null(),
                    virtual_size: 0,
                    read_only: 0,
                },
                storaged_sock: sock_c.as_ptr(),
                require_daemon: 1,
                layer_specs: specs_arr.as_ptr(),
                layer_count: specs_arr.len(),
                device_key: dk1_c.as_ptr(),
            };
            let ex2 = NaiStorageConfigEx {
                struct_size: size_of::<NaiStorageConfigEx>(),
                base: NaiStorageConfig {
                    layers: ptr::null(),
                    upper_dir: upper2_c.as_ptr(),
                    cache_dir: ptr::null(),
                    virtual_size: 0,
                    read_only: 0,
                },
                storaged_sock: sock_c.as_ptr(),
                require_daemon: 1,
                layer_specs: specs_arr.as_ptr(),
                layer_count: specs_arr.len(),
                device_key: dk2_c.as_ptr(),
            };

            let h1 = nai_storage_open_ex(&ex1);
            assert!(
                !h1.is_null(),
                "vm1 open_ex failed: {:?}",
                CStr::from_ptr(nai_storage_last_error())
            );
            let h2 = nai_storage_open_ex(&ex2);
            assert!(
                !h2.is_null(),
                "vm2 open_ex failed: {:?}",
                CStr::from_ptr(nai_storage_last_error())
            );

            // Notify storaged that vm-ffi-01 finished booting.
            assert_eq!(
                nai_storage_notify_vm_ready(sock_c.as_ptr(), dk1_c.as_ptr()),
                0
            );

            let mut buf = vec![0u8; 4096];
            assert_eq!(nai_storage_read(h1, 0, buf.as_mut_ptr(), buf.len()), 0);
            assert!(buf.iter().all(|&b| b == 0x11));
            assert_eq!(nai_storage_read(h2, 8192, buf.as_mut_ptr(), buf.len()), 0);
            assert!(buf.iter().all(|&b| b == 0x22));

            let wr1 = [0xAAu8; 4096];
            assert_eq!(nai_storage_write(h1, 0, wr1.as_ptr(), wr1.len()), 0);
            assert_eq!(nai_storage_read(h1, 0, buf.as_mut_ptr(), buf.len()), 0);
            assert!(buf.iter().all(|&b| b == 0xAA));
            assert_eq!(nai_storage_read(h2, 0, buf.as_mut_ptr(), buf.len()), 0);
            assert!(buf.iter().all(|&b| b == 0x11));

            assert_eq!(nai_storage_flush(h1), 0);
            assert_eq!(nai_storage_flush(h2), 0);
            nai_storage_close(h1);
            nai_storage_close(h2);
        }
    }
}
