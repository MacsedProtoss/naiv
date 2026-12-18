//! Minimal C FFI bindings for `nai-storage` (`OverlayBdBackend`).

use nai_storage::{is_oci_uri, BlockBackend, LazyOciConfig, OverlayBdBackend};
use std::any::Any;
use std::cell::RefCell;
use std::ffi::{c_char, c_int, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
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
pub struct NaiStorageConfig {
    pub layers: *const c_char,
    pub upper_dir: *const c_char,
    pub cache_dir: *const c_char,
    pub virtual_size: u64,
    pub read_only: c_int,
}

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
        let c = &*cfg;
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
        let upper_opt = match opt_cstr(c.upper_dir, "upper_dir") {
            Ok(v) => v.map(Path::new),
            Err(e) => {
                set_error(e);
                return std::ptr::null_mut();
            }
        };
        let cache_opt = match opt_cstr(c.cache_dir, "cache_dir") {
            Ok(v) => v,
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

        let res = if is_oci_uri(layers_raw) {
            let Some(cache_dir) = cache_opt else {
                set_error("NaiStorageConfig.cache_dir is required for oci:// layers");
                return std::ptr::null_mut();
            };
            OverlayBdBackend::open_oci(
                LazyOciConfig::new(layers_raw, cache_dir),
                upper_opt,
                read_only,
                512,
                rt,
            )
        } else {
            let lowers: Vec<PathBuf> = layers_raw
                .split(':')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .collect();
            if lowers.is_empty() {
                set_error("no lower layers specified");
                return std::ptr::null_mut();
            }
            if read_only {
                OverlayBdBackend::open_read_only(&lowers, 512, rt)
            } else {
                let Some(udir) = upper_opt else {
                    set_error("writable mode requires upper_dir");
                    return std::ptr::null_mut();
                };
                let vsize = if c.virtual_size > 0 {
                    c.virtual_size
                } else {
                    match OverlayBdBackend::probe_layer_virtual_size(&lowers[0]) {
                        Ok(sz) => sz,
                        Err(e) => {
                            set_error(format!("probe_layer_virtual_size failed: {e:#}"));
                            return std::ptr::null_mut();
                        }
                    }
                };
                OverlayBdBackend::create_and_open(udir, &lowers, vsize, 512, "zstd", rt)
            }
        };

        match res {
            Ok(backend) => Box::into_raw(Box::new(NaiStorageHandle { backend })),
            Err(e) => {
                set_error(format!("nai_storage_open failed: {e:#}"));
                std::ptr::null_mut()
            }
        }
    })) {
        Ok(ptr) => ptr,
        Err(p) => {
            set_panic_error(p);
            std::ptr::null_mut()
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
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::ptr;
    use std::thread;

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

        // Test whitespace trimming around ':' in multi-layer strings.
        let layers_c = CString::new(format!("{}:  {}", l0.display(), l1.display())).unwrap();
        let upper_c = CString::new(upper_dir.to_str().unwrap()).unwrap();

        unsafe {
            assert!(nai_storage_open(ptr::null()).is_null());
            assert!(!nai_storage_last_error().is_null());

            // Invalid UTF-8 C string produces an explicit UTF-8 error.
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

            // Reject len > isize::MAX before slice::from_raw_parts.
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
                            "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.oci.image.manifest.v1+json\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        );
                    } else if path.starts_with("/v2/org/ro/blobs/") {
                        let _ = write!(
                            s,
                            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port}/blob\r\nContent-Length: 0\r\n\r\n"
                        );
                    } else if path == "/blob" {
                        if method == "HEAD" {
                            let _ = write!(
                                s,
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\n\r\n",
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
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\n\r\n",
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

            // Write to read_only handle fails cleanly with last_error populated.
            assert_eq!(nai_storage_write(h, 0, buf.as_ptr(), buf.len()), -1);
            assert!(!nai_storage_last_error().is_null());

            assert_eq!(nai_storage_flush(h), 0);
            nai_storage_close(h);
        }
    }
}
