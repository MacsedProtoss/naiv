//! Minimal fixed-newstyle (`NBD_OPT_GO`) Unix-domain-socket NBD server (`CAN_MULTI_CONN`).
//!
//! Zero coupling to OverlayBD or NAI control-plane types: callers implement [`NbdBackend`] and
//! bind a single-export UDS via [`NbdServer::bind`].

use anyhow::{bail, ensure, Context, Result};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, Mutex as TokioMutex, Notify, OwnedSemaphorePermit, Semaphore};

const NBD_MAGIC: u64 = 0x4e42_444d_4147_4943; // "NBDMAGIC"
const NBD_OPTS_MAGIC: u64 = 0x4948_4156_454f_5054; // "IHAVEOPT"
const NBD_REP_MAGIC: u64 = 0x0003_e889_0455_65a9;
const NBD_REQUEST_MAGIC: u32 = 0x2560_9513;
const NBD_REPLY_MAGIC: u32 = 0x6744_6698;

const NBD_FLAG_FIXED_NEWSTYLE: u16 = 1 << 0;
const NBD_FLAG_NO_ZEROES: u16 = 1 << 1;

const NBD_OPT_ABORT: u32 = 2;
const NBD_OPT_INFO: u32 = 6;
const NBD_OPT_GO: u32 = 7;

const NBD_REP_ACK: u32 = 1;
const NBD_REP_INFO: u32 = 3;
const NBD_REP_ERR_UNSUP: u32 = (1 << 31) | 1;
const NBD_REP_ERR_INVALID: u32 = (1 << 31) | 3;
const NBD_REP_ERR_UNKNOWN: u32 = (1 << 31) | 6;

const NBD_INFO_EXPORT: u16 = 0;
const NBD_INFO_BLOCK_SIZE: u16 = 3;

const NBD_FLAG_HAS_FLAGS: u16 = 1 << 0;
const NBD_FLAG_READ_ONLY: u16 = 1 << 1;
const NBD_FLAG_SEND_FLUSH: u16 = 1 << 2;
const NBD_FLAG_SEND_FUA: u16 = 1 << 3;
const NBD_FLAG_SEND_TRIM: u16 = 1 << 5;
const NBD_FLAG_SEND_WRITE_ZEROES: u16 = 1 << 6;
const NBD_FLAG_CAN_MULTI_CONN: u16 = 1 << 8;

const NBD_CMD_READ: u16 = 0;
const NBD_CMD_WRITE: u16 = 1;
const NBD_CMD_DISC: u16 = 2;
const NBD_CMD_FLUSH: u16 = 3;
const NBD_CMD_TRIM: u16 = 4;
const NBD_CMD_WRITE_ZEROES: u16 = 6;

const NBD_CMD_FLAG_FUA: u16 = 1 << 0;

const NBD_EPERM: u32 = 1;
const NBD_EIO: u32 = 5;
const NBD_EINVAL: u32 = 22;
const NBD_ENOTSUP: u32 = 95;

const NBD_MIN_BLOCK: u32 = 512;
const NBD_PREF_BLOCK: u32 = 4096;
const NBD_MAX_BLOCK: u32 = 4 * 1024 * 1024;
const NBD_SOCKBUF_BYTES: libc::c_int = 4 * 1024 * 1024;
const MAX_OPT_LEN: usize = 16 * 1024;
const MAX_INFLIGHT: usize = 128;

/// Pluggable synchronous block device trait served over NBD (`spawn_blocking` per I/O).
pub trait NbdBackend: Send + Sync + 'static {
    fn capacity_bytes(&self) -> u64;
    fn is_read_only(&self) -> bool {
        false
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()>;
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<()>;
    fn flush(&self) -> Result<()>;
    fn discard(&self, offset: u64, len: usize) -> Result<()>;
    fn write_zeroes(&self, offset: u64, len: usize) -> Result<()> {
        const CHUNK: usize = 1024 * 1024;
        let zeros = vec![0u8; len.min(CHUNK)];
        let mut rem = len;
        let mut off = offset;
        while rem > 0 {
            let n = rem.min(zeros.len());
            self.write_at(off, &zeros[..n])?;
            off += n as u64;
            rem -= n;
        }
        Ok(())
    }
}

struct ExportState {
    export_name: String,
    backend: Arc<dyn NbdBackend>,
    inflight: Arc<Semaphore>,
    closing: AtomicBool,
    in_flight: AtomicUsize,
    drained: Notify,
    close_lock: TokioMutex<()>,
}

struct IoGuard {
    state: Arc<ExportState>,
}

impl Drop for IoGuard {
    fn drop(&mut self) {
        if self.state.in_flight.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.state.drained.notify_waiters();
        }
    }
}

impl ExportState {
    fn begin_io(self: &Arc<Self>) -> Option<IoGuard> {
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        if self.closing.load(Ordering::SeqCst) {
            if self.in_flight.fetch_sub(1, Ordering::SeqCst) == 1 {
                self.drained.notify_waiters();
            }
            return None;
        }
        Some(IoGuard {
            state: Arc::clone(self),
        })
    }

    async fn drain(&self) {
        self.closing.store(true, Ordering::SeqCst);
        loop {
            let notified = self.drained.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.in_flight.load(Ordering::SeqCst) == 0 {
                break;
            }
            notified.await;
        }
    }
}

/// Single-export `nbd+unix://` server bound to a local `0600` Unix domain socket.
pub struct NbdServer {
    socket_path: PathBuf,
    nbd_url: String,
    state: Arc<ExportState>,
    accept_task: tokio::task::JoinHandle<()>,
}

impl NbdServer {
    /// Bind an `0600` Unix domain socket at `socket_path` and start serving `export_name`.
    pub fn bind(
        socket_path: &Path,
        export_name: impl Into<String>,
        backend: Arc<dyn NbdBackend>,
    ) -> Result<Self> {
        let export_name = export_name.into();
        ensure!(!export_name.is_empty(), "NBD export_name must not be empty");
        ensure!(
            export_name.len() <= 512,
            "NBD export_name exceeds 512-byte limit: {}",
            export_name.len()
        );

        let listener = bind_nbd_unix_listener(socket_path)?;
        let socket_path = socket_path.to_path_buf();
        let nbd_url = format!(
            "nbd+unix:///{}?socket={}",
            url_encode_component(&export_name),
            url_encode_query_value(&socket_path.to_string_lossy())
        );
        let state = Arc::new(ExportState {
            export_name,
            backend,
            inflight: Arc::new(Semaphore::new(MAX_INFLIGHT)),
            closing: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
            drained: Notify::new(),
            close_lock: TokioMutex::new(()),
        });
        let st_bg = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let st = Arc::clone(&st_bg);
                tokio::spawn(async move {
                    if let Err(err) = serve_nbd_connection(stream, st).await {
                        tracing::debug!(error = %err, "NBD client connection ended");
                    }
                });
            }
        });

        Ok(Self {
            socket_path,
            nbd_url,
            state,
            accept_task,
        })
    }

    pub fn nbd_url(&self) -> &str {
        &self.nbd_url
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Reject new I/O, drain all in-flight operations across open connections, flush the backend,
    /// and stop accepting new connections.
    pub async fn close(&self) -> Result<()> {
        let _guard = self.state.close_lock.lock().await;
        self.accept_task.abort();
        self.state.drain().await;
        let be = Arc::clone(&self.state.backend);
        tokio::task::spawn_blocking(move || be.flush())
            .await
            .context("join NBD flush task")?
            .context("flush NBD backend on close")?;
        let _ = std::fs::remove_file(&self.socket_path);
        Ok(())
    }

    pub fn close_clean(&self, rt: &tokio::runtime::Handle) {
        let _ = rt.block_on(self.close());
    }
}

impl Drop for NbdServer {
    fn drop(&mut self) {
        self.state.closing.store(true, Ordering::SeqCst);
        self.accept_task.abort();
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

fn bind_nbd_unix_listener(socket_path: &Path) -> Result<UnixListener> {
    ensure!(
        socket_path.as_os_str().len() < 100,
        "NBD Unix socket path exceeds sun_path limit (100 bytes): `{}`",
        socket_path.display()
    );
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create NBD socket parent `{}`", parent.display()))?;
    }
    let _ = std::fs::remove_file(socket_path);
    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("bind NBD Unix socket `{}`", socket_path.display()))?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("chmod 0600 NBD socket `{}`", socket_path.display()))?;
    Ok(listener)
}

struct NbdReplyPacket {
    header: [u8; 16],
    payload: Option<Vec<u8>>,
    _permit: OwnedSemaphorePermit,
}

fn tune_unix_socket_buffers(stream: &UnixStream) {
    let fd = stream.as_raw_fd();
    unsafe {
        let one: libc::c_int = 1;
        #[cfg(target_os = "macos")]
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_NOSIGPIPE,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        #[cfg(not(target_os = "macos"))]
        let _ = one;

        for opt in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
            let mut sz = NBD_SOCKBUF_BYTES;
            while sz >= 256 * 1024 {
                if libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    opt,
                    &sz as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                ) == 0
                {
                    break;
                }
                sz /= 2;
            }
        }
    }
}

async fn write_opt_reply(
    stream: &mut UnixStream,
    opt: u32,
    reply_type: u32,
    data: &[u8],
) -> Result<()> {
    let mut buf = Vec::with_capacity(20 + data.len());
    buf.extend_from_slice(&NBD_REP_MAGIC.to_be_bytes());
    buf.extend_from_slice(&opt.to_be_bytes());
    buf.extend_from_slice(&reply_type.to_be_bytes());
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
    stream.write_all(&buf).await?;
    Ok(())
}

async fn serve_nbd_connection(mut stream: UnixStream, state: Arc<ExportState>) -> Result<()> {
    tune_unix_socket_buffers(&stream);

    // 1. 18-byte Fixed-Newstyle greeting.
    let mut greeting = [0u8; 18];
    greeting[0..8].copy_from_slice(&NBD_MAGIC.to_be_bytes());
    greeting[8..16].copy_from_slice(&NBD_OPTS_MAGIC.to_be_bytes());
    let sflags = NBD_FLAG_FIXED_NEWSTYLE | NBD_FLAG_NO_ZEROES;
    greeting[16..18].copy_from_slice(&sflags.to_be_bytes());
    stream.write_all(&greeting).await?;

    let mut cflags_buf = [0u8; 4];
    stream.read_exact(&mut cflags_buf).await?;
    let cflags = u32::from_be_bytes(cflags_buf);
    if (cflags & u32::from(NBD_FLAG_FIXED_NEWSTYLE)) == 0 {
        bail!("NBD client did not negotiate NBD_FLAG_FIXED_NEWSTYLE ({cflags:#x})");
    }

    // 2. Option haggling until NBD_OPT_GO succeeds.
    loop {
        let mut opt_hdr = [0u8; 16];
        if let Err(err) = stream.read_exact(&mut opt_hdr).await {
            if err.kind() == std::io::ErrorKind::UnexpectedEof {
                return Ok(());
            }
            return Err(err.into());
        }
        let magic = u64::from_be_bytes(opt_hdr[0..8].try_into().unwrap());
        ensure!(
            magic == NBD_OPTS_MAGIC,
            "invalid NBD option magic {magic:#x}"
        );
        let opt = u32::from_be_bytes(opt_hdr[8..12].try_into().unwrap());
        let opt_len = u32::from_be_bytes(opt_hdr[12..16].try_into().unwrap()) as usize;
        ensure!(
            opt_len <= MAX_OPT_LEN,
            "NBD option payload too large: {opt_len}"
        );
        let mut opt_data = vec![0u8; opt_len];
        if opt_len > 0 {
            stream.read_exact(&mut opt_data).await?;
        }

        match opt {
            NBD_OPT_ABORT => {
                let _ = write_opt_reply(&mut stream, opt, NBD_REP_ACK, &[]).await;
                return Ok(());
            }
            NBD_OPT_INFO | NBD_OPT_GO => {
                if opt_data.len() < 6 {
                    write_opt_reply(&mut stream, opt, NBD_REP_ERR_INVALID, b"short NBD_OPT_GO")
                        .await?;
                    continue;
                }
                let name_len = u32::from_be_bytes(opt_data[0..4].try_into().unwrap()) as usize;
                if 4 + name_len + 2 > opt_data.len() {
                    write_opt_reply(
                        &mut stream,
                        opt,
                        NBD_REP_ERR_INVALID,
                        b"bad export name len",
                    )
                    .await?;
                    continue;
                }
                let Ok(export_name) = std::str::from_utf8(&opt_data[4..4 + name_len]) else {
                    write_opt_reply(
                        &mut stream,
                        opt,
                        NBD_REP_ERR_INVALID,
                        b"non-utf8 export name",
                    )
                    .await?;
                    continue;
                };
                let nr_infos =
                    u16::from_be_bytes(opt_data[4 + name_len..6 + name_len].try_into().unwrap())
                        as usize;
                if 6 + name_len + nr_infos * 2 != opt_data.len() {
                    write_opt_reply(&mut stream, opt, NBD_REP_ERR_INVALID, b"bad info list len")
                        .await?;
                    continue;
                }

                if export_name != state.export_name || state.closing.load(Ordering::SeqCst) {
                    write_opt_reply(&mut stream, opt, NBD_REP_ERR_UNKNOWN, b"unknown NBD export")
                        .await?;
                    continue;
                }

                let size = state.backend.capacity_bytes();
                let mut eflags = NBD_FLAG_HAS_FLAGS | NBD_FLAG_CAN_MULTI_CONN;
                if state.backend.is_read_only() {
                    eflags |= NBD_FLAG_READ_ONLY;
                } else {
                    eflags |= NBD_FLAG_SEND_FLUSH
                        | NBD_FLAG_SEND_FUA
                        | NBD_FLAG_SEND_TRIM
                        | NBD_FLAG_SEND_WRITE_ZEROES;
                }

                let mut export_info = [0u8; 12];
                export_info[0..2].copy_from_slice(&NBD_INFO_EXPORT.to_be_bytes());
                export_info[2..10].copy_from_slice(&size.to_be_bytes());
                export_info[10..12].copy_from_slice(&eflags.to_be_bytes());
                write_opt_reply(&mut stream, opt, NBD_REP_INFO, &export_info).await?;

                let mut bs_info = [0u8; 14];
                bs_info[0..2].copy_from_slice(&NBD_INFO_BLOCK_SIZE.to_be_bytes());
                bs_info[2..6].copy_from_slice(&NBD_MIN_BLOCK.to_be_bytes());
                bs_info[6..10].copy_from_slice(&NBD_PREF_BLOCK.to_be_bytes());
                bs_info[10..14].copy_from_slice(&NBD_MAX_BLOCK.to_be_bytes());
                write_opt_reply(&mut stream, opt, NBD_REP_INFO, &bs_info).await?;

                write_opt_reply(&mut stream, opt, NBD_REP_ACK, &[]).await?;
                if opt == NBD_OPT_GO {
                    break;
                }
            }
            _ => {
                write_opt_reply(&mut stream, opt, NBD_REP_ERR_UNSUP, &[]).await?;
            }
        }
    }

    // 3. Pipelined transmission phase.
    let (rd, mut writer) = stream.into_split();
    let mut reader = tokio::io::BufReader::with_capacity(64 * 1024, rd);
    let (tx, mut rx) = mpsc::channel::<NbdReplyPacket>(MAX_INFLIGHT);

    let writer_task = tokio::spawn(async move {
        while let Some(pkt) = rx.recv().await {
            if let Some(payload) = pkt.payload {
                if writer.write_all(&pkt.header).await.is_err() {
                    break;
                }
                if writer.write_all(&payload).await.is_err() {
                    break;
                }
            } else if writer.write_all(&pkt.header).await.is_err() {
                break;
            }
        }
    });

    let cap = state.backend.capacity_bytes();
    let ro = state.backend.is_read_only();

    loop {
        let mut req_hdr = [0u8; 28];
        match reader.read_exact(&mut req_hdr).await {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(err) => {
                tracing::debug!(error = %err, "NBD transmission read error");
                break;
            }
        }

        let magic = u32::from_be_bytes(req_hdr[0..4].try_into().unwrap());
        if magic != NBD_REQUEST_MAGIC {
            tracing::warn!(magic = format!("{magic:#x}"), "malformed NBD request magic");
            break;
        }
        let cmd_flags = u16::from_be_bytes(req_hdr[4..6].try_into().unwrap());
        let cmd_type = u16::from_be_bytes(req_hdr[6..8].try_into().unwrap());
        let cookie = u64::from_be_bytes(req_hdr[8..16].try_into().unwrap());
        let offset = u64::from_be_bytes(req_hdr[16..24].try_into().unwrap());
        let length = u32::from_be_bytes(req_hdr[24..28].try_into().unwrap());

        if cmd_type == NBD_CMD_DISC {
            break;
        }
        if matches!(cmd_type, NBD_CMD_READ | NBD_CMD_WRITE) && length > NBD_MAX_BLOCK {
            break;
        }

        // Acquire export-wide backpressure permit BEFORE allocating/reading payload bytes.
        let Ok(permit) = Arc::clone(&state.inflight).acquire_owned().await else {
            break;
        };

        let write_buf = if cmd_type == NBD_CMD_WRITE {
            let mut buf = vec![0u8; length as usize];
            if length > 0 {
                reader.read_exact(&mut buf).await?;
            }
            Some(buf)
        } else {
            None
        };
        let state_c = Arc::clone(&state);
        let tx_c = tx.clone();
        let fua = (cmd_flags & NBD_CMD_FLAG_FUA) != 0;

        tokio::spawn(async move {
            let mut reply_payload: Option<Vec<u8>> = None;
            let err_code: u32 = match state_c.begin_io() {
                None => NBD_EIO,
                Some(_io_guard) => {
                    let be = Arc::clone(&state_c.backend);
                    match cmd_type {
                        NBD_CMD_READ => {
                            if offset
                                .checked_add(u64::from(length))
                                .is_none_or(|end| end > cap)
                            {
                                NBD_EINVAL
                            } else if length == 0 {
                                reply_payload = Some(Vec::new());
                                0
                            } else {
                                let len = length as usize;
                                match tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
                                    let mut buf = vec![0u8; len];
                                    be.read_at(offset, &mut buf)?;
                                    Ok(buf)
                                })
                                .await
                                {
                                    Ok(Ok(buf)) => {
                                        reply_payload = Some(buf);
                                        0
                                    }
                                    Ok(Err(err)) => {
                                        tracing::warn!(offset, length, error = %err, "NBD READ failed");
                                        NBD_EIO
                                    }
                                    Err(_) => NBD_EIO,
                                }
                            }
                        }
                        NBD_CMD_FLUSH => {
                            if ro {
                                0
                            } else {
                                match tokio::task::spawn_blocking(move || be.flush()).await {
                                    Ok(Ok(())) => 0,
                                    Ok(Err(err)) => {
                                        tracing::warn!(error = %err, "NBD FLUSH failed");
                                        NBD_EIO
                                    }
                                    Err(_) => NBD_EIO,
                                }
                            }
                        }
                        NBD_CMD_WRITE | NBD_CMD_TRIM | NBD_CMD_WRITE_ZEROES => {
                            let op_len = if cmd_type == NBD_CMD_WRITE {
                                write_buf.as_ref().map_or(0, Vec::len)
                            } else {
                                length as usize
                            };
                            if ro {
                                NBD_EPERM
                            } else if offset
                                .checked_add(op_len as u64)
                                .is_none_or(|end| end > cap)
                            {
                                NBD_EINVAL
                            } else if op_len == 0 {
                                0
                            } else {
                                match tokio::task::spawn_blocking(move || -> Result<()> {
                                    match cmd_type {
                                        NBD_CMD_WRITE => {
                                            be.write_at(offset, &write_buf.unwrap_or_default())?;
                                        }
                                        NBD_CMD_TRIM => be.discard(offset, op_len)?,
                                        _ => be.write_zeroes(offset, op_len)?,
                                    }
                                    if fua {
                                        be.flush()?;
                                    }
                                    Ok(())
                                })
                                .await
                                {
                                    Ok(Ok(())) => 0,
                                    Ok(Err(err)) => {
                                        tracing::warn!(
                                            cmd_type,
                                            offset,
                                            length = op_len,
                                            error = %err,
                                            "NBD mutating command failed"
                                        );
                                        NBD_EIO
                                    }
                                    Err(_) => NBD_EIO,
                                }
                            }
                        }
                        _ => NBD_ENOTSUP,
                    }
                }
            };

            let mut header = [0u8; 16];
            header[0..4].copy_from_slice(&NBD_REPLY_MAGIC.to_be_bytes());
            header[4..8].copy_from_slice(&err_code.to_be_bytes());
            header[8..16].copy_from_slice(&cookie.to_be_bytes());
            let _ = tx_c
                .send(NbdReplyPacket {
                    header,
                    payload: if err_code == 0 { reply_payload } else { None },
                    _permit: permit,
                })
                .await;
        });
    }

    drop(tx);
    let _ = writer_task.await;
    Ok(())
}

const NBD_COMPONENT_ENCODE_SET: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

const NBD_QUERY_PATH_ENCODE_SET: &percent_encoding::AsciiSet =
    &NBD_COMPONENT_ENCODE_SET.remove(b'/');

fn url_encode_component(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, NBD_COMPONENT_ENCODE_SET).to_string()
}

fn url_encode_query_value(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, NBD_QUERY_PATH_ENCODE_SET).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct MemBackend {
        data: Mutex<Vec<u8>>,
        flushes: AtomicUsize,
    }

    impl MemBackend {
        fn new(size: usize) -> Self {
            Self {
                data: Mutex::new(vec![0u8; size]),
                flushes: AtomicUsize::new(0),
            }
        }
    }

    impl NbdBackend for MemBackend {
        fn capacity_bytes(&self) -> u64 {
            self.data.lock().unwrap().len() as u64
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
            let d = self.data.lock().unwrap();
            let s = offset as usize;
            buf.copy_from_slice(&d[s..s + buf.len()]);
            Ok(())
        }

        fn write_at(&self, offset: u64, src: &[u8]) -> Result<()> {
            let mut d = self.data.lock().unwrap();
            let s = offset as usize;
            d[s..s + src.len()].copy_from_slice(src);
            Ok(())
        }

        fn flush(&self) -> Result<()> {
            self.flushes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn discard(&self, offset: u64, len: usize) -> Result<()> {
            self.write_zeroes(offset, len)
        }
    }

    async fn connect_client(sock: &Path, export: &str) -> (UnixStream, u64, u16) {
        let mut s = UnixStream::connect(sock).await.unwrap();
        let mut greet = [0u8; 18];
        s.read_exact(&mut greet).await.unwrap();
        assert_eq!(
            u64::from_be_bytes(greet[0..8].try_into().unwrap()),
            NBD_MAGIC
        );
        s.write_all(&u32::from(NBD_FLAG_FIXED_NEWSTYLE | NBD_FLAG_NO_ZEROES).to_be_bytes())
            .await
            .unwrap();

        let mut opt_data = Vec::new();
        opt_data.extend_from_slice(&(export.len() as u32).to_be_bytes());
        opt_data.extend_from_slice(export.as_bytes());
        opt_data.extend_from_slice(&0u16.to_be_bytes());

        let mut hdr = Vec::new();
        hdr.extend_from_slice(&NBD_OPTS_MAGIC.to_be_bytes());
        hdr.extend_from_slice(&NBD_OPT_GO.to_be_bytes());
        hdr.extend_from_slice(&(opt_data.len() as u32).to_be_bytes());
        hdr.extend_from_slice(&opt_data);
        s.write_all(&hdr).await.unwrap();

        let mut size = 0u64;
        let mut eflags = 0u16;
        loop {
            let mut rep = [0u8; 20];
            s.read_exact(&mut rep).await.unwrap();
            assert_eq!(
                u64::from_be_bytes(rep[0..8].try_into().unwrap()),
                NBD_REP_MAGIC
            );
            let rtype = u32::from_be_bytes(rep[12..16].try_into().unwrap());
            let rlen = u32::from_be_bytes(rep[16..20].try_into().unwrap()) as usize;
            let mut body = vec![0u8; rlen];
            if rlen > 0 {
                s.read_exact(&mut body).await.unwrap();
            }
            if rtype == NBD_REP_INFO
                && body.len() >= 2
                && u16::from_be_bytes([body[0], body[1]]) == NBD_INFO_EXPORT
            {
                size = u64::from_be_bytes(body[2..10].try_into().unwrap());
                eflags = u16::from_be_bytes(body[10..12].try_into().unwrap());
            } else if rtype == NBD_REP_ACK {
                break;
            } else {
                assert_eq!(
                    rtype & (1 << 31),
                    0,
                    "unexpected NBD option error {rtype:#x}"
                );
            }
        }
        (s, size, eflags)
    }

    async fn send_cmd(
        s: &mut UnixStream,
        cmd: u16,
        flags: u16,
        cookie: u64,
        off: u64,
        len: u32,
        payload: Option<&[u8]>,
    ) {
        let mut hdr = [0u8; 28];
        hdr[0..4].copy_from_slice(&NBD_REQUEST_MAGIC.to_be_bytes());
        hdr[4..6].copy_from_slice(&flags.to_be_bytes());
        hdr[6..8].copy_from_slice(&cmd.to_be_bytes());
        hdr[8..16].copy_from_slice(&cookie.to_be_bytes());
        hdr[16..24].copy_from_slice(&off.to_be_bytes());
        hdr[24..28].copy_from_slice(&len.to_be_bytes());
        s.write_all(&hdr).await.unwrap();
        if let Some(p) = payload {
            s.write_all(p).await.unwrap();
        }
    }

    async fn recv_reply(s: &mut UnixStream, read_len: usize) -> (u32, u64, Vec<u8>) {
        let mut hdr = [0u8; 16];
        s.read_exact(&mut hdr).await.unwrap();
        assert_eq!(
            u32::from_be_bytes(hdr[0..4].try_into().unwrap()),
            NBD_REPLY_MAGIC
        );
        let err = u32::from_be_bytes(hdr[4..8].try_into().unwrap());
        let cookie = u64::from_be_bytes(hdr[8..16].try_into().unwrap());
        let mut buf = Vec::new();
        if err == 0 && read_len > 0 {
            buf.resize(read_len, 0);
            s.read_exact(&mut buf).await.unwrap();
        }
        (err, cookie, buf)
    }

    #[tokio::test]
    async fn nbd_opt_go_rw_trim_fua_and_rejects_post_close_writes() {
        let tmp = tempfile::tempdir().unwrap();
        let mem = Arc::new(MemBackend::new(64 * 1024));
        let srv = NbdServer::bind(
            &tmp.path().join("disk.sock"),
            "vm-disk",
            Arc::clone(&mem) as Arc<dyn NbdBackend>,
        )
        .unwrap();
        assert!(srv.nbd_url().starts_with("nbd+unix:///vm-disk?socket="));

        let (mut c, sz, eflags) = connect_client(srv.socket_path(), "vm-disk").await;
        assert_eq!(sz, 64 * 1024);
        assert_ne!(eflags & NBD_FLAG_CAN_MULTI_CONN, 0);

        send_cmd(
            &mut c,
            NBD_CMD_WRITE,
            NBD_CMD_FLAG_FUA,
            1,
            4096,
            4,
            Some(b"ping"),
        )
        .await;
        let (err, cookie, _) = recv_reply(&mut c, 0).await;
        assert_eq!((err, cookie), (0, 1));
        assert_eq!(mem.flushes.load(Ordering::SeqCst), 1);

        send_cmd(&mut c, NBD_CMD_READ, 0, 2, 4096, 4, None).await;
        let (err, cookie, out) = recv_reply(&mut c, 4).await;
        assert_eq!((err, cookie, out.as_slice()), (0, 2, b"ping".as_slice()));

        send_cmd(&mut c, NBD_CMD_TRIM, 0, 3, 4096, 4, None).await;
        let (err, _, _) = recv_reply(&mut c, 0).await;
        assert_eq!(err, 0);

        // Closing while `c` remains open flushes and rejects subsequent writes on `c`.
        srv.close().await.unwrap();
        assert_eq!(mem.flushes.load(Ordering::SeqCst), 2);
        send_cmd(&mut c, NBD_CMD_WRITE, 0, 4, 4096, 4, Some(b"late")).await;
        let (err, _, _) = recv_reply(&mut c, 0).await;
        assert_eq!(err, NBD_EIO);
        assert_eq!(&mem.data.lock().unwrap()[4096..4100], &[0, 0, 0, 0]);
    }
}
