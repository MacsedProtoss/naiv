//! Phase 1 UDS + `SCM_RIGHTS` shared-memory slot protocol, client, and server connection loop
//! for `nai-storaged`.
//!
//! # Architecture
//! - **Handshake (once per `nai-vmm` connection)**:
//!   Client sends 16-byte `HELLO` (`magic`, `version`, `slot_count`, `slot_bytes`).
//!   Server creates an unlinked anonymous shared-memory file (`slot_count * slot_bytes`),
//!   `mmap`s it, and returns 16-byte `HELLO_OK` with `shm_fd` passed via `SCM_RIGHTS`.
//! - **Multiplexed frame stream (after handshake)**:
//!   16-byte little-endian header `[op: u8, flags: u8, reserved: u16, payload_len: u32, req_id: u64]`.
//!   - Control ops (`OpenStack`, `CloseStack`, `Stats`, `ListCached`, `Evict`, `Ping`) carry compact JSON.
//!   - Data-plane hot path (`OP_READ_REQ` = 20B payload, `OP_READ_RESP` = 8B payload) carries ZERO
//!     bulk data over the socket; decompressed block bytes are written directly into `shm[slot_id]`.

use crate::shared_pool::{CachedKeyInfo, SharedPoolStats, SharedRemotePool, SharedRoStack};
use ::overlaybd::{
    index_file::{open_files_ro_with_premerged_cache, LSMTReadOnlyFile, PremergedIndexCachePolicy},
    virtual_file::{BlockingRead, VirtualFile},
    zfile::{is_zfile, zfile_open_ro_vfile},
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot, Semaphore};

const HELLO_MAGIC: [u8; 4] = *b"NAIS";
const PROMOTE_FD_MAGIC: [u8; 4] = *b"NAIF";
const PROTO_VERSION: u16 = 1;
const HANDSHAKE_LEN: usize = 16;
const FRAME_HEADER_LEN: usize = 16;
const MAX_CONTROL_PAYLOAD: usize = 4 * 1024 * 1024;
const MAX_PROMOTE_FDS: usize = 64;
const MAX_PROMOTE_KEY_LEN: usize = 4096;
const MAX_PROMOTE_REPLY_LEN: usize = 16 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Default per-VM shared-memory slot count (concurrent in-flight reads per VM).
pub const DEFAULT_SHM_SLOT_COUNT: u16 = 16;
/// Default per-slot payload capacity (1 MiB -> 16 MiB total anonymous shm per VM).
pub const DEFAULT_SHM_SLOT_BYTES: u32 = 1024 * 1024;
const MAX_SHM_SLOT_COUNT: u16 = 64;
const MAX_SHM_SLOT_BYTES: u32 = 4 * 1024 * 1024;

// Frame opcodes
const OP_OPEN_STACK: u8 = 0x01;
const OP_OPEN_STACK_OK: u8 = 0x02;
const OP_CLOSE_STACK: u8 = 0x03;
const OP_OK: u8 = 0x04;
const OP_STATS: u8 = 0x05;
const OP_JSON_OK: u8 = 0x06;
const OP_LIST_CACHED: u8 = 0x07;
const OP_EVICT: u8 = 0x08;
const OP_PING: u8 = 0x09;
const OP_NOTIFY_VM_READY: u8 = 0x0A;
const OP_PROMOTE_LOCAL: u8 = 0x0B;
const OP_START_TRACE: u8 = 0x0C;
const OP_STOP_TRACE: u8 = 0x0D;
const OP_READ_REQ: u8 = 0x10;
const OP_READ_RESP: u8 = 0x11;
const OP_ERROR: u8 = 0xFF;

/// Interval between opportunistic Phase 2 local-promotion checks on an unpromoted stack.
const PROMOTE_PROBE_INTERVAL: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------------------
// Control JSON payloads
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OpenStackReq {
    layers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    block_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    startup_manifest: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StartTraceReq {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stack_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StopTraceReq {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stack_key: Option<String>,
    output_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenStackResp {
    pub stack_id: u32,
    pub virtual_size: u64,
    pub stack_key: String,
    pub reused: bool,
    #[serde(default)]
    pub local_ready: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CloseStackReq {
    stack_id: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EvictReq {
    target_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EvictResp {
    evicted_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NotifyVmReadyReq {
    device_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PromoteLocalReq {
    stack_id: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromoteLocalResp {
    pub ready: bool,
    #[serde(default)]
    pub promoted_layers: usize,
    #[serde(default)]
    pub total_layers: usize,
    #[serde(default)]
    pub layer_paths: Vec<String>,
    #[serde(default)]
    pub premerged_index_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PromoteFdsReply {
    ready: bool,
    promoted_layers: usize,
    total_layers: usize,
    fd_count: usize,
    #[serde(default)]
    premerged_index_dir: String,
}

// ---------------------------------------------------------------------------
// Shared-memory slot region (anonymous unlinked mmap + per-slot busy guard)
// ---------------------------------------------------------------------------

/// `MAP_SHARED` region divided into `slot_count` fixed-size `slot_bytes` buffers.
/// Each slot is guarded by an atomic busy bit so disjoint `&mut [u8]` access is verified at runtime.
pub struct ShmSlotRegion {
    ptr: *mut u8,
    total_len: usize,
    slot_count: usize,
    slot_bytes: usize,
    slot_busy: Vec<AtomicBool>,
}

// SAFETY: `ptr` owns a valid `MAP_SHARED` region for the lifetime of `ShmSlotRegion` and
// all mutable access is strictly partitioned into disjoint slots checked via `slot_busy`.
unsafe impl Send for ShmSlotRegion {}
unsafe impl Sync for ShmSlotRegion {}

impl Drop for ShmSlotRegion {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.total_len > 0 {
            unsafe {
                let _ = libc::munmap(self.ptr as *mut libc::c_void, self.total_len);
            }
        }
    }
}

struct ShmSlotGuard<'a> {
    region: &'a ShmSlotRegion,
    slot_id: usize,
}

impl<'a> ShmSlotGuard<'a> {
    fn as_mut_slice(&mut self, len: usize) -> Result<&mut [u8]> {
        ensure!(
            len <= self.region.slot_bytes,
            "requested shm slice len {len} exceeds slot_bytes {}",
            self.region.slot_bytes
        );
        let offset = self.slot_id * self.region.slot_bytes;
        // SAFETY: `slot_busy[slot_id]` guarantees exclusive access to this disjoint slot range.
        Ok(unsafe { std::slice::from_raw_parts_mut(self.region.ptr.add(offset), len) })
    }

    fn as_slice(&self, len: usize) -> Result<&[u8]> {
        ensure!(
            len <= self.region.slot_bytes,
            "requested shm slice len {len} exceeds slot_bytes {}",
            self.region.slot_bytes
        );
        let offset = self.slot_id * self.region.slot_bytes;
        // SAFETY: `slot_busy[slot_id]` guarantees exclusive access while reading completed data.
        Ok(unsafe { std::slice::from_raw_parts(self.region.ptr.add(offset), len) })
    }
}

impl Drop for ShmSlotGuard<'_> {
    fn drop(&mut self) {
        self.region.slot_busy[self.slot_id].store(false, Ordering::Release);
    }
}

impl ShmSlotRegion {
    /// Create a fresh anonymous unlinked shared-memory region and return `(region, owned_fd)`.
    /// The caller sends `owned_fd` to the peer via `SCM_RIGHTS` and may drop it immediately after.
    pub fn create_anonymous(
        shm_dir: &Path,
        slot_count: u16,
        slot_bytes: u32,
    ) -> Result<(Arc<Self>, OwnedFd)> {
        ensure!(
            slot_count > 0 && slot_count <= MAX_SHM_SLOT_COUNT,
            "invalid shm slot_count {slot_count}"
        );
        ensure!(
            (4096..=MAX_SHM_SLOT_BYTES).contains(&slot_bytes),
            "invalid shm slot_bytes {slot_bytes}"
        );
        let total_len = (slot_count as usize)
            .checked_mul(slot_bytes as usize)
            .context("shm total_len overflow")?;

        std::fs::create_dir_all(shm_dir)
            .with_context(|| format!("create shm_dir `{}`", shm_dir.display()))?;
        let path = shm_dir.join(format!("nai-shm-{}.bin", uuid::Uuid::new_v4()));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("create anonymous shm file `{}`", path.display()))?;
        // Unlink immediately so even SIGKILL leaves zero files on disk.
        let _ = std::fs::remove_file(&path);
        file.set_len(total_len as u64)
            .with_context(|| format!("ftruncate shm file to {total_len} bytes"))?;

        let owned_fd: OwnedFd = file.into();
        let region = Self::mmap_fd(owned_fd.as_raw_fd(), slot_count, slot_bytes)?;
        Ok((region, owned_fd))
    }

    /// Map an existing shared-memory fd received via `SCM_RIGHTS`.
    pub fn mmap_fd(fd: RawFd, slot_count: u16, slot_bytes: u32) -> Result<Arc<Self>> {
        ensure!(
            slot_count > 0 && slot_count <= MAX_SHM_SLOT_COUNT,
            "invalid shm slot_count {slot_count}"
        );
        ensure!(
            (4096..=MAX_SHM_SLOT_BYTES).contains(&slot_bytes),
            "invalid shm slot_bytes {slot_bytes}"
        );
        let total_len = (slot_count as usize)
            .checked_mul(slot_bytes as usize)
            .context("shm total_len overflow")?;

        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                total_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error())
                .context("mmap shared-memory slot region failed");
        }

        let mut slot_busy = Vec::with_capacity(slot_count as usize);
        for _ in 0..slot_count {
            slot_busy.push(AtomicBool::new(false));
        }

        Ok(Arc::new(Self {
            ptr: ptr as *mut u8,
            total_len,
            slot_count: slot_count as usize,
            slot_bytes: slot_bytes as usize,
            slot_busy,
        }))
    }

    fn lock_slot(&self, slot_id: usize) -> Result<ShmSlotGuard<'_>> {
        ensure!(
            slot_id < self.slot_count,
            "slot_id {slot_id} out of range (slot_count={})",
            self.slot_count
        );
        if self.slot_busy[slot_id].swap(true, Ordering::AcqRel) {
            bail!("shm slot {slot_id} is already in-flight");
        }
        Ok(ShmSlotGuard {
            region: self,
            slot_id,
        })
    }

    pub fn slot_count(&self) -> usize {
        self.slot_count
    }

    pub fn slot_bytes(&self) -> usize {
        self.slot_bytes
    }
}

// ---------------------------------------------------------------------------
// macOS / POSIX `SCM_RIGHTS` single-fd handshake helpers
// ---------------------------------------------------------------------------

#[repr(C, align(8))]
struct CmsgStorage([u8; 64]);

fn encode_handshake(slot_count: u16, slot_bytes: u32) -> [u8; HANDSHAKE_LEN] {
    let mut buf = [0u8; HANDSHAKE_LEN];
    buf[0..4].copy_from_slice(&HELLO_MAGIC);
    buf[4..6].copy_from_slice(&PROTO_VERSION.to_le_bytes());
    buf[6..8].copy_from_slice(&slot_count.to_le_bytes());
    buf[8..12].copy_from_slice(&slot_bytes.to_le_bytes());
    buf
}

fn decode_handshake(buf: &[u8; HANDSHAKE_LEN]) -> Result<(u16, u32)> {
    ensure!(
        buf[0..4] == HELLO_MAGIC,
        "invalid nai-storaged handshake magic"
    );
    let ver = u16::from_le_bytes([buf[4], buf[5]]);
    ensure!(
        ver == PROTO_VERSION,
        "unsupported nai-storaged protocol version {ver} (expected {PROTO_VERSION})"
    );
    let slot_count = u16::from_le_bytes([buf[6], buf[7]]);
    let slot_bytes = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    ensure!(
        slot_count > 0 && slot_count <= MAX_SHM_SLOT_COUNT,
        "handshake slot_count {slot_count} out of range"
    );
    ensure!(
        (4096..=MAX_SHM_SLOT_BYTES).contains(&slot_bytes),
        "handshake slot_bytes {slot_bytes} out of range"
    );
    Ok((slot_count, slot_bytes))
}

fn send_handshake_with_fd(
    sock: &StdUnixStream,
    payload: &[u8; HANDSHAKE_LEN],
    fd: RawFd,
) -> Result<()> {
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    let mut cmsg_buf = CmsgStorage([0u8; 64]);
    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    ensure!(cmsg_space <= cmsg_buf.0.len(), "cmsg buffer too small");

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.0.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_space as _;

    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        ensure!(!cmsg.is_null(), "CMSG_FIRSTHDR returned null");
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
        std::ptr::copy_nonoverlapping(
            (&fd as *const RawFd) as *const u8,
            libc::CMSG_DATA(cmsg),
            std::mem::size_of::<RawFd>(),
        );
    }

    loop {
        let n = unsafe { libc::sendmsg(sock.as_raw_fd(), &msg, 0) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("sendmsg SCM_RIGHTS handshake failed");
        }
        ensure!(
            n as usize == payload.len(),
            "short sendmsg handshake: sent {n} of {} bytes",
            payload.len()
        );
        return Ok(());
    }
}

fn recv_handshake_with_fd(sock: &StdUnixStream) -> Result<([u8; HANDSHAKE_LEN], OwnedFd)> {
    let mut payload = [0u8; HANDSHAKE_LEN];
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    let mut cmsg_buf = CmsgStorage([0u8; 64]);

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.0.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_buf.0.len() as _;

    let n = loop {
        let rc = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut msg, 0) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("recvmsg SCM_RIGHTS handshake failed");
        }
        break rc as usize;
    };

    ensure!(
        n == HANDSHAKE_LEN,
        "short recvmsg handshake from nai-storaged: got {n} bytes"
    );
    ensure!(
        (msg.msg_flags & libc::MSG_CTRUNC) == 0,
        "SCM_RIGHTS control message truncated"
    );

    let mut received_fd: Option<OwnedFd> = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let raw_fd = std::ptr::read_unaligned(libc::CMSG_DATA(cmsg) as *const RawFd);
                if raw_fd >= 0 {
                    // Immediately wrap in OwnedFd so any error path closes it cleanly.
                    let owned = OwnedFd::from_raw_fd(raw_fd);
                    if received_fd.is_none() {
                        received_fd = Some(owned);
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    let fd = received_fd.ok_or_else(|| anyhow!("nai-storaged handshake omitted shm_fd"))?;
    Ok((payload, fd))
}

// ---------------------------------------------------------------------------
// Phase 2 `SCM_RIGHTS` multi-FD promotion handshake (`"NAIF"`)
// ---------------------------------------------------------------------------

#[repr(C, align(8))]
struct MultiCmsgStorage([u8; 512]);

fn encode_promote_fd_hello(stack_key_len: u32) -> [u8; HANDSHAKE_LEN] {
    let mut buf = [0u8; HANDSHAKE_LEN];
    buf[0..4].copy_from_slice(&PROMOTE_FD_MAGIC);
    buf[4..6].copy_from_slice(&PROTO_VERSION.to_le_bytes());
    buf[8..12].copy_from_slice(&stack_key_len.to_le_bytes());
    buf
}

fn decode_promote_fd_hello(buf: &[u8; HANDSHAKE_LEN]) -> Result<usize> {
    ensure!(
        buf[0..4] == PROMOTE_FD_MAGIC,
        "invalid promote-fd handshake magic"
    );
    let ver = u16::from_le_bytes([buf[4], buf[5]]);
    ensure!(
        ver == PROTO_VERSION,
        "unsupported promote-fd protocol version {ver}"
    );
    let key_len = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
    ensure!(
        key_len > 0 && key_len <= MAX_PROMOTE_KEY_LEN,
        "promote-fd stack_key length {key_len} out of range"
    );
    Ok(key_len)
}

fn send_promote_fds_reply(
    sock: &StdUnixStream,
    reply: &PromoteFdsReply,
    files: &[std::fs::File],
) -> Result<()> {
    ensure!(
        files.len() <= MAX_PROMOTE_FDS,
        "promoted layer fd count {} exceeds MAX_PROMOTE_FDS ({MAX_PROMOTE_FDS})",
        files.len()
    );
    let json = serde_json::to_vec(reply)?;
    ensure!(
        json.len() + 4 <= MAX_PROMOTE_REPLY_LEN,
        "promote-fd reply too large ({} bytes)",
        json.len()
    );
    let mut payload = Vec::with_capacity(4 + json.len());
    payload.extend_from_slice(&(json.len() as u32).to_le_bytes());
    payload.extend_from_slice(&json);

    if files.is_empty() {
        let mut s = sock;
        s.write_all(&payload)?;
        s.flush()?;
        return Ok(());
    }

    let raw_fds: Vec<RawFd> = files.iter().map(|f| f.as_raw_fd()).collect();
    let fds_bytes = raw_fds.len() * std::mem::size_of::<RawFd>();
    let mut cmsg_buf = MultiCmsgStorage([0u8; 512]);
    let cmsg_space = unsafe { libc::CMSG_SPACE(fds_bytes as u32) } as usize;
    ensure!(
        cmsg_space <= cmsg_buf.0.len(),
        "multi-fd cmsg buffer too small (need {cmsg_space} bytes)"
    );

    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.0.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_space as _;

    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        ensure!(!cmsg.is_null(), "CMSG_FIRSTHDR returned null");
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(fds_bytes as u32) as _;
        std::ptr::copy_nonoverlapping(
            raw_fds.as_ptr() as *const u8,
            libc::CMSG_DATA(cmsg),
            fds_bytes,
        );
    }

    let sent = loop {
        let n = unsafe { libc::sendmsg(sock.as_raw_fd(), &msg, 0) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("sendmsg SCM_RIGHTS promoted layer FDs failed");
        }
        break n as usize;
    };
    if sent < payload.len() {
        let mut s = sock;
        s.write_all(&payload[sent..])?;
        s.flush()?;
    }
    Ok(())
}

fn recv_promote_fds_reply(sock: &StdUnixStream) -> Result<(PromoteFdsReply, Vec<std::fs::File>)> {
    let mut buf = vec![0u8; MAX_PROMOTE_REPLY_LEN];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let mut cmsg_buf = MultiCmsgStorage([0u8; 512]);
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.0.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_buf.0.len() as _;

    let first_n = loop {
        let rc = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut msg, 0) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("recvmsg SCM_RIGHTS promoted layer FDs failed");
        }
        break rc as usize;
    };
    ensure!(first_n > 0, "nai-storaged closed promote-fd socket early");
    ensure!(
        (msg.msg_flags & libc::MSG_CTRUNC) == 0,
        "SCM_RIGHTS promoted-layer control message truncated"
    );

    let mut owned_fds: Vec<OwnedFd> = Vec::new();
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data_ptr = libc::CMSG_DATA(cmsg);
                let header_len = (data_ptr as usize).saturating_sub(cmsg as usize);
                let cmsg_len = (*cmsg).cmsg_len as usize;
                let data_bytes = cmsg_len.saturating_sub(header_len);
                let n_fds = data_bytes / std::mem::size_of::<RawFd>();
                for i in 0..n_fds {
                    let raw_fd = std::ptr::read_unaligned((data_ptr as *const RawFd).add(i));
                    if raw_fd >= 0 {
                        owned_fds.push(OwnedFd::from_raw_fd(raw_fd));
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    let mut received = buf[..first_n].to_vec();
    let mut s = sock;
    while received.len() < 4 {
        let mut rem = [0u8; 4];
        let need = 4 - received.len();
        s.read_exact(&mut rem[..need])?;
        received.extend_from_slice(&rem[..need]);
    }
    let json_len =
        u32::from_le_bytes([received[0], received[1], received[2], received[3]]) as usize;
    ensure!(
        json_len <= MAX_PROMOTE_REPLY_LEN - 4,
        "promote-fd reply JSON length {json_len} exceeds limit"
    );
    let total_needed = 4 + json_len;
    if received.len() < total_needed {
        let old = received.len();
        received.resize(total_needed, 0);
        s.read_exact(&mut received[old..])?;
    }

    let reply: PromoteFdsReply = serde_json::from_slice(&received[4..total_needed])
        .context("decode PromoteFdsReply JSON")?;
    ensure!(
        owned_fds.len() == reply.fd_count,
        "SCM_RIGHTS fd count mismatch: received {}, expected {}",
        owned_fds.len(),
        reply.fd_count
    );
    let files: Vec<std::fs::File> = owned_fds.into_iter().map(std::fs::File::from).collect();
    Ok((reply, files))
}

async fn fetch_promoted_layer_fds(
    socket_path: &Path,
    stack_key: &str,
) -> Result<(PromoteFdsReply, Vec<std::fs::File>)> {
    let sock_path = socket_path.to_path_buf();
    let key = stack_key.to_string();
    tokio::task::spawn_blocking(move || -> Result<_> {
        let mut stream = StdUnixStream::connect(&sock_path).with_context(|| {
            format!(
                "connect to nai-storaged for Phase 2 FD promotion `{}`",
                sock_path.display()
            )
        })?;
        stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;

        let key_bytes = key.as_bytes();
        ensure!(
            key_bytes.len() <= MAX_PROMOTE_KEY_LEN,
            "stack_key length {} exceeds limit",
            key_bytes.len()
        );
        let hdr = encode_promote_fd_hello(key_bytes.len() as u32);
        stream.write_all(&hdr)?;
        stream.write_all(key_bytes)?;
        stream.flush()?;

        recv_promote_fds_reply(&stream)
    })
    .await
    .context("join Phase 2 FD promotion task")?
}

/// Read-only `VirtualFile` + synchronous `BlockingRead` backed directly by a `std::fs::File`
/// received over `SCM_RIGHTS` with an active kernel `flock(LOCK_SH)` lease.
///
/// Serves every Phase 2 read with a single positional `pread(2)` syscall — zero UDS IPC, zero
/// path reopening inside `nai-vmm`, and immune to `FileCacheBackend` hole-punching or unlink races.
struct OwnedFdVirtualFile {
    file: Arc<std::fs::File>,
    size: u64,
}

impl OwnedFdVirtualFile {
    fn from_file(file: std::fs::File) -> Result<Self> {
        let size = file.metadata().context("fstat promoted layer FD")?.len();
        Ok(Self {
            file: Arc::new(file),
            size,
        })
    }
}

impl BlockingRead for OwnedFdVirtualFile {
    fn read_at_into_sync(&self, offset: u64, dst: &mut [u8]) -> Result<usize> {
        if dst.is_empty() || offset >= self.size {
            return Ok(0);
        }
        let max_len = (self.size - offset).min(dst.len() as u64) as usize;
        let mut done = 0usize;
        while done < max_len {
            match self
                .file
                .read_at(&mut dst[done..max_len], offset + done as u64)
            {
                Ok(0) => break,
                Ok(n) => done += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!("pread promoted layer FD at offset {}", offset + done as u64)
                    })
                }
            }
        }
        Ok(done)
    }
}

#[async_trait]
impl VirtualFile for OwnedFdVirtualFile {
    async fn read_at(&self, offset: u64, len: usize) -> Result<Bytes> {
        if len == 0 || offset >= self.size {
            return Ok(Bytes::new());
        }
        let to_read = (self.size - offset).min(len as u64) as usize;
        let mut buf = vec![0u8; to_read];
        let n = self.read_at_into_sync(offset, &mut buf)?;
        buf.truncate(n);
        Ok(Bytes::from(buf))
    }

    async fn read_at_into(&self, offset: u64, dst: &mut [u8]) -> Result<usize> {
        self.read_at_into_sync(offset, dst)
    }

    async fn write_at(&self, _offset: u64, _data: &[u8]) -> Result<usize> {
        bail!("promoted read-only layer FD is immutable")
    }

    fn into_blocking_read(self: Arc<Self>) -> Option<Arc<dyn BlockingRead>> {
        Some(self)
    }

    async fn size(&self) -> Result<u64> {
        Ok(self.size)
    }
}

async fn open_promoted_fds_ro(
    files: Vec<std::fs::File>,
    premerged_index_dir: &Path,
) -> Result<Arc<LSMTReadOnlyFile>> {
    ensure!(
        !files.is_empty(),
        "SCM_RIGHTS promotion returned zero layer FDs"
    );
    let mut layer_vfs: Vec<Arc<dyn VirtualFile>> = Vec::with_capacity(files.len());
    for file in files {
        let fd_vf: Arc<dyn VirtualFile> = Arc::new(OwnedFdVirtualFile::from_file(file)?);
        let vf: Arc<dyn VirtualFile> = if is_zfile(Arc::clone(&fd_vf)).await? == 1 {
            zfile_open_ro_vfile(fd_vf, false).await?
        } else {
            fd_vf
        };
        layer_vfs.push(vf);
    }
    let ro = open_files_ro_with_premerged_cache(
        &layer_vfs,
        premerged_index_dir,
        PremergedIndexCachePolicy::hybrid(64),
    )
    .await
    .context("open promoted SCM_RIGHTS LSMTReadOnlyFile")?;
    Ok(Arc::new(ro))
}

// ---------------------------------------------------------------------------
// Wire framing helpers
// ---------------------------------------------------------------------------

struct RawFrame {
    op: u8,
    req_id: u64,
    payload: Vec<u8>,
}

fn encode_frame(op: u8, req_id: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    out.push(op);
    out.push(0);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&req_id.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

async fn read_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<Option<RawFrame>> {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    match reader.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let op = hdr[0];
    let payload_len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
    let req_id = u64::from_le_bytes([
        hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
    ]);
    ensure!(
        payload_len <= MAX_CONTROL_PAYLOAD,
        "frame payload_len {payload_len} exceeds max {MAX_CONTROL_PAYLOAD}"
    );
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    Ok(Some(RawFrame {
        op,
        req_id,
        payload,
    }))
}

fn encode_read_req(stack_id: u32, slot_id: u16, offset: u64, len: u32) -> [u8; 20] {
    let mut b = [0u8; 20];
    b[0..4].copy_from_slice(&stack_id.to_le_bytes());
    b[4..6].copy_from_slice(&slot_id.to_le_bytes());
    b[8..16].copy_from_slice(&offset.to_le_bytes());
    b[16..20].copy_from_slice(&len.to_le_bytes());
    b
}

fn decode_read_req(b: &[u8]) -> Result<(u32, u16, u64, u32)> {
    ensure!(b.len() == 20, "invalid OP_READ_REQ payload len {}", b.len());
    let stack_id = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let slot_id = u16::from_le_bytes([b[4], b[5]]);
    let offset = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
    let len = u32::from_le_bytes([b[16], b[17], b[18], b[19]]);
    Ok((stack_id, slot_id, offset, len))
}

fn encode_read_resp(status: i32, bytes_read: u32) -> [u8; 8] {
    let mut b = [0u8; 8];
    b[0..4].copy_from_slice(&status.to_le_bytes());
    b[4..8].copy_from_slice(&bytes_read.to_le_bytes());
    b
}

fn decode_read_resp(b: &[u8]) -> Result<(i32, u32)> {
    ensure!(b.len() == 8, "invalid OP_READ_RESP payload len {}", b.len());
    let status = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let bytes_read = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
    Ok((status, bytes_read))
}

// ---------------------------------------------------------------------------
// Client (`StorageDaemonClient` + `StorageDaemonRoStack`)
// ---------------------------------------------------------------------------

enum ClientReply {
    Frame(RawFrame),
    Disconnected(String),
}

/// Persistent multiplexed client connection to `nai-storaged` with an `mmap`ed shared-memory
/// slot pool for zero-copy read-only block transfers.
pub struct StorageDaemonClient {
    socket_path: PathBuf,
    shm: Arc<ShmSlotRegion>,
    tx: mpsc::Sender<Vec<u8>>,
    next_req_id: AtomicU64,
    pending: Arc<Mutex<HashMap<u64, oneshot::Sender<ClientReply>>>>,
    slot_sem: Arc<Semaphore>,
    free_slots: Mutex<Vec<u16>>,
    _reader_task: tokio::task::JoinHandle<()>,
    _writer_task: tokio::task::JoinHandle<()>,
}

impl Drop for StorageDaemonClient {
    fn drop(&mut self) {
        self._reader_task.abort();
        self._writer_task.abort();
    }
}

impl StorageDaemonClient {
    /// Connect to `nai-storaged` using default shared-memory slot geometry (16 × 1 MiB).
    pub async fn connect(socket_path: impl AsRef<Path>) -> Result<Arc<Self>> {
        Self::connect_with_slots(socket_path, DEFAULT_SHM_SLOT_COUNT, DEFAULT_SHM_SLOT_BYTES).await
    }

    /// Connect to `nai-storaged` with explicit shared-memory slot count and slot byte size.
    pub async fn connect_with_slots(
        socket_path: impl AsRef<Path>,
        slot_count: u16,
        slot_bytes: u32,
    ) -> Result<Arc<Self>> {
        let sock_path = socket_path.as_ref().to_path_buf();
        let sock_path_clone = sock_path.clone();

        // Perform synchronous SCM_RIGHTS handshake on a blocking worker, then hand off to tokio.
        let (std_stream, shm) = tokio::task::spawn_blocking(move || -> Result<_> {
            let mut stream = StdUnixStream::connect(&sock_path_clone).with_context(|| {
                format!(
                    "connect to nai-storaged socket `{}`",
                    sock_path_clone.display()
                )
            })?;
            stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
            stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;

            let hello = encode_handshake(slot_count, slot_bytes);
            stream
                .write_all(&hello)
                .context("write nai-storaged HELLO")?;
            stream.flush()?;

            let (reply, shm_fd) = recv_handshake_with_fd(&stream)?;
            let (ack_slots, ack_bytes) = decode_handshake(&reply)?;
            let shm = ShmSlotRegion::mmap_fd(shm_fd.as_raw_fd(), ack_slots, ack_bytes)?;
            drop(shm_fd); // Mapping stays valid after closing the fd.

            stream.set_read_timeout(None)?;
            stream.set_write_timeout(None)?;
            stream.set_nonblocking(true)?;
            Ok((stream, shm))
        })
        .await
        .context("join nai-storaged handshake task")??;

        let tokio_stream = UnixStream::from_std(std_stream)?;
        let (mut reader, mut writer) = tokio_stream.into_split();
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
        let pending: Arc<Mutex<HashMap<u64, oneshot::Sender<ClientReply>>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let writer_task = tokio::spawn(async move {
            while let Some(buf) = rx.recv().await {
                if writer.write_all(&buf).await.is_err() {
                    break;
                }
            }
        });

        let pending_reader = Arc::clone(&pending);
        let reader_task = tokio::spawn(async move {
            let disconnect_msg = loop {
                match read_frame(&mut reader).await {
                    Ok(Some(frame)) => {
                        let waiter = pending_reader.lock().remove(&frame.req_id);
                        if let Some(tx_reply) = waiter {
                            let _ = tx_reply.send(ClientReply::Frame(frame));
                        }
                    }
                    Ok(None) => break "nai-storaged closed connection".to_string(),
                    Err(e) => break format!("nai-storaged read error: {e}"),
                }
            };
            let mut map = pending_reader.lock();
            for (_, waiter) in map.drain() {
                let _ = waiter.send(ClientReply::Disconnected(disconnect_msg.clone()));
            }
        });

        let n_slots = shm.slot_count();
        let free_slots: Vec<u16> = (0..n_slots as u16).rev().collect();

        Ok(Arc::new(Self {
            socket_path: sock_path,
            shm,
            tx,
            next_req_id: AtomicU64::new(1),
            pending,
            slot_sem: Arc::new(Semaphore::new(n_slots)),
            free_slots: Mutex::new(free_slots),
            _reader_task: reader_task,
            _writer_task: writer_task,
        }))
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    async fn call_raw(&self, op: u8, payload: &[u8]) -> Result<RawFrame> {
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let (tx_reply, rx_reply) = oneshot::channel();
        self.pending.lock().insert(req_id, tx_reply);

        let frame = encode_frame(op, req_id, payload);
        if self.tx.send(frame).await.is_err() {
            self.pending.lock().remove(&req_id);
            bail!("nai-storaged writer task closed");
        }

        match rx_reply.await {
            Ok(ClientReply::Frame(resp)) => {
                if resp.op == OP_ERROR {
                    let msg = String::from_utf8_lossy(&resp.payload);
                    bail!("nai-storaged error: {msg}");
                }
                Ok(resp)
            }
            Ok(ClientReply::Disconnected(reason)) => bail!("{reason}"),
            Err(_) => bail!("nai-storaged request {req_id} cancelled"),
        }
    }

    pub async fn ping(&self) -> Result<()> {
        let resp = self.call_raw(OP_PING, &[]).await?;
        ensure!(resp.op == OP_OK, "unexpected ping reply op {}", resp.op);
        Ok(())
    }

    pub async fn stats(&self) -> Result<SharedPoolStats> {
        let resp = self.call_raw(OP_STATS, &[]).await?;
        ensure!(
            resp.op == OP_JSON_OK,
            "unexpected stats reply op {}",
            resp.op
        );
        Ok(serde_json::from_slice(&resp.payload)?)
    }

    pub async fn list_cached(&self) -> Result<Vec<CachedKeyInfo>> {
        let resp = self.call_raw(OP_LIST_CACHED, &[]).await?;
        ensure!(
            resp.op == OP_JSON_OK,
            "unexpected list_cached reply op {}",
            resp.op
        );
        Ok(serde_json::from_slice(&resp.payload)?)
    }

    pub async fn evict(&self, target_bytes: u64) -> Result<u64> {
        let req = serde_json::to_vec(&EvictReq { target_bytes })?;
        let resp = self.call_raw(OP_EVICT, &req).await?;
        ensure!(
            resp.op == OP_JSON_OK,
            "unexpected evict reply op {}",
            resp.op
        );
        let parsed: EvictResp = serde_json::from_slice(&resp.payload)?;
        Ok(parsed.evicted_bytes)
    }

    /// Notify `nai-storaged` that VM `device_key` has finished booting (`nai-agent` ready)
    /// so held background layer downloads (`bk_download`) can start filling the shared cache.
    pub async fn notify_vm_ready(&self, device_key: &str) -> Result<()> {
        let req = serde_json::to_vec(&NotifyVmReadyReq {
            device_key: device_key.to_string(),
        })?;
        let resp = self.call_raw(OP_NOTIFY_VM_READY, &req).await?;
        ensure!(
            resp.op == OP_OK,
            "unexpected notify_vm_ready reply op {}",
            resp.op
        );
        Ok(())
    }

    /// Ask `nai-storaged` whether `stack_id` has all layers 100% materialized locally for Phase 2
    /// zero-IPC hot-swap.
    pub async fn promote_local(&self, stack_id: u32) -> Result<PromoteLocalResp> {
        let req = serde_json::to_vec(&PromoteLocalReq { stack_id })?;
        let resp = self.call_raw(OP_PROMOTE_LOCAL, &req).await?;
        ensure!(
            resp.op == OP_JSON_OK,
            "unexpected promote_local reply op {}",
            resp.op
        );
        Ok(serde_json::from_slice(&resp.payload)?)
    }

    /// Open (or share) a read-only OverlayBD layer stack on `nai-storaged`.
    pub async fn open_ro_stack(
        self: &Arc<Self>,
        layers: &[String],
    ) -> Result<StorageDaemonRoStack> {
        self.open_ro_stack_with_device(layers, None).await
    }

    /// Start first-touch Startup Manifest tracing on `nai-storaged` (pass `None` to arm tracing
    /// for the next newly opened stack from byte 0, plus all active stacks).
    pub async fn start_trace(&self, stack_key: Option<&str>) -> Result<Vec<String>> {
        let req = serde_json::to_vec(&StartTraceReq {
            stack_key: stack_key.map(str::to_string),
        })?;
        let resp = self.call_raw(OP_START_TRACE, &req).await?;
        ensure!(
            resp.op == OP_JSON_OK,
            "unexpected start_trace reply op {}",
            resp.op
        );
        Ok(serde_json::from_slice(&resp.payload)?)
    }

    /// Stop first-touch Startup Manifest tracing on `nai-storaged` and write the resulting
    /// `StartupManifestV1` JSON to `output_path`.
    pub async fn stop_trace(
        &self,
        stack_key: Option<&str>,
        output_path: &Path,
    ) -> Result<crate::TraceStopReport> {
        let req = serde_json::to_vec(&StopTraceReq {
            stack_key: stack_key.map(str::to_string),
            output_path: output_path.to_string_lossy().into_owned(),
        })?;
        let resp = self.call_raw(OP_STOP_TRACE, &req).await?;
        ensure!(
            resp.op == OP_JSON_OK,
            "unexpected stop_trace reply op {}",
            resp.op
        );
        Ok(serde_json::from_slice(&resp.payload)?)
    }

    /// Open (or share) a read-only OverlayBD layer stack on `nai-storaged`, optionally tagging
    /// background prefetch with `device_key` so it waits for `notify_vm_ready(device_key)`.
    pub async fn open_ro_stack_with_device(
        self: &Arc<Self>,
        layers: &[String],
        device_key: Option<&str>,
    ) -> Result<StorageDaemonRoStack> {
        self.open_ro_stack_with_options(layers, device_key, None, None)
            .await
    }

    /// Open (or share) a read-only OverlayBD layer stack on `nai-storaged` with optional per-image
    /// `block_size` and local/remote `startup_manifest` overrides.
    pub async fn open_ro_stack_with_options(
        self: &Arc<Self>,
        layers: &[String],
        device_key: Option<&str>,
        block_size: Option<u64>,
        startup_manifest: Option<&str>,
    ) -> Result<StorageDaemonRoStack> {
        let req = serde_json::to_vec(&OpenStackReq {
            layers: layers.to_vec(),
            device_key: device_key.map(str::to_string),
            block_size,
            startup_manifest: startup_manifest.map(str::to_string),
        })?;
        let resp = self.call_raw(OP_OPEN_STACK, &req).await?;
        ensure!(
            resp.op == OP_OPEN_STACK_OK,
            "unexpected open_stack reply op {}",
            resp.op
        );
        let info: OpenStackResp = serde_json::from_slice(&resp.payload)?;
        let stack = StorageDaemonRoStack {
            client: Arc::clone(self),
            stack_id: info.stack_id,
            virtual_size: info.virtual_size,
            stack_key: info.stack_key,
            reused: info.reused,
            local_ro: Arc::new(RwLock::new(None)),
            promoted_via_scm_rights: Arc::new(AtomicBool::new(false)),
            promote_lock: Arc::new(tokio::sync::Mutex::new(())),
            last_promote_probe: Mutex::new(None),
            ipc_reads: AtomicU64::new(0),
            local_reads: AtomicU64::new(0),
        };
        if info.local_ready {
            if let Err(err) = stack.try_promote_local().await {
                tracing::debug!(
                    stack_id = stack.stack_id,
                    error = %err,
                    "initial Phase 2 local promotion skipped; continuing on Phase 1 shm IPC"
                );
            }
        }
        Ok(stack)
    }

    async fn close_ro_stack(&self, stack_id: u32) -> Result<()> {
        let req = serde_json::to_vec(&CloseStackReq { stack_id })?;
        let resp = self.call_raw(OP_CLOSE_STACK, &req).await?;
        ensure!(
            resp.op == OP_OK,
            "unexpected close_stack reply op {}",
            resp.op
        );
        Ok(())
    }

    async fn read_chunk_into(&self, stack_id: u32, offset: u64, dst: &mut [u8]) -> Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        ensure!(
            dst.len() <= self.shm.slot_bytes(),
            "chunk len {} exceeds shm slot_bytes {}",
            dst.len(),
            self.shm.slot_bytes()
        );

        let _permit = self
            .slot_sem
            .acquire()
            .await
            .map_err(|_| anyhow!("storage daemon client semaphore closed"))?;
        let slot_id = self
            .free_slots
            .lock()
            .pop()
            .ok_or_else(|| anyhow!("internal error: shm free_slots underflow"))?;

        // RAII guard returns slot_id even on error/cancellation.
        struct SlotReturn<'a> {
            free_slots: &'a Mutex<Vec<u16>>,
            slot_id: u16,
        }
        impl Drop for SlotReturn<'_> {
            fn drop(&mut self) {
                self.free_slots.lock().push(self.slot_id);
            }
        }
        let _ret = SlotReturn {
            free_slots: &self.free_slots,
            slot_id,
        };

        let payload = encode_read_req(stack_id, slot_id, offset, dst.len() as u32);
        let resp = self.call_raw(OP_READ_REQ, &payload).await?;
        ensure!(
            resp.op == OP_READ_RESP,
            "unexpected read reply op {}",
            resp.op
        );
        let (status, bytes_read) = decode_read_resp(&resp.payload)?;
        ensure!(
            status == 0,
            "nai-storaged read_at(stack={stack_id}, offset={offset}, len={}) failed with status {status}",
            dst.len()
        );
        let n = (bytes_read as usize).min(dst.len());
        let slot_guard = self.shm.lock_slot(slot_id as usize)?;
        dst[..n].copy_from_slice(slot_guard.as_slice(n)?);
        Ok(n)
    }
}

/// Handle to one open shared read-only OverlayBD lower stack served by `nai-storaged`.
///
/// Starts on Phase 1 (`shm` slot IPC over UDS) while remote layers are cold/partial, and
/// transparently promotes to Phase 2 (direct in-process `SCM_RIGHTS` read-only FDs + premerged
/// `LSMTReadOnlyFile` with ZERO steady-state UDS IPC) once all lower layers are 100% materialized
/// locally onto APFS-cloned sealed files.
pub struct StorageDaemonRoStack {
    client: Arc<StorageDaemonClient>,
    stack_id: u32,
    virtual_size: u64,
    stack_key: String,
    reused: bool,
    local_ro: Arc<RwLock<Option<Arc<LSMTReadOnlyFile>>>>,
    promoted_via_scm_rights: Arc<AtomicBool>,
    promote_lock: Arc<tokio::sync::Mutex<()>>,
    last_promote_probe: Mutex<Option<Instant>>,
    ipc_reads: AtomicU64,
    local_reads: AtomicU64,
}

impl StorageDaemonRoStack {
    pub fn stack_id(&self) -> u32 {
        self.stack_id
    }

    pub fn virtual_size(&self) -> u64 {
        self.virtual_size
    }

    pub fn stack_key(&self) -> &str {
        &self.stack_key
    }

    pub fn reused(&self) -> bool {
        self.reused
    }

    pub fn client(&self) -> &Arc<StorageDaemonClient> {
        &self.client
    }

    /// Returns true once this handle has hot-swapped onto direct zero-IPC local reads.
    pub fn is_local_promoted(&self) -> bool {
        self.local_ro.read().is_some()
    }

    /// Returns true when Phase 2 local reads are backed by read-only FDs received via `SCM_RIGHTS`
    /// with kernel `flock(LOCK_SH)` leases.
    pub fn is_promoted_via_scm_rights(&self) -> bool {
        self.promoted_via_scm_rights.load(Ordering::Acquire)
    }

    /// Number of chunk reads served via Phase 1 UDS + shm IPC.
    pub fn ipc_reads(&self) -> u64 {
        self.ipc_reads.load(Ordering::Relaxed)
    }

    /// Number of reads served directly via Phase 2 zero-IPC local `LSMTReadOnlyFile`.
    pub fn local_reads(&self) -> u64 {
        self.local_reads.load(Ordering::Relaxed)
    }

    /// Probe `nai-storaged` for 100% local layer materialization via the `"NAIF"` `SCM_RIGHTS`
    /// handshake and, if ready, atomically hot-swap this handle onto a direct local read-only
    /// `LSMTReadOnlyFile` backed by `flock(LOCK_SH)`-leased FDs (zero steady-state UDS IPC).
    /// Keeps the `stack_id` refcount alive on `nai-storaged` until this handle closes.
    pub async fn try_promote_local(&self) -> Result<bool> {
        if self.is_local_promoted() {
            return Ok(true);
        }
        let _guard = self.promote_lock.lock().await;
        if self.is_local_promoted() {
            return Ok(true);
        }
        *self.last_promote_probe.lock() = Some(Instant::now());
        let (reply, files) =
            fetch_promoted_layer_fds(self.client.socket_path(), &self.stack_key).await?;
        if !reply.ready || files.is_empty() {
            return Ok(false);
        }
        let fd_count = files.len();
        let premerged_dir = PathBuf::from(&reply.premerged_index_dir);
        let ro = open_promoted_fds_ro(files, &premerged_dir).await?;
        *self.local_ro.write() = Some(ro);
        self.promoted_via_scm_rights.store(true, Ordering::Release);
        tracing::info!(
            stack_id = self.stack_id,
            stack_key = %self.stack_key,
            layers = fd_count,
            "hot-swapped StorageDaemonRoStack to Phase 2 zero-IPC SCM_RIGHTS FD reads"
        );
        Ok(true)
    }

    fn maybe_spawn_background_promote(&self) {
        let should_probe = {
            let mut last = self.last_promote_probe.lock();
            match *last {
                Some(t) if t.elapsed() < PROMOTE_PROBE_INTERVAL => false,
                _ => {
                    *last = Some(Instant::now());
                    true
                }
            }
        };
        if !should_probe {
            return;
        }
        let sock_path = self.client.socket_path().to_path_buf();
        let stack_id = self.stack_id;
        let stack_key = self.stack_key.clone();
        let local_ro = Arc::clone(&self.local_ro);
        let promoted_via_scm_rights = Arc::clone(&self.promoted_via_scm_rights);
        let promote_lock = Arc::clone(&self.promote_lock);
        tokio::spawn(async move {
            let Ok(_guard) = promote_lock.try_lock() else {
                return;
            };
            if local_ro.read().is_some() {
                return;
            }
            if let Ok((reply, files)) = fetch_promoted_layer_fds(&sock_path, &stack_key).await {
                if reply.ready && !files.is_empty() {
                    let fd_count = files.len();
                    let premerged_dir = PathBuf::from(&reply.premerged_index_dir);
                    if let Ok(ro) = open_promoted_fds_ro(files, &premerged_dir).await {
                        *local_ro.write() = Some(ro);
                        promoted_via_scm_rights.store(true, Ordering::Release);
                        tracing::info!(
                            stack_id,
                            stack_key = %stack_key,
                            layers = fd_count,
                            "background-promoted StorageDaemonRoStack to Phase 2 zero-IPC SCM_RIGHTS FD reads"
                        );
                    }
                }
            }
        });
    }

    /// Read `[offset, offset + dst.len())` from the shared RO stack.
    ///
    /// Uses Phase 2 direct local `LSMTReadOnlyFile` (zero UDS IPC) once promoted; otherwise uses
    /// Phase 1 zero-copy `shm` slots over UDS and periodically probes promotion asynchronously.
    pub async fn read_at_into(&self, offset: u64, dst: &mut [u8]) -> Result<usize> {
        if dst.is_empty() || offset >= self.virtual_size {
            return Ok(0);
        }
        let local_opt = self.local_ro.read().as_ref().map(Arc::clone);
        if let Some(local) = local_opt {
            self.local_reads.fetch_add(1, Ordering::Relaxed);
            return local.read_at_into(offset, dst).await;
        }
        self.maybe_spawn_background_promote();
        let max_readable = (self.virtual_size - offset).min(dst.len() as u64) as usize;
        let slot_bytes = self.client.shm.slot_bytes();
        let mut done = 0usize;
        while done < max_readable {
            let chunk = (max_readable - done).min(slot_bytes);
            self.ipc_reads.fetch_add(1, Ordering::Relaxed);
            let n = self
                .client
                .read_chunk_into(
                    self.stack_id,
                    offset + done as u64,
                    &mut dst[done..done + chunk],
                )
                .await?;
            done += n;
            if n < chunk {
                break;
            }
        }
        Ok(done)
    }

    /// Explicitly close this stack handle on `nai-storaged`.
    pub async fn close(&self) -> Result<()> {
        *self.local_ro.write() = None;
        self.promoted_via_scm_rights.store(false, Ordering::Release);
        self.client.close_ro_stack(self.stack_id).await
    }
}

// ---------------------------------------------------------------------------
// Server-side per-connection loop (used by `crates/nai-storaged` & tests)
// ---------------------------------------------------------------------------

struct ConnStackEntry {
    stack: Arc<SharedRoStack>,
}

/// Serve one `nai-vmm` client connection on `nai-storaged`.
///
/// Supports two handshakes on the same Unix socket:
/// - `"NAIS"` (Phase 1): `SCM_RIGHTS` shared-memory slot session multiplexing control RPCs and
///   concurrent `OP_READ_REQ` tasks, with automatic stack refcount cleanup on disconnect.
/// - `"NAIF"` (Phase 2): ephemeral read-only FD promotion connection that sends `flock(LOCK_SH)`
///   leased FDs for all APFS-sealed layers of an active stack via a single `SCM_RIGHTS` `sendmsg`.
pub async fn serve_storaged_connection(
    stream: UnixStream,
    pool: Arc<SharedRemotePool>,
    shm_dir: PathBuf,
) -> Result<()> {
    enum HandshakeOutcome {
        ShmSession(StdUnixStream, Arc<ShmSlotRegion>),
        PromoteFds(StdUnixStream, String),
    }

    // 1. Synchronous handshake on a blocking worker.
    let std_stream = stream.into_std()?;
    let outcome = tokio::task::spawn_blocking(move || -> Result<HandshakeOutcome> {
        let mut s = std_stream;
        s.set_nonblocking(false)?;
        s.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        s.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;

        let mut hello = [0u8; HANDSHAKE_LEN];
        s.read_exact(&mut hello)
            .context("read client HELLO handshake")?;

        if hello[0..4] == PROMOTE_FD_MAGIC {
            let key_len = decode_promote_fd_hello(&hello)?;
            let mut key_buf = vec![0u8; key_len];
            s.read_exact(&mut key_buf)
                .context("read promote-fd stack_key")?;
            let stack_key =
                String::from_utf8(key_buf).context("promote-fd stack_key is not valid UTF-8")?;
            return Ok(HandshakeOutcome::PromoteFds(s, stack_key));
        }

        let (req_slots, req_bytes) = decode_handshake(&hello)?;
        let (shm, shm_fd) = ShmSlotRegion::create_anonymous(&shm_dir, req_slots, req_bytes)?;
        let ack = encode_handshake(req_slots, req_bytes);
        send_handshake_with_fd(&s, &ack, shm_fd.as_raw_fd())?;
        drop(shm_fd);

        s.set_read_timeout(None)?;
        s.set_write_timeout(None)?;
        s.set_nonblocking(true)?;
        Ok(HandshakeOutcome::ShmSession(s, shm))
    })
    .await
    .context("join server handshake task")??;

    let (std_stream, shm) = match outcome {
        HandshakeOutcome::PromoteFds(s, stack_key) => {
            let (reply, files) = match pool.get_active_stack(&stack_key) {
                Some(stack) => match pool.open_promoted_layer_fds(&stack).await {
                    Ok((promoted_layers, total_layers, Some((files, premerged_dir)))) => (
                        PromoteFdsReply {
                            ready: true,
                            promoted_layers,
                            total_layers,
                            fd_count: files.len(),
                            premerged_index_dir: premerged_dir.to_string_lossy().into_owned(),
                        },
                        files,
                    ),
                    Ok((promoted_layers, total_layers, None)) => (
                        PromoteFdsReply {
                            ready: false,
                            promoted_layers,
                            total_layers,
                            fd_count: 0,
                            premerged_index_dir: String::new(),
                        },
                        Vec::new(),
                    ),
                    Err(err) => {
                        tracing::warn!(
                            stack_key = %stack_key,
                            error = %err,
                            "Phase 2 SCM_RIGHTS FD promotion failed"
                        );
                        (
                            PromoteFdsReply {
                                ready: false,
                                promoted_layers: 0,
                                total_layers: 0,
                                fd_count: 0,
                                premerged_index_dir: String::new(),
                            },
                            Vec::new(),
                        )
                    }
                },
                None => (
                    PromoteFdsReply {
                        ready: false,
                        promoted_layers: 0,
                        total_layers: 0,
                        fd_count: 0,
                        premerged_index_dir: String::new(),
                    },
                    Vec::new(),
                ),
            };
            tokio::task::spawn_blocking(move || send_promote_fds_reply(&s, &reply, &files))
                .await
                .context("join promote-fd reply task")??;
            return Ok(());
        }
        HandshakeOutcome::ShmSession(s, shm) => (s, shm),
    };

    let tokio_stream = UnixStream::from_std(std_stream)?;
    let (mut reader, mut writer) = tokio_stream.into_split();
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);

    let writer_task = tokio::spawn(async move {
        while let Some(buf) = rx.recv().await {
            if writer.write_all(&buf).await.is_err() {
                break;
            }
        }
    });

    let next_stack_id = AtomicU32::new(1);
    let owned_stacks: Arc<Mutex<HashMap<u32, ConnStackEntry>>> =
        Arc::new(Mutex::new(HashMap::new()));

    // 2. Main frame read loop.
    while let Some(frame) = read_frame(&mut reader).await? {
        let req_id = frame.req_id;
        match frame.op {
            OP_READ_REQ => {
                let Ok((stack_id, slot_id, offset, len)) = decode_read_req(&frame.payload) else {
                    let _ = tx
                        .send(encode_frame(
                            OP_ERROR,
                            req_id,
                            b"malformed OP_READ_REQ payload",
                        ))
                        .await;
                    continue;
                };
                let stack_opt = owned_stacks
                    .lock()
                    .get(&stack_id)
                    .map(|e| Arc::clone(&e.stack));
                let Some(stack) = stack_opt else {
                    let resp = encode_read_resp(-2, 0);
                    let _ = tx.send(encode_frame(OP_READ_RESP, req_id, &resp)).await;
                    continue;
                };

                let shm_c = Arc::clone(&shm);
                let tx_c = tx.clone();
                tokio::spawn(async move {
                    let result = async {
                        let mut guard = shm_c.lock_slot(slot_id as usize)?;
                        let dst = guard.as_mut_slice(len as usize)?;
                        let n = stack.read_at_into_traced(offset, dst).await?;
                        Ok::<usize, anyhow::Error>(n)
                    }
                    .await;

                    let frame = match result {
                        Ok(n) => {
                            let resp = encode_read_resp(0, n as u32);
                            encode_frame(OP_READ_RESP, req_id, &resp)
                        }
                        Err(e) => {
                            tracing::warn!(
                                stack_id,
                                slot_id,
                                offset,
                                len,
                                error = %e,
                                "nai-storaged OP_READ_REQ failed"
                            );
                            encode_frame(OP_ERROR, req_id, e.to_string().as_bytes())
                        }
                    };
                    let _ = tx_c.send(frame).await;
                });
            }
            OP_OPEN_STACK => {
                let req: OpenStackReq = match serde_json::from_slice(&frame.payload) {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = tx
                            .send(encode_frame(
                                OP_ERROR,
                                req_id,
                                format!("invalid OpenStackReq: {e}").as_bytes(),
                            ))
                            .await;
                        continue;
                    }
                };
                match pool
                    .acquire_stack_with_options(
                        &req.layers,
                        req.device_key.as_deref(),
                        req.block_size,
                        req.startup_manifest.as_deref(),
                    )
                    .await
                {
                    Ok((stack, reused)) => {
                        let local_ready = pool
                            .try_promote_stack_local(&stack)
                            .await
                            .ok()
                            .flatten()
                            .is_some();
                        let stack_id = next_stack_id.fetch_add(1, Ordering::Relaxed);
                        let resp = OpenStackResp {
                            stack_id,
                            virtual_size: stack.virtual_size,
                            stack_key: stack.stack_key.clone(),
                            reused,
                            local_ready,
                        };
                        owned_stacks
                            .lock()
                            .insert(stack_id, ConnStackEntry { stack });
                        let body = serde_json::to_vec(&resp)?;
                        let _ = tx.send(encode_frame(OP_OPEN_STACK_OK, req_id, &body)).await;
                    }
                    Err(e) => {
                        let _ = tx
                            .send(encode_frame(OP_ERROR, req_id, e.to_string().as_bytes()))
                            .await;
                    }
                }
            }
            OP_CLOSE_STACK => {
                let req: CloseStackReq = match serde_json::from_slice(&frame.payload) {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = tx
                            .send(encode_frame(
                                OP_ERROR,
                                req_id,
                                format!("invalid CloseStackReq: {e}").as_bytes(),
                            ))
                            .await;
                        continue;
                    }
                };
                if let Some(entry) = owned_stacks.lock().remove(&req.stack_id) {
                    pool.release_stack(&entry.stack.stack_key);
                }
                let _ = tx.send(encode_frame(OP_OK, req_id, &[])).await;
            }
            OP_STATS => {
                let body = serde_json::to_vec(&pool.stats())?;
                let _ = tx.send(encode_frame(OP_JSON_OK, req_id, &body)).await;
            }
            OP_LIST_CACHED => {
                let body = serde_json::to_vec(&pool.list_cached_keys())?;
                let _ = tx.send(encode_frame(OP_JSON_OK, req_id, &body)).await;
            }
            OP_EVICT => {
                let req: EvictReq = match serde_json::from_slice(&frame.payload) {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = tx
                            .send(encode_frame(
                                OP_ERROR,
                                req_id,
                                format!("invalid EvictReq: {e}").as_bytes(),
                            ))
                            .await;
                        continue;
                    }
                };
                match pool.evict_bytes(req.target_bytes).await {
                    Ok(evicted_bytes) => {
                        let body = serde_json::to_vec(&EvictResp { evicted_bytes })?;
                        let _ = tx.send(encode_frame(OP_JSON_OK, req_id, &body)).await;
                    }
                    Err(e) => {
                        let _ = tx
                            .send(encode_frame(OP_ERROR, req_id, e.to_string().as_bytes()))
                            .await;
                    }
                }
            }
            OP_PING => {
                let _ = tx.send(encode_frame(OP_OK, req_id, &[])).await;
            }
            OP_NOTIFY_VM_READY => {
                let req: NotifyVmReadyReq = match serde_json::from_slice(&frame.payload) {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = tx
                            .send(encode_frame(
                                OP_ERROR,
                                req_id,
                                format!("invalid NotifyVmReadyReq: {e}").as_bytes(),
                            ))
                            .await;
                        continue;
                    }
                };
                pool.notify_vm_ready(&req.device_key);
                let _ = tx.send(encode_frame(OP_OK, req_id, &[])).await;
            }
            OP_PROMOTE_LOCAL => {
                let req: PromoteLocalReq = match serde_json::from_slice(&frame.payload) {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = tx
                            .send(encode_frame(
                                OP_ERROR,
                                req_id,
                                format!("invalid PromoteLocalReq: {e}").as_bytes(),
                            ))
                            .await;
                        continue;
                    }
                };
                let stack_opt = owned_stacks
                    .lock()
                    .get(&req.stack_id)
                    .map(|e| Arc::clone(&e.stack));
                let Some(stack) = stack_opt else {
                    let _ = tx
                        .send(encode_frame(
                            OP_ERROR,
                            req_id,
                            format!("unknown stack_id {}", req.stack_id).as_bytes(),
                        ))
                        .await;
                    continue;
                };
                match pool.try_promote_stack_layers(&stack).await {
                    Ok(status) => {
                        let resp = match status.promoted {
                            Some(promoted) => PromoteLocalResp {
                                ready: true,
                                promoted_layers: status.promoted_layers,
                                total_layers: status.total_layers,
                                layer_paths: promoted
                                    .layer_paths
                                    .iter()
                                    .map(|p| p.to_string_lossy().into_owned())
                                    .collect(),
                                premerged_index_dir: promoted
                                    .premerged_index_dir
                                    .to_string_lossy()
                                    .into_owned(),
                            },
                            None => PromoteLocalResp {
                                ready: false,
                                promoted_layers: status.promoted_layers,
                                total_layers: status.total_layers,
                                layer_paths: Vec::new(),
                                premerged_index_dir: String::new(),
                            },
                        };
                        let body = serde_json::to_vec(&resp)?;
                        let _ = tx.send(encode_frame(OP_JSON_OK, req_id, &body)).await;
                    }
                    Err(e) => {
                        let _ = tx
                            .send(encode_frame(OP_ERROR, req_id, e.to_string().as_bytes()))
                            .await;
                    }
                }
            }
            OP_START_TRACE => {
                let req: StartTraceReq = match serde_json::from_slice(&frame.payload) {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = tx
                            .send(encode_frame(
                                OP_ERROR,
                                req_id,
                                format!("invalid StartTraceReq: {e}").as_bytes(),
                            ))
                            .await;
                        continue;
                    }
                };
                match pool.start_trace(req.stack_key.as_deref()) {
                    Ok(keys) => {
                        let body = serde_json::to_vec(&keys)?;
                        let _ = tx.send(encode_frame(OP_JSON_OK, req_id, &body)).await;
                    }
                    Err(e) => {
                        let _ = tx
                            .send(encode_frame(OP_ERROR, req_id, e.to_string().as_bytes()))
                            .await;
                    }
                }
            }
            OP_STOP_TRACE => {
                let req: StopTraceReq = match serde_json::from_slice(&frame.payload) {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = tx
                            .send(encode_frame(
                                OP_ERROR,
                                req_id,
                                format!("invalid StopTraceReq: {e}").as_bytes(),
                            ))
                            .await;
                        continue;
                    }
                };
                match pool.stop_trace(req.stack_key.as_deref(), Path::new(&req.output_path)) {
                    Ok(report) => {
                        let body = serde_json::to_vec(&report)?;
                        let _ = tx.send(encode_frame(OP_JSON_OK, req_id, &body)).await;
                    }
                    Err(e) => {
                        let _ = tx
                            .send(encode_frame(OP_ERROR, req_id, e.to_string().as_bytes()))
                            .await;
                    }
                }
            }
            other => {
                let _ = tx
                    .send(encode_frame(
                        OP_ERROR,
                        req_id,
                        format!("unknown op {other:#x}").as_bytes(),
                    ))
                    .await;
            }
        }
    }

    // 3. Crash-safe refcount cleanup on disconnect.
    let leftover: Vec<ConnStackEntry> = owned_stacks.lock().drain().map(|(_, v)| v).collect();
    for entry in leftover {
        let rem = pool.release_stack(&entry.stack.stack_key);
        tracing::debug!(
            stack_key = %entry.stack.stack_key,
            remaining_refs = rem,
            "released shared RO stack on client disconnect"
        );
    }
    drop(tx);
    let _ = writer_task.await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BlockBackend, OverlayBdBackend, SharedRemotePoolConfig};
    use std::io::{Read as StdRead, Write as StdWrite};
    use std::net::TcpListener;
    use std::sync::atomic::AtomicUsize;
    use tokio::net::UnixListener;

    /// Tiny HTTP/1.1 Range server for deterministic multi-VM deduplication tests.
    fn spawn_range_http_server(
        files: HashMap<String, Vec<u8>>,
    ) -> (String, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let get_count = Arc::new(AtomicUsize::new(0));
        let bytes_sent = Arc::new(AtomicUsize::new(0));
        let gets_c = Arc::clone(&get_count);
        let bytes_c = Arc::clone(&bytes_sent);

        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let files_c = files.clone();
                let gets_t = Arc::clone(&gets_c);
                let bytes_t = Arc::clone(&bytes_c);
                std::thread::spawn(move || {
                    let mut stream = stream;
                    let mut req_buf = [0u8; 4096];
                    let Ok(n) = stream.read(&mut req_buf) else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&req_buf[..n]);
                    let mut lines = req.lines();
                    let first = lines.next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");

                    let Some(body) = files_c.get(path) else {
                        let _ = stream
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
                        return;
                    };

                    if method == "HEAD" {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes());
                        return;
                    }

                    gets_t.fetch_add(1, Ordering::Relaxed);
                    let mut range: Option<(usize, usize)> = None;
                    for line in lines {
                        if let Some(rest) = line
                            .strip_prefix("Range: bytes=")
                            .or_else(|| line.strip_prefix("range: bytes="))
                        {
                            let mut sp = rest.trim().split('-');
                            if let (Some(s), Some(e)) = (sp.next(), sp.next()) {
                                if let Ok(start) = s.parse::<usize>() {
                                    let end = e
                                        .parse::<usize>()
                                        .ok()
                                        .unwrap_or(body.len().saturating_sub(1))
                                        .min(body.len().saturating_sub(1));
                                    if start <= end && start < body.len() {
                                        range = Some((start, end));
                                    }
                                }
                            }
                        }
                    }

                    if let Some((start, end)) = range {
                        let slice = &body[start..=end];
                        bytes_t.fetch_add(slice.len(), Ordering::Relaxed);
                        let hdr = format!(
                            "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            start,
                            end,
                            body.len(),
                            slice.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes());
                        let _ = stream.write_all(slice);
                    } else {
                        bytes_t.fetch_add(body.len(), Ordering::Relaxed);
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes());
                        let _ = stream.write_all(body);
                    }
                });
            }
        });

        (format!("http://{addr}"), get_count, bytes_sent)
    }

    fn build_two_layer_obd(dir: &Path, vsize: u64) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let base_upper = dir.join("build-base-upper");
        let base_out = dir.join("base.zstd.obd");
        let mut expected = vec![0u8; 4 * 1024 * 1024];
        for (i, b) in expected.iter_mut().enumerate() {
            *b = ((i / 512) as u8).wrapping_mul(31).wrapping_add(7);
        }
        {
            let d = OverlayBdBackend::create_and_open(&base_upper, &[], vsize, 512, "zstd", None)
                .unwrap();
            d.write_at(0, &expected).unwrap();
            d.flush().unwrap();
            d.export_snapshot_layer(&base_out).unwrap();
        }

        // Layer 2 overwrites [64 KiB .. 128 KiB) with 0xCC.
        let delta_upper = dir.join("build-delta-upper");
        let delta_out = dir.join("delta.zstd.obd");
        expected[64 * 1024..128 * 1024].fill(0xCC);
        {
            let d = OverlayBdBackend::create_and_open(
                &delta_upper,
                std::slice::from_ref(&base_out),
                vsize,
                512,
                "zstd",
                None,
            )
            .unwrap();
            d.write_at(64 * 1024, &vec![0xCCu8; 64 * 1024]).unwrap();
            d.flush().unwrap();
            d.export_snapshot_layer(&delta_out).unwrap();
        }

        (
            std::fs::read(&base_out).unwrap(),
            std::fs::read(&delta_out).unwrap(),
            expected,
        )
    }

    fn spawn_test_storaged(
        rt: &tokio::runtime::Runtime,
        cache_dir: PathBuf,
        sock_path: PathBuf,
    ) -> Arc<SharedRemotePool> {
        let pool = rt.block_on(async {
            let cfg = SharedRemotePoolConfig::from_env(&cache_dir);
            let pool = SharedRemotePool::new(cfg).await.unwrap();
            let shm_dir = cache_dir.join("shm");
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
        pool
    }

    #[test]
    fn storaged_multi_vm_http_range_dedup_and_refcount_cleanup() {
        let tmp = tempfile::tempdir().unwrap();
        let vsize = 4 * 1024 * 1024u64;
        let (base_bytes, delta_bytes, expected) = build_two_layer_obd(tmp.path(), vsize);

        let mut files = HashMap::new();
        files.insert("/base.zstd.obd".to_string(), base_bytes.clone());
        files.insert("/delta.zstd.obd".to_string(), delta_bytes.clone());
        let (base_url, get_count, bytes_sent) = spawn_range_http_server(files);

        let layers = vec![
            format!("{base_url}/base.zstd.obd"),
            format!("{base_url}/delta.zstd.obd"),
        ];

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        let sock_path = tmp.path().join("storaged.sock");
        let pool = spawn_test_storaged(&rt, tmp.path().join("pool-cache"), sock_path.clone());

        // Concurrently open 8 VMs on the exact same 2-layer HTTP stack.
        let n_vms = 8usize;
        let mut handles = Vec::new();
        for i in 0..n_vms {
            let sock = sock_path.clone();
            let layers_c = layers.clone();
            let upper = tmp.path().join(format!("vm-{i}-upper"));
            let handle = rt.handle().clone();
            handles.push(std::thread::spawn(move || {
                OverlayBdBackend::open_remote_via_daemon(
                    &sock,
                    &layers_c,
                    Some(&upper),
                    false,
                    512,
                    Some(handle),
                )
                .unwrap()
            }));
        }
        let vms: Vec<OverlayBdBackend> = handles.into_iter().map(|h| h.join().unwrap()).collect();

        let st = pool.stats();
        assert_eq!(st.active_stacks, 1, "all 8 VMs must share 1 active stack");
        assert_eq!(st.total_stack_refs, n_vms);
        assert_eq!(st.stack_opens, 1, "single-flight must open the stack once");
        assert_eq!(st.stack_reuses, (n_vms - 1) as u64);

        // Concurrently read across all 8 VMs (1.5 MiB spanning multiple shm slots & both layers).
        let read_len = 1536 * 1024usize;
        let vms_arc: Vec<Arc<OverlayBdBackend>> = vms.into_iter().map(Arc::new).collect();
        let mut read_threads = Vec::new();
        for vm in &vms_arc {
            let vm_c = Arc::clone(vm);
            let exp = expected[..read_len].to_vec();
            read_threads.push(std::thread::spawn(move || {
                let mut buf = vec![0u8; read_len];
                vm_c.read_at(0, &mut buf).unwrap();
                assert_eq!(buf, exp);
            }));
        }
        for t in read_threads {
            t.join().unwrap();
        }

        // Verify network dedup: 8 VMs read 12 MiB logically, yet remote bytes served must stay
        // close to 1x the compressed layer size (certainly << 2x).
        let total_layer_bytes = base_bytes.len() + delta_bytes.len();
        let served = bytes_sent.load(Ordering::Relaxed);
        let gets = get_count.load(Ordering::Relaxed);
        assert!(
            served <= total_layer_bytes * 2,
            "expected ~1x remote bytes served (layer total={total_layer_bytes}), got {served} across {gets} GETs"
        );

        let st_after_reads = pool.stats();
        assert!(st_after_reads.bytes_used > 0);
        assert!(
            st_after_reads.cache_hits > 0,
            "expected shared cache hits across 8 VMs, got {:?}",
            st_after_reads
        );

        // Drop all 8 VM backends and verify refcounts return to 0 cleanly while cache stays warm.
        drop(vms_arc);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while pool.stats().total_stack_refs > 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let st_clean = pool.stats();
        assert_eq!(st_clean.active_stacks, 0);
        assert_eq!(st_clean.total_stack_refs, 0);
        assert!(
            st_clean.bytes_used > 0,
            "warm cache blocks must persist after VM exit"
        );
    }

    #[test]
    fn storaged_split_daemon_read_write_discard_isolation() {
        let tmp = tempfile::tempdir().unwrap();
        let vsize = 4 * 1024 * 1024u64;
        let (base_bytes, delta_bytes, expected) = build_two_layer_obd(tmp.path(), vsize);

        let mut files = HashMap::new();
        files.insert("/base.zstd.obd".to_string(), base_bytes);
        files.insert("/delta.zstd.obd".to_string(), delta_bytes);
        let (base_url, _, _) = spawn_range_http_server(files);
        let layers = vec![
            format!("{base_url}/base.zstd.obd"),
            format!("{base_url}/delta.zstd.obd"),
        ];

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let sock_path = tmp.path().join("storaged-iso.sock");
        let _pool = spawn_test_storaged(&rt, tmp.path().join("pool-iso"), sock_path.clone());

        let vm1 = OverlayBdBackend::open_remote_via_daemon(
            &sock_path,
            &layers,
            Some(&tmp.path().join("vm1-upper")),
            false,
            512,
            Some(rt.handle().clone()),
        )
        .unwrap();
        let vm2 = OverlayBdBackend::open_remote_via_daemon(
            &sock_path,
            &layers,
            Some(&tmp.path().join("vm2-upper")),
            false,
            512,
            Some(rt.handle().clone()),
        )
        .unwrap();

        // VM1 writes [4 KiB .. 8 KiB) with 0xAA and discards [16 KiB .. 20 KiB) (must read 0x00).
        vm1.write_at(4096, &vec![0xAAu8; 4096]).unwrap();
        vm1.discard(16384, 4096).unwrap();
        vm1.flush().unwrap();

        // Mixed read [0 .. 32 KiB) spanning: lower | vm1_write | lower | vm1_discard(zero) | lower.
        let mut vm1_buf = vec![0u8; 32768];
        vm1.read_at(0, &mut vm1_buf).unwrap();
        let mut want_vm1 = expected[..32768].to_vec();
        want_vm1[4096..8192].fill(0xAA);
        want_vm1[16384..20480].fill(0x00);
        assert_eq!(vm1_buf, want_vm1, "SplitDaemon mixed read mismatch");

        // Fast-path 100% upper read.
        let mut vm1_written = vec![0u8; 4096];
        vm1.read_at(4096, &mut vm1_written).unwrap();
        assert_eq!(vm1_written, vec![0xAAu8; 4096]);

        // VM2 must remain 100% isolated with untouched lower bytes.
        let mut vm2_buf = vec![0u8; 32768];
        vm2.read_at(0, &mut vm2_buf).unwrap();
        assert_eq!(vm2_buf, expected[..32768], "VM2 saw cross-VM mutation");

        // Snapshot export of VM1's local APFS upper works without touching nai-storaged.
        let snap = tmp.path().join("vm1-snap.zstd.obd");
        vm1.export_snapshot_layer(&snap).unwrap();
        assert!(std::fs::metadata(&snap).unwrap().len() > 0);
    }

    #[test]
    fn storaged_concurrent_slot_backpressure_and_admin_rpcs() {
        let tmp = tempfile::tempdir().unwrap();
        let vsize = 4 * 1024 * 1024u64;
        let (base_bytes, delta_bytes, expected) = build_two_layer_obd(tmp.path(), vsize);

        let mut files = HashMap::new();
        files.insert("/base.zstd.obd".to_string(), base_bytes);
        files.insert("/delta.zstd.obd".to_string(), delta_bytes);
        let (base_url, _, _) = spawn_range_http_server(files);
        let layers = vec![
            format!("{base_url}/base.zstd.obd"),
            format!("{base_url}/delta.zstd.obd"),
        ];

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        let sock_path = tmp.path().join("storaged-stress.sock");
        let _pool = spawn_test_storaged(&rt, tmp.path().join("pool-stress"), sock_path.clone());

        rt.block_on(async {
            // Connect with only 4 slots of 64 KiB each to hammer backpressure + multi-slot chunking.
            let client = StorageDaemonClient::connect_with_slots(&sock_path, 4, 64 * 1024)
                .await
                .unwrap();
            client.ping().await.unwrap();
            let stack = Arc::new(client.open_ro_stack(&layers).await.unwrap());

            // 32 concurrent 200 KiB reads over 4 × 64 KiB slots.
            let mut tasks = Vec::new();
            for i in 0..32usize {
                let st = Arc::clone(&stack);
                let offset = (i * 32 * 1024) as u64;
                let len = 200 * 1024usize;
                let exp = expected[offset as usize..offset as usize + len].to_vec();
                tasks.push(tokio::spawn(async move {
                    let mut buf = vec![0u8; len];
                    let n = st.read_at_into(offset, &mut buf).await.unwrap();
                    assert_eq!(n, len);
                    assert_eq!(buf, exp);
                }));
            }
            for t in tasks {
                t.await.unwrap();
            }

            let stats = client.stats().await.unwrap();
            assert_eq!(stats.active_stacks, 1);
            let cached = client.list_cached().await.unwrap();
            assert_eq!(cached.len(), 2, "expected 2 cached remote layer keys");
            stack.close().await.unwrap();
            let stats2 = client.stats().await.unwrap();
            assert_eq!(stats2.active_stacks, 0);
        });
    }

    #[test]
    fn http_range_file_reports_qos_domain() {
        use crate::lazy_remote::{HttpRangeFile, LazyHttpConfig};
        use ::overlaybd::download_gate::QosDomain;

        let cfg = LazyHttpConfig::from_env(PathBuf::from("/tmp/nai-qos-unit-test"));
        let f = HttpRangeFile::new(
            "https://user:secret@Registry.Example.COM:5000/layers/base.zstd.obd?sig=1".to_string(),
            &cfg,
        )
        .unwrap();
        assert_eq!(
            f.remote_qos_domain(),
            Some(QosDomain::RegistryDirect(
                "registry.example.com:5000".to_string()
            ))
        );
    }

    #[test]
    fn storaged_notify_vm_ready_and_phase2_local_hotswap() {
        let tmp = tempfile::tempdir().unwrap();
        let vsize = 16 * 1024 * 1024u64;
        let (base_bytes, delta_bytes, expected) = build_two_layer_obd(tmp.path(), vsize);

        let mut files = HashMap::new();
        files.insert("/base.zstd.obd".to_string(), base_bytes.clone());
        files.insert("/delta.zstd.obd".to_string(), delta_bytes.clone());
        let (base_url, get_count, _) = spawn_range_http_server(files);
        let layers = vec![
            format!("{base_url}/base.zstd.obd"),
            format!("{base_url}/delta.zstd.obd"),
        ];

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        let sock_path = tmp.path().join("storaged-phase2.sock");
        let _pool = spawn_test_storaged(&rt, tmp.path().join("pool-phase2"), sock_path.clone());

        rt.block_on(async {
            let client = StorageDaemonClient::connect(&sock_path).await.unwrap();
            let stack = client
                .open_ro_stack_with_device(&layers, Some("vm-phase2-01"))
                .await
                .unwrap();

            // NotifyVmReady RPC succeeds and increments counter.
            client.notify_vm_ready("vm-phase2-01").await.unwrap();
            let st0 = client.stats().await.unwrap();
            assert_eq!(st0.vm_ready_notifications, 1);

            // Read the entire 4 MiB populated range over Phase 1 shm IPC so every block of both
            // compressed layers is cached locally in FileCacheBackend.
            let mut full_buf = vec![0u8; expected.len()];
            let n = stack.read_at_into(0, &mut full_buf).await.unwrap();
            assert_eq!(n, expected.len());
            assert_eq!(full_buf, expected);

            // Enriched ListCached reports exact total_bytes and complete=true once all blocks fit.
            let cached = client.list_cached().await.unwrap();
            assert_eq!(cached.len(), 2);
            for c in &cached {
                assert!(
                    c.total_bytes > 0,
                    "expected nonzero total_bytes for {}",
                    c.key
                );
                assert!(
                    c.complete,
                    "expected layer {} to be complete ({}/{})",
                    c.key, c.bytes_used, c.total_bytes
                );
            }

            // Promote stack to Phase 2 zero-IPC local reads (APFS sealed clone + SCM_RIGHTS FDs).
            let promoted = stack.try_promote_local().await.unwrap();
            assert!(
                promoted,
                "expected fully cached stack to promote to Phase 2"
            );
            assert!(stack.is_local_promoted());
            assert!(
                stack.is_promoted_via_scm_rights(),
                "Phase 2 promotion must transfer read-only FDs via SCM_RIGHTS"
            );

            let st1 = client.stats().await.unwrap();
            assert!(
                st1.local_promotions >= 1,
                "expected local_promotions >= 1, got {}",
                st1.local_promotions
            );
            assert_eq!(
                st1.layer_promotions, 2,
                "expected both remote layers to promote onto APFS sealed clones"
            );

            // Verify subsequent reads incur ZERO UDS IPC and ZERO HTTP Range requests.
            let ipc_before = stack.ipc_reads();
            let gets_before = get_count.load(Ordering::Relaxed);
            for iter in 0..8usize {
                let offset = (iter * 128 * 1024) as u64;
                let len = 256 * 1024usize;
                let mut buf = vec![0u8; len];
                let got = stack.read_at_into(offset, &mut buf).await.unwrap();
                assert_eq!(got, len);
                assert_eq!(buf, expected[offset as usize..offset as usize + len]);
            }
            assert_eq!(
                stack.ipc_reads(),
                ipc_before,
                "Phase 2 reads must not issue UDS IPC"
            );
            assert!(stack.local_reads() >= 8);
            assert_eq!(
                get_count.load(Ordering::Relaxed),
                gets_before,
                "Phase 2 reads must not hit remote HTTP server"
            );

            // A second VM opening the already-hot stack should auto-promote on open via SCM_RIGHTS!
            let client2 = StorageDaemonClient::connect(&sock_path).await.unwrap();
            let stack2 = client2.open_ro_stack(&layers).await.unwrap();
            assert!(stack2.reused());
            assert!(
                stack2.is_local_promoted(),
                "hot stack should auto-promote to Phase 2 on open"
            );
            assert!(stack2.is_promoted_via_scm_rights());
            let mut probe = vec![0u8; 64 * 1024];
            stack2.read_at_into(64 * 1024, &mut probe).await.unwrap();
            assert_eq!(probe, expected[64 * 1024..128 * 1024]);
            assert_eq!(stack2.ipc_reads(), 0);
            assert_eq!(stack2.local_reads(), 1);

            stack2.close().await.unwrap();
            stack.close().await.unwrap();
        });
    }

    #[test]
    fn storaged_phase2_sealed_clone_survives_cache_hole_punch_and_flock_eviction() {
        let tmp = tempfile::tempdir().unwrap();
        let vsize = 4 * 1024 * 1024u64;
        let (base_bytes, delta_bytes, expected) = build_two_layer_obd(tmp.path(), vsize);

        let mut files = HashMap::new();
        files.insert("/base.zstd.obd".to_string(), base_bytes);
        files.insert("/delta.zstd.obd".to_string(), delta_bytes);
        let (base_url, _, _) = spawn_range_http_server(files);
        let layers = vec![
            format!("{base_url}/base.zstd.obd"),
            format!("{base_url}/delta.zstd.obd"),
        ];

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        let cache_dir = tmp.path().join("pool-sealed-isolation");
        let sock_path = tmp.path().join("storaged-sealed.sock");
        let pool = spawn_test_storaged(&rt, cache_dir.clone(), sock_path.clone());

        rt.block_on(async {
            let client = StorageDaemonClient::connect(&sock_path).await.unwrap();
            let stack = client.open_ro_stack(&layers).await.unwrap();

            // Populate every block so both layers materialize and promote via APFS clonefile + SCM_RIGHTS.
            let mut full = vec![0u8; expected.len()];
            stack.read_at_into(0, &mut full).await.unwrap();
            assert_eq!(full, expected);
            assert!(stack.try_promote_local().await.unwrap());
            assert!(stack.is_promoted_via_scm_rights());

            let sealed_count_before = std::fs::read_dir(pool.sealed_dir())
                .unwrap()
                .flatten()
                .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("layer"))
                .count();
            assert_eq!(
                sealed_count_before, 2,
                "expected 2 APFS sealed layer clones"
            );

            // Simulate upstream FileCacheBackend idle open-entry hole-punching by zeroing every
            // `<cache_dir>/<sha256>/data` file directly!
            let mut zeroed_data_files = 0usize;
            for entry in std::fs::read_dir(&cache_dir).unwrap().flatten() {
                let data_file = entry.path().join("data");
                if data_file.is_file() {
                    let len = std::fs::metadata(&data_file).unwrap().len() as usize;
                    std::fs::write(&data_file, vec![0u8; len]).unwrap();
                    zeroed_data_files += 1;
                }
            }
            assert_eq!(
                zeroed_data_files, 2,
                "expected to zero both FileCacheBackend data files"
            );

            // Eviction while stack is active + holding flock(LOCK_SH) FDs must NOT remove sealed files!
            let _ = pool.evict_bytes(u64::MAX).await.unwrap();
            let sealed_while_active = std::fs::read_dir(pool.sealed_dir())
                .unwrap()
                .flatten()
                .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("layer"))
                .count();
            assert_eq!(
                sealed_while_active, 2,
                "active flock-leased sealed layers must never be evicted"
            );

            // Phase 2 client reads through SCM_RIGHTS FDs must STILL return 100% bit-exact data!
            let mut verify = vec![0u8; expected.len()];
            stack.read_at_into(0, &mut verify).await.unwrap();
            assert_eq!(
                verify, expected,
                "APFS sealed clone must isolate Phase 2 readers from cache hole-punching"
            );

            // Also verify daemon-side SwitchFile reads directly return bit-exact data!
            let daemon_stack = pool.get_active_stack(stack.stack_key()).unwrap();
            let mut daemon_verify = vec![0u8; 256 * 1024];
            daemon_stack
                .file
                .read_at_into(0, &mut daemon_verify)
                .await
                .unwrap();
            assert_eq!(
                daemon_verify,
                expected[..256 * 1024],
                "daemon-side SwitchFile must read immutable sealed clone"
            );
            drop(daemon_stack);

            // Release stack + close SCM_RIGHTS FDs; now evict_bytes MUST reclaim the idle sealed files!
            stack.close().await.unwrap();
            let evicted = pool.evict_bytes(u64::MAX).await.unwrap();
            assert!(
                evicted > 0,
                "expected idle unleased sealed files to be evicted"
            );
            let sealed_after_close = std::fs::read_dir(pool.sealed_dir())
                .unwrap()
                .flatten()
                .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("layer"))
                .count();
            assert_eq!(
                sealed_after_close, 0,
                "unleased idle sealed files should be reclaimed on evict_bytes"
            );
        });
    }

    #[test]
    fn storaged_per_layer_promotion_without_short_circuit() {
        let tmp = tempfile::tempdir().unwrap();
        let vsize = 16 * 1024 * 1024u64;

        // Build a large incompressible-ish base layer (> 1 MiB compressed, spanning >4 cache blocks)
        // plus a tiny delta layer (< 256 KiB compressed, fits in 1 cache block).
        let base_upper = tmp.path().join("big-base-upper");
        let base_out = tmp.path().join("big-base.zstd.obd");
        let mut raw = vec![0u8; 2 * 1024 * 1024];
        let mut x = 0x1234_5678_9abc_def0u64;
        for chunk in raw.as_chunks_mut::<8>().0 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            chunk.copy_from_slice(&x.to_le_bytes());
        }
        {
            let d = OverlayBdBackend::create_and_open(&base_upper, &[], vsize, 512, "zstd", None)
                .unwrap();
            d.write_at(0, &raw).unwrap();
            d.flush().unwrap();
            d.export_snapshot_layer(&base_out).unwrap();
        }
        let delta_upper = tmp.path().join("tiny-delta-upper");
        let delta_out = tmp.path().join("tiny-delta.zstd.obd");
        {
            let d = OverlayBdBackend::create_and_open(
                &delta_upper,
                std::slice::from_ref(&base_out),
                vsize,
                512,
                "zstd",
                None,
            )
            .unwrap();
            d.write_at(0, &vec![0xEFu8; 4096]).unwrap();
            d.flush().unwrap();
            d.export_snapshot_layer(&delta_out).unwrap();
        }
        let base_bytes = std::fs::read(&base_out).unwrap();
        let delta_bytes = std::fs::read(&delta_out).unwrap();
        assert!(
            base_bytes.len() > 1024 * 1024,
            "base layer must span multiple cache blocks (got {} bytes)",
            base_bytes.len()
        );
        assert!(
            delta_bytes.len() < 128 * 1024,
            "delta layer must fit in a single cache block (got {} bytes)",
            delta_bytes.len()
        );

        let mut files = HashMap::new();
        files.insert("/big-base.zstd.obd".to_string(), base_bytes);
        files.insert("/tiny-delta.zstd.obd".to_string(), delta_bytes);
        let (base_url, _, _) = spawn_range_http_server(files);
        let layers = vec![
            format!("{base_url}/big-base.zstd.obd"),
            format!("{base_url}/tiny-delta.zstd.obd"),
        ];

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let sock_path = tmp.path().join("storaged-per-layer.sock");
        let _pool = spawn_test_storaged(&rt, tmp.path().join("pool-per-layer"), sock_path.clone());

        rt.block_on(async {
            let client = StorageDaemonClient::connect(&sock_path).await.unwrap();
            let stack = client.open_ro_stack(&layers).await.unwrap();

            // Read ONLY [0..4096), which lives completely inside `tiny-delta` (layer 1), leaving
            // `big-base` (layer 0) mostly uncached!
            let mut buf = vec![0u8; 4096];
            stack.read_at_into(0, &mut buf).await.unwrap();
            assert_eq!(buf, vec![0xEFu8; 4096]);

            // Probe promotion: layer 0 is incomplete, yet layer 1 MUST promote immediately!
            let resp = client.promote_local(stack.stack_id()).await.unwrap();
            assert!(
                !resp.ready,
                "full stack cannot promote while base layer is partial"
            );
            assert_eq!(resp.total_layers, 2);
            assert_eq!(
                resp.promoted_layers, 1,
                "completed delta layer must promote independently without short-circuiting on base"
            );
            let st = client.stats().await.unwrap();
            assert_eq!(st.layer_promotions, 1);
            assert_eq!(st.local_promotions, 0);

            stack.close().await.unwrap();
        });
    }

    #[test]
    fn split_daemon_seal_and_restack_multi_step_and_whiteout() {
        use crate::BlockBackend as _;

        let tmp = tempfile::tempdir().unwrap();
        let vsize = 4 * 1024 * 1024u64;
        let (base_bytes, delta_bytes, expected_base) = build_two_layer_obd(tmp.path(), vsize);

        let mut files = HashMap::new();
        files.insert("/base.zstd.obd".to_string(), base_bytes);
        files.insert("/delta.zstd.obd".to_string(), delta_bytes);
        let (base_url, _get_count, _bytes_sent) = spawn_range_http_server(files);

        let layers = vec![
            format!("{base_url}/base.zstd.obd"),
            format!("{base_url}/delta.zstd.obd"),
        ];

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();

        let cache_dir = tmp.path().join("daemon-cache");
        let sock_path = tmp.path().join("storaged.sock");
        let _pool = spawn_test_storaged(&rt, cache_dir, sock_path.clone());

        let upper_dir = tmp.path().join("vm-upper");
        let vm = crate::OverlayBdBackend::open_remote_via_daemon(
            &sock_path,
            &layers,
            Some(&upper_dir),
            false,
            512,
            Some(rt.handle().clone()),
        )
        .unwrap();
        assert_eq!(vm.lower_layers().len(), 2);

        // 1. Empty upper skips cleanly.
        let empty = tmp.path().join("empty.obd");
        assert_eq!(
            vm.seal_layer(&empty, Some("none")).unwrap(),
            crate::SealResult::Empty
        );
        assert!(!empty.exists());
        assert_eq!(vm.lower_layers().len(), 2);

        // 2. Step 1 (raw uncompressed in-place seal): overwrite [0..16 KiB) with 0xAA.
        vm.write_at(0, &vec![0xAAu8; 16 * 1024]).unwrap();
        vm.flush().unwrap();
        let step1 = tmp.path().join("step1.obd");
        assert!(matches!(
            vm.seal_layer(&step1, Some("none")).unwrap(),
            crate::SealResult::Sealed { .. }
        ));
        assert_eq!(vm.lower_layers().len(), 3);

        // 3. Step 2 (zstd compressed seal): overwrite [8 KiB..24 KiB) with 0xBB and discard [32 KiB..40 KiB).
        vm.write_at(8 * 1024, &vec![0xBBu8; 16 * 1024]).unwrap();
        vm.discard(32 * 1024, 8 * 1024).unwrap();
        vm.flush().unwrap();
        let step2 = tmp.path().join("step2.zstd.obd");
        assert!(matches!(
            vm.seal_layer(&step2, Some("zstd")).unwrap(),
            crate::SealResult::Sealed { .. }
        ));
        assert_eq!(vm.lower_layers().len(), 4);

        // 4. Live upper write [0..4 KiB) = 0xCC.
        vm.write_at(0, &vec![0xCCu8; 4 * 1024]).unwrap();
        vm.flush().unwrap();

        // Single spanning 64 KiB read across upper + step2 + step1 + daemon lower!
        let mut actual = vec![0x99u8; 64 * 1024];
        vm.read_at(0, &mut actual).unwrap();
        assert!(actual[0..4 * 1024].iter().all(|&b| b == 0xCC));
        assert!(actual[4 * 1024..8 * 1024].iter().all(|&b| b == 0xAA));
        assert!(actual[8 * 1024..24 * 1024].iter().all(|&b| b == 0xBB));
        assert_eq!(
            &actual[24 * 1024..32 * 1024],
            &expected_base[24 * 1024..32 * 1024]
        );
        assert!(actual[32 * 1024..40 * 1024].iter().all(|&b| b == 0x00));
        assert_eq!(
            &actual[40 * 1024..64 * 1024],
            &expected_base[40 * 1024..64 * 1024]
        );
    }
}
