//! `nai-storage`: Unified COW block-storage abstraction (`BlockBackend`) with two engines:
//! 1. `OverlayBdBackend` (default): multi-layer LSMT COW over upstream AgentENV `overlaybd`
//!    (`LSMTFile` + `open_files_ro` + `stack_files`), with automatic 4 MiB chunking,
//!    `F_FULLFSYNC` hardware flush barriers, and non-destructive `commit_with_args` export.
//! 2. `RawApfsBackend` (fallback): APFS `clonefile(2)` instant COW + 1 MiB dirty-block bitmap.

use anyhow::{bail, ensure, Context, Result};
use nai_protocol::{DiskBackendKind, DiskMountMode, DiskMountSpec};
use overlaybd::{
    backend::local::LocalFile,
    config::UpperMode,
    helper::prepare_runtime_upper,
    index_file::{
        open_file_rw, open_files_ro, stack_files, CommitArgs, LSMTFile, LSMTReadOnlyFile,
    },
    virtual_file::VirtualFile,
};
use parking_lot::Mutex;
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::runtime::{Handle, Runtime};

/// Max single I/O chunk size to keep OverlayBD operations bounded (4 MiB).
pub const OBD_MAX_IO: usize = 4 * 1024 * 1024;

/// Synchronous block device trait consumed by `bdif` and `virtio-blk`.
pub trait BlockBackend: Send + Sync {
    fn kind(&self) -> DiskBackendKind;
    fn capacity_bytes(&self) -> u64;
    fn sector_size(&self) -> u32;
    fn is_read_only(&self) -> bool {
        false
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()>;
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<()>;
    fn write_zeroes(&self, offset: u64, len: usize) -> Result<()>;
    fn discard(&self, offset: u64, len: usize) -> Result<()> {
        if self.is_read_only() {
            bail!("disk is read-only");
        }
        self.write_zeroes(offset, len)
    }
    fn flush(&self) -> Result<()>;

    /// Export a read-only snapshot layer/clone to `dest_path`.
    fn export_snapshot_layer(&self, dest_path: &Path) -> Result<()>;
}

/// Issue macOS `F_FULLFSYNC` hardware flush barrier on a file descriptor.
pub fn full_fsync(file: &File) -> Result<()> {
    file.sync_all()?;
    #[cfg(target_os = "macos")]
    unsafe {
        if libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC) != 0 {
            return Err(std::io::Error::last_os_error()).context("F_FULLFSYNC failed");
        }
    }
    Ok(())
}

/// Durable fsync + `F_FULLFSYNC` by path.
pub fn durable_path(path: &Path) -> Result<()> {
    let f = OpenOptions::new().read(true).write(true).open(path)?;
    full_fsync(&f)
}

/// Sync a parent directory so renames/links are crash-consistent.
pub fn sync_dir(path: &Path) -> Result<()> {
    File::open(path)?.sync_all()?;
    Ok(())
}

/// Instant APFS copy-on-write clone via macOS `clonefile(2)`.
pub fn apfs_clonefile(src: &Path, dst: &Path) -> Result<()> {
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let c_src = CString::new(src.as_os_str().as_bytes()).context("invalid src path")?;
    let c_dst = CString::new(dst.as_os_str().as_bytes()).context("invalid dst path")?;
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn clonefile(
                src: *const libc::c_char,
                dst: *const libc::c_char,
                flags: u32,
            ) -> libc::c_int;
        }
        let ret = unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) };
        if ret == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ENOTSUP) && err.raw_os_error() != Some(libc::EXDEV) {
            return Err(err).with_context(|| {
                format!("clonefile({} -> {}) failed", src.display(), dst.display())
            });
        }
    }
    std::fs::copy(src, dst)
        .with_context(|| format!("fallback copy({} -> {}) failed", src.display(), dst.display()))?;
    Ok(())
}

// ============================================================================
// RawApfsBackend
// ============================================================================

const DIRTY_BLOCK_SIZE: u64 = 1024 * 1024;

pub struct RawApfsBackend {
    path: PathBuf,
    file: File,
    capacity: u64,
    sector_size: u32,
    dirty_bitmap: Mutex<Vec<u64>>,
    read_only: bool,
}

impl RawApfsBackend {
    pub fn open(path: impl AsRef<Path>, read_only: bool) -> Result<Self> {
        Self::open_inner(path, read_only, false)
    }

    /// Open a raw disk with non-blocking advisory `flock(2)` protection:
    /// `LOCK_EX | LOCK_NB` for direct RW mounts (prevents dual-VM corruption),
    /// `LOCK_SH | LOCK_NB` for RO mounts (allows concurrent RO sharing while blocking RW).
    pub fn open_locked(path: impl AsRef<Path>, read_only: bool) -> Result<Self> {
        Self::open_inner(path, read_only, true)
    }

    fn open_inner(path: impl AsRef<Path>, read_only: bool, lock: bool) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .read(true)
            .write(!read_only)
            .open(&path)
            .with_context(|| format!("open raw disk {}", path.display()))?;
        if lock {
            let op = if read_only {
                libc::LOCK_SH | libc::LOCK_NB
            } else {
                libc::LOCK_EX | libc::LOCK_NB
            };
            let ret = unsafe { libc::flock(file.as_raw_fd(), op) };
            if ret != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
                    bail!(
                        "disk image {} is already locked by another running VM; use :ro or :cow to share it safely",
                        path.display()
                    );
                }
                return Err(err)
                    .with_context(|| format!("flock({}) failed", path.display()));
            }
        }
        let capacity = file.metadata()?.len();
        let blocks = capacity.div_ceil(DIRTY_BLOCK_SIZE) as usize;
        let words = blocks.div_ceil(64).max(1);
        Ok(Self {
            path,
            file,
            capacity,
            sector_size: 512,
            dirty_bitmap: Mutex::new(vec![0u64; words]),
            read_only,
        })
    }

    pub fn create(path: impl AsRef<Path>, capacity_bytes: u64) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)?;
        file.set_len(capacity_bytes)?;
        full_fsync(&file)?;
        Self::open(path, false)
    }

    pub fn clone_from(src: impl AsRef<Path>, dst: impl AsRef<Path>) -> Result<Self> {
        apfs_clonefile(src.as_ref(), dst.as_ref())?;
        Self::open(dst, false)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn mark_dirty(&self, offset: u64, len: usize) {
        if len == 0 {
            return;
        }
        let first = (offset / DIRTY_BLOCK_SIZE) as usize;
        let last = ((offset + len as u64 - 1) / DIRTY_BLOCK_SIZE) as usize;
        let mut bm = self.dirty_bitmap.lock();
        for blk in first..=last {
            if blk / 64 < bm.len() {
                bm[blk / 64] |= 1u64 << (blk % 64);
            }
        }
    }

    pub fn dirty_block_count(&self) -> usize {
        self.dirty_bitmap
            .lock()
            .iter()
            .map(|w| w.count_ones() as usize)
            .sum()
    }
}

impl BlockBackend for RawApfsBackend {
    fn kind(&self) -> DiskBackendKind {
        DiskBackendKind::RawApfs
    }
    fn capacity_bytes(&self) -> u64 {
        self.capacity
    }
    fn sector_size(&self) -> u32 {
        self.sector_size
    }
    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        ensure!(
            offset
                .checked_add(buf.len() as u64)
                .is_some_and(|e| e <= self.capacity),
            "raw read out of bounds"
        );
        self.file.read_exact_at(buf, offset)?;
        Ok(())
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> Result<()> {
        ensure!(!self.read_only, "disk is read-only");
        ensure!(
            offset
                .checked_add(data.len() as u64)
                .is_some_and(|e| e <= self.capacity),
            "raw write out of bounds"
        );
        self.file.write_all_at(data, offset)?;
        self.mark_dirty(offset, data.len());
        Ok(())
    }

    fn write_zeroes(&self, offset: u64, len: usize) -> Result<()> {
        ensure!(!self.read_only, "disk is read-only");
        let zeros = vec![0u8; len.min(1024 * 1024)];
        let mut rem = len;
        let mut cur = offset;
        while rem > 0 {
            let chunk = rem.min(zeros.len());
            self.write_at(cur, &zeros[..chunk])?;
            cur += chunk as u64;
            rem -= chunk;
        }
        Ok(())
    }

    fn discard(&self, offset: u64, len: usize) -> Result<()> {
        ensure!(!self.read_only, "disk is read-only");
        ensure!(
            offset
                .checked_add(len as u64)
                .is_some_and(|e| e <= self.capacity),
            "raw discard out of bounds"
        );
        if len == 0 {
            return Ok(());
        }
        #[cfg(target_os = "macos")]
        {
            #[repr(C)]
            struct FPunchHole {
                fp_flags: u32,
                reserved: u32,
                fp_offset: libc::off_t,
                fp_length: libc::off_t,
            }
            const F_PUNCHHOLE: libc::c_int = 99;
            let mut ph = FPunchHole {
                fp_flags: 0,
                reserved: 0,
                fp_offset: offset as libc::off_t,
                fp_length: len as libc::off_t,
            };
            let ret = unsafe { libc::fcntl(self.file.as_raw_fd(), F_PUNCHHOLE, &mut ph) };
            if ret == 0 {
                self.mark_dirty(offset, len);
                return Ok(());
            }
        }
        self.write_zeroes(offset, len)
    }

    fn flush(&self) -> Result<()> {
        if self.read_only {
            return Ok(());
        }
        full_fsync(&self.file)
    }

    fn export_snapshot_layer(&self, dest_path: &Path) -> Result<()> {
        self.flush()?;
        apfs_clonefile(&self.path, dest_path)
    }
}

// ============================================================================
// OverlayBdBackend (direct upstream AgentENV `overlaybd::index_file::LSMTFile`)
// ============================================================================

enum RtOwner {
    Owned(Runtime),
    External(Handle),
}

impl RtOwner {
    fn block_on<F: std::future::Future>(&self, f: F) -> F::Output {
        match self {
            RtOwner::Owned(rt) => rt.block_on(f),
            RtOwner::External(h) => {
                if Handle::try_current().is_ok() {
                    tokio::task::block_in_place(|| h.block_on(f))
                } else {
                    h.block_on(f)
                }
            }
        }
    }
}

enum ObdImage {
    Rw(Arc<LSMTFile>),
    Ro(Arc<LSMTReadOnlyFile>),
}

impl ObdImage {
    async fn read_at_into(&self, offset: u64, dst: &mut [u8]) -> Result<usize> {
        match self {
            Self::Rw(f) => f.read_at_into(offset, dst).await,
            Self::Ro(f) => f.read_at_into(offset, dst).await,
        }
    }

    async fn read_at(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        match self {
            Self::Rw(f) => Ok(f.read_at(offset, len).await?.to_vec()),
            Self::Ro(f) => Ok(f.read_at(offset, len).await?.to_vec()),
        }
    }

    fn as_rw(&self) -> Result<&Arc<LSMTFile>> {
        match self {
            Self::Rw(f) => Ok(f),
            Self::Ro(_) => bail!("OverlayBD disk is read-only"),
        }
    }
}

/// Multi-layer LSMT COW disk backed directly by upstream `overlaybd::index_file::LSMTFile`.
pub struct OverlayBdBackend {
    rt: RtOwner,
    image: tokio::sync::RwLock<ObdImage>,
    upper_dir: PathBuf,
    lower_layers: Mutex<Vec<PathBuf>>,
    virtual_size: u64,
    sector_size: u32,
    read_only: bool,
}

impl OverlayBdBackend {
    fn make_rt(rt: Option<Handle>) -> Result<RtOwner> {
        Ok(match rt {
            Some(h) => RtOwner::External(h),
            None => match Handle::try_current() {
                Ok(h) => RtOwner::External(h),
                Err(_) => RtOwner::Owned(
                    tokio::runtime::Builder::new_multi_thread()
                        .worker_threads(2)
                        .enable_all()
                        .build()?,
                ),
            },
        })
    }

    async fn open_lsmt_stack(upper_dir: &Path, lower_layers: &[PathBuf]) -> Result<Arc<LSMTFile>> {
        let data_vf: Arc<dyn VirtualFile> =
            Arc::new(LocalFile::open_rw(&upper_dir.join("upper.data"), false)?);
        let index_vf: Arc<dyn VirtualFile> =
            Arc::new(LocalFile::open_rw(&upper_dir.join("upper.index"), false)?);
        let rw_upper = open_file_rw(data_vf, Some(index_vf))
            .await
            .context("open OverlayBD upper LSMTFile")?;
        if lower_layers.is_empty() {
            return Ok(Arc::new(rw_upper));
        }
        let mut ro_files: Vec<Arc<dyn VirtualFile>> = Vec::with_capacity(lower_layers.len());
        for layer_path in lower_layers {
            let vf: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_ro(layer_path)?);
            ro_files.push(vf);
        }
        let ro_stack = open_files_ro(&ro_files)
            .await
            .context("open OverlayBD read-only lower stack")?;
        let stacked = stack_files(&rw_upper, &ro_stack, false)
            .await
            .context("stack OverlayBD upper over lowers")?;
        Ok(Arc::new(stacked))
    }

    /// Create a fresh writable OverlayBD upper stacked over `lower_layers` (oldest -> newest)
    /// and open it as a `BlockBackend`.
    pub fn create_and_open(
        upper_dir: &Path,
        lower_layers: &[PathBuf],
        virtual_size: u64,
        sector_size: u32,
        _compression: &str,
        rt: Option<Handle>,
    ) -> Result<Self> {
        let rt_owner = Self::make_rt(rt)?;
        std::fs::create_dir_all(upper_dir)?;
        let data_path = upper_dir.join("upper.data");
        let index_path = upper_dir.join("upper.index");
        if !data_path.exists() {
            prepare_runtime_upper(
                &data_path,
                Some(index_path.as_path()),
                virtual_size,
                UpperMode::HybridLogStructured,
            )?;
            durable_path(&data_path)?;
            durable_path(&index_path)?;
            sync_dir(upper_dir)?;
        }

        let image = rt_owner.block_on(Self::open_lsmt_stack(upper_dir, lower_layers))?;
        Ok(Self {
            rt: rt_owner,
            image: tokio::sync::RwLock::new(ObdImage::Rw(image)),
            upper_dir: upper_dir.to_path_buf(),
            lower_layers: Mutex::new(lower_layers.to_vec()),
            virtual_size,
            sector_size,
            read_only: false,
        })
    }

    /// Re-open an existing OverlayBD upper stacked over `lower_layers`.
    pub fn open_existing(
        upper_dir: &Path,
        lower_layers: &[PathBuf],
        virtual_size: u64,
        sector_size: u32,
        rt: Option<Handle>,
    ) -> Result<Self> {
        let rt_owner = Self::make_rt(rt)?;
        let image = rt_owner.block_on(Self::open_lsmt_stack(upper_dir, lower_layers))?;
        Ok(Self {
            rt: rt_owner,
            image: tokio::sync::RwLock::new(ObdImage::Rw(image)),
            upper_dir: upper_dir.to_path_buf(),
            lower_layers: Mutex::new(lower_layers.to_vec()),
            virtual_size,
            sector_size,
            read_only: false,
        })
    }

    /// Open one or more sealed OverlayBD layers read-only (no upper directory created).
    pub fn open_read_only(
        lower_layers: &[PathBuf],
        sector_size: u32,
        rt: Option<Handle>,
    ) -> Result<Self> {
        ensure!(
            !lower_layers.is_empty(),
            "open_read_only requires at least one OverlayBD layer"
        );
        let rt_owner = Self::make_rt(rt)?;
        let (image, virtual_size) = rt_owner.block_on(async {
            let mut ro_files: Vec<Arc<dyn VirtualFile>> = Vec::with_capacity(lower_layers.len());
            for layer_path in lower_layers {
                let vf: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_ro(layer_path)?);
                ro_files.push(vf);
            }
            let ro_stack = open_files_ro(&ro_files)
                .await
                .context("open OverlayBD read-only stack")?;
            let sz = ro_stack.size().await?;
            Ok::<_, anyhow::Error>((ObdImage::Ro(Arc::new(ro_stack)), sz))
        })?;
        Ok(Self {
            rt: rt_owner,
            image: tokio::sync::RwLock::new(image),
            upper_dir: PathBuf::new(),
            lower_layers: Mutex::new(lower_layers.to_vec()),
            virtual_size,
            sector_size,
            read_only: true,
        })
    }

    /// Probe the virtual disk capacity (in bytes) of a sealed read-only OverlayBD layer file.
    pub fn probe_layer_virtual_size(layer_path: &Path) -> Result<u64> {
        let rt_owner = Self::make_rt(None)?;
        rt_owner.block_on(async {
            let vf: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_ro(layer_path)?);
            let ro = open_files_ro(&[vf])
                .await
                .with_context(|| format!("probe OverlayBD layer {}", layer_path.display()))?;
            ro.size().await
        })
    }

    /// Seal current upper to `dest_layer`, reset upper to a fresh empty layer, and restack
    /// on top of `[existing_lowers..., dest_layer]`.
    pub fn restack_upper(&self, dest_layer: &Path) -> Result<()> {
        self.export_snapshot_layer(dest_layer)?;
        let mut lowers = self.lower_layers.lock();
        lowers.push(dest_layer.to_path_buf());
        let new_lowers = lowers.clone();
        drop(lowers);

        self.rt.block_on(async {
            let mut guard = self.image.write().await;
            let data_path = self.upper_dir.join("upper.data");
            let index_path = self.upper_dir.join("upper.index");
            let _ = std::fs::remove_file(&data_path);
            let _ = std::fs::remove_file(&index_path);
            prepare_runtime_upper(
                &data_path,
                Some(index_path.as_path()),
                self.virtual_size,
                UpperMode::HybridLogStructured,
            )?;
            durable_path(&data_path)?;
            durable_path(&index_path)?;
            sync_dir(&self.upper_dir)?;
            *guard = ObdImage::Rw(Self::open_lsmt_stack(&self.upper_dir, &new_lowers).await?);
            Ok(())
        })
    }
}

impl BlockBackend for OverlayBdBackend {
    fn kind(&self) -> DiskBackendKind {
        DiskBackendKind::OverlayBd
    }
    fn capacity_bytes(&self) -> u64 {
        self.virtual_size
    }
    fn sector_size(&self) -> u32 {
        self.sector_size
    }
    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        ensure!(
            offset
                .checked_add(buf.len() as u64)
                .is_some_and(|e| e <= self.virtual_size),
            "OverlayBD read out of bounds"
        );
        self.rt.block_on(async {
            let img = self.image.read().await;
            let mut pos = 0usize;
            while pos < buf.len() {
                let cur_off = offset + pos as u64;
                let chunk = (buf.len() - pos).min(OBD_MAX_IO);
                let dst = &mut buf[pos..pos + chunk];
                if cur_off % 512 == 0 && chunk % 512 == 0 {
                    let n = img.read_at_into(cur_off, dst).await?;
                    ensure!(n == chunk, "short OverlayBD read: {n}/{chunk}");
                } else {
                    let aligned_start = (cur_off / 512) * 512;
                    let aligned_end = (cur_off + chunk as u64).div_ceil(512) * 512;
                    let tmp = img
                        .read_at(aligned_start, (aligned_end - aligned_start) as usize)
                        .await?;
                    let skip = (cur_off - aligned_start) as usize;
                    dst.copy_from_slice(&tmp[skip..skip + chunk]);
                }
                pos += chunk;
            }
            Ok(())
        })
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> Result<()> {
        ensure!(!self.read_only, "OverlayBD disk is read-only");
        if data.is_empty() {
            return Ok(());
        }
        ensure!(
            offset
                .checked_add(data.len() as u64)
                .is_some_and(|e| e <= self.virtual_size),
            "OverlayBD write out of bounds"
        );
        self.rt.block_on(async {
            let img_guard = self.image.write().await;
            let img = img_guard.as_rw()?;
            let mut pos = 0usize;
            while pos < data.len() {
                let cur_off = offset + pos as u64;
                let chunk = (data.len() - pos).min(OBD_MAX_IO);
                let src = &data[pos..pos + chunk];
                if cur_off % 512 == 0 && chunk % 512 == 0 {
                    let n = img.write_at(cur_off, src).await?;
                    ensure!(n == chunk, "short OverlayBD write: {n}/{chunk}");
                } else {
                    let aligned_start = (cur_off / 512) * 512;
                    let aligned_end = (cur_off + chunk as u64).div_ceil(512) * 512;
                    let mut blk = img
                        .read_at(aligned_start, (aligned_end - aligned_start) as usize)
                        .await?
                        .to_vec();
                    let skip = (cur_off - aligned_start) as usize;
                    blk[skip..skip + chunk].copy_from_slice(src);
                    let n = img.write_at(aligned_start, &blk).await?;
                    ensure!(n == blk.len(), "short OverlayBD RMW write");
                }
                pos += chunk;
            }
            Ok(())
        })
    }

    fn write_zeroes(&self, offset: u64, len: usize) -> Result<()> {
        let zeros = vec![0u8; len.min(OBD_MAX_IO)];
        let mut pos = 0usize;
        while pos < len {
            let chunk = (len - pos).min(zeros.len());
            self.write_at(offset + pos as u64, &zeros[..chunk])?;
            pos += chunk;
        }
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        if self.read_only {
            return Ok(());
        }
        self.rt.block_on(async {
            let img_guard = self.image.write().await;
            let img = img_guard.as_rw()?;
            img.sync().await?;
            durable_path(&self.upper_dir.join("upper.data"))?;
            durable_path(&self.upper_dir.join("upper.index"))?;
            Ok(())
        })
    }

    fn export_snapshot_layer(&self, dest_path: &Path) -> Result<()> {
        ensure!(!self.read_only, "cannot export upper layer from read-only OverlayBD disk");
        if let Some(parent) = dest_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        self.rt.block_on(async {
            let img_guard = self.image.write().await;
            let img = img_guard.as_rw()?;
            img.flush_for_checkpoint().await?;
            // Reserve target file exclusively (`O_CREAT | O_EXCL | O_NOFOLLOW`)
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(dest_path)?;
            let out: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_rw(dest_path, false)?);
            // Upstream `LSMTFile::commit_with_args` commits a single writable upper layer
            // (producing a true incremental delta layer without flattening lower read-only layers).
            if self.lower_layers.lock().is_empty() {
                img.commit_with_args(CommitArgs::new(out.clone())).await?;
            } else {
                let data_vf: Arc<dyn VirtualFile> =
                    Arc::new(LocalFile::open_rw(&self.upper_dir.join("upper.data"), false)?);
                let index_vf: Arc<dyn VirtualFile> =
                    Arc::new(LocalFile::open_rw(&self.upper_dir.join("upper.index"), false)?);
                let rw_upper = open_file_rw(data_vf, Some(index_vf))
                    .await
                    .context("re-open OverlayBD upper for incremental delta commit")?;
                rw_upper
                    .commit_with_args(CommitArgs::new(out.clone()))
                    .await?;
            }
            out.sync().await?;
            durable_path(dest_path)?;
            if let Some(p) = dest_path.parent() {
                sync_dir(p)?;
            }
            Ok(())
        })
    }
}

/// Import a raw disk image file into a sealed read-only OverlayBD base layer file.
pub fn import_raw_to_layer(raw_path: &Path, dest_layer: &Path, compression: &str) -> Result<u64> {
    let raw = File::open(raw_path)
        .with_context(|| format!("open raw image {}", raw_path.display()))?;
    let raw_size = raw.metadata()?.len();
    if raw_size == 0 || raw_size % 512 != 0 {
        bail!("raw disk size {raw_size} must be a non-zero multiple of 512 bytes");
    }
    let work_dir = dest_layer
        .parent()
        .context("dest_layer must have parent dir")?
        .join(format!(".import-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work_dir);

    let backend =
        OverlayBdBackend::create_and_open(&work_dir, &[], raw_size, 512, compression, None)?;

    let mut buf = vec![0u8; OBD_MAX_IO];
    const SUB_CHUNK: usize = 64 * 1024;
    let mut offset = 0u64;
    while offset < raw_size {
        let to_read = ((raw_size - offset) as usize).min(buf.len());
        raw.read_exact_at(&mut buf[..to_read], offset)?;
        let mut sub = 0usize;
        while sub < to_read {
            let sub_end = (sub + SUB_CHUNK).min(to_read);
            if buf[sub..sub_end].iter().any(|&b| b != 0) {
                backend.write_at(offset + sub as u64, &buf[sub..sub_end])?;
            }
            sub = sub_end;
        }
        offset += to_read as u64;
    }
    backend.flush()?;
    backend.export_snapshot_layer(dest_layer)?;
    let _ = std::fs::remove_dir_all(&work_dir);
    Ok(raw_size)
}

/// Create an empty sealed read-only OverlayBD base layer file of `capacity_bytes`.
pub fn create_empty_obd_disk(dest_layer: &Path, capacity_bytes: u64) -> Result<()> {
    ensure!(
        capacity_bytes > 0 && capacity_bytes % 512 == 0,
        "OverlayBD disk size {capacity_bytes} must be a non-zero multiple of 512 bytes"
    );
    if let Some(parent) = dest_layer.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let work_dir = dest_layer
        .parent()
        .context("dest_layer must have parent dir")?
        .join(format!(".obd-create-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work_dir);
    let backend =
        OverlayBdBackend::create_and_open(&work_dir, &[], capacity_bytes, 512, "none", None)?;
    backend.flush()?;
    backend.export_snapshot_layer(dest_layer)?;
    let _ = std::fs::remove_dir_all(&work_dir);
    Ok(())
}

/// Open an attached data `virtio-blk` disk according to `DiskMountSpec` (`Direct`, `ReadOnly`, or `Cow`).
///
/// `snap_lower_layers`, when non-empty, supplies ancestor snapshot layers (oldest -> newest) for
/// snapshotted OverlayBD data disks, or a single snapshot raw file path for snapshotted RawApfs disks.
pub fn open_data_disk(
    spec: &DiskMountSpec,
    run_dir: &Path,
    snap_lower_layers: &[PathBuf],
) -> Result<Arc<dyn BlockBackend>> {
    let backend_kind = spec.effective_backend();
    match backend_kind {
        DiskBackendKind::RawApfs => match spec.mode {
            DiskMountMode::Direct => {
                let b = RawApfsBackend::open_locked(&spec.source_path, false)?;
                Ok(Arc::new(b))
            }
            DiskMountMode::ReadOnly => {
                let path = snap_lower_layers
                    .last()
                    .unwrap_or(&spec.source_path);
                let b = RawApfsBackend::open_locked(path, true)?;
                Ok(Arc::new(b))
            }
            DiskMountMode::Cow => {
                let src = snap_lower_layers
                    .last()
                    .unwrap_or(&spec.source_path);
                let clone_path = run_dir.join(format!("data-{}.raw", spec.id));
                let b = if clone_path.exists() {
                    RawApfsBackend::open_locked(&clone_path, false)?
                } else {
                    apfs_clonefile(src, &clone_path)?;
                    RawApfsBackend::open_locked(&clone_path, false)?
                };
                Ok(Arc::new(b))
            }
        },
        DiskBackendKind::OverlayBd => {
            let mut lowers: Vec<PathBuf> = if !snap_lower_layers.is_empty() {
                snap_lower_layers.to_vec()
            } else if !spec.overlaybd_lower_layers.is_empty() {
                spec.overlaybd_lower_layers.clone()
            } else {
                vec![spec.source_path.clone()]
            };
            if lowers.is_empty() {
                lowers.push(spec.source_path.clone());
            }
            match spec.mode {
                DiskMountMode::ReadOnly => {
                    let b = OverlayBdBackend::open_read_only(&lowers, 512, None)?;
                    Ok(Arc::new(b))
                }
                DiskMountMode::Direct | DiskMountMode::Cow => {
                    let cap = OverlayBdBackend::probe_layer_virtual_size(&lowers[0])?;
                    let upper_dir = run_dir.join(format!("data-{}-upper", spec.id));
                    let b = OverlayBdBackend::create_and_open(
                        &upper_dir,
                        &lowers,
                        cap,
                        512,
                        "none",
                        None,
                    )?;
                    Ok(Arc::new(b))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_apfs_clone_is_isolated() {
        let dir = tempfile::tempdir().unwrap();
        let base_path = dir.path().join("base.raw");
        let base = RawApfsBackend::create(&base_path, 4 * 1024 * 1024).unwrap();
        base.write_at(4096, b"hello-macos-base").unwrap();
        base.flush().unwrap();
        assert_eq!(base.dirty_block_count(), 1);

        let clone_path = dir.path().join("fork1.raw");
        let fork = RawApfsBackend::clone_from(&base_path, &clone_path).unwrap();
        let mut buf = [0u8; 16];
        fork.read_at(4096, &mut buf).unwrap();
        assert_eq!(&buf, b"hello-macos-base");

        fork.write_at(4096, b"fork1-mutated!!!").unwrap();
        fork.flush().unwrap();

        base.read_at(4096, &mut buf).unwrap();
        assert_eq!(&buf, b"hello-macos-base");
    }

    #[test]
    fn overlaybd_multilayer_cow_fork_and_large_io_chunking() {
        let dir = tempfile::tempdir().unwrap();
        let cap = 16 * 1024 * 1024; // 16 MiB

        // 1. Base VM writes across > 4 MiB boundary (6 MiB single write tests chunking!)
        let base_upper = dir.path().join("base-upper");
        let base =
            OverlayBdBackend::create_and_open(&base_upper, &[], cap, 512, "none", None).unwrap();
        let big_pattern: Vec<u8> = (0..(6 * 1024 * 1024))
            .map(|i| ((i * 31) & 0xff) as u8)
            .collect();
        base.write_at(512 * 1024, &big_pattern).unwrap();
        base.flush().unwrap();

        let snap0 = dir.path().join("snap0.obd");
        base.export_snapshot_layer(&snap0).unwrap();

        // 2. Two independent COW forks stacked on snap0
        let fork_a = OverlayBdBackend::create_and_open(
            &dir.path().join("fork-a"),
            std::slice::from_ref(&snap0),
            cap,
            512,
            "none",
            None,
        )
        .unwrap();
        let fork_b = OverlayBdBackend::create_and_open(
            &dir.path().join("fork-b"),
            std::slice::from_ref(&snap0),
            cap,
            512,
            "none",
            None,
        )
        .unwrap();

        let mut verify = vec![0u8; 6 * 1024 * 1024];
        fork_a.read_at(512 * 1024, &mut verify).unwrap();
        assert_eq!(verify, big_pattern);

        fork_a.write_at(512 * 1024, b"FORK_A_OVERRIDE!").unwrap();
        fork_a.flush().unwrap();

        // fork_b must still see the untouched base layer
        let mut b_head = [0u8; 16];
        fork_b.read_at(512 * 1024, &mut b_head).unwrap();
        assert_eq!(&b_head, &big_pattern[..16]);

        // Read-only OverlayBD stack rejects writes and serves reads cleanly
        let ro = OverlayBdBackend::open_read_only(std::slice::from_ref(&snap0), 512, None).unwrap();
        assert!(ro.is_read_only());
        assert_eq!(ro.capacity_bytes(), cap);
        let mut ro_head = [0u8; 16];
        ro.read_at(512 * 1024, &mut ro_head).unwrap();
        assert_eq!(&ro_head, &big_pattern[..16]);
        assert!(ro.write_at(0, &[1u8; 512]).is_err());
    }

    #[test]
    fn raw_apfs_flock_contention_and_discard() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vol.raw");
        let _init = RawApfsBackend::create(&path, 1024 * 1024).unwrap();
        drop(_init);

        // Two shared RO locks succeed concurrently
        let ro1 = RawApfsBackend::open_locked(&path, true).unwrap();
        let ro2 = RawApfsBackend::open_locked(&path, true).unwrap();
        assert!(ro1.is_read_only());
        assert!(ro1.write_at(0, &[1; 512]).is_err());
        // Exclusive RW lock fails while RO locks are held
        assert!(RawApfsBackend::open_locked(&path, false).is_err());
        drop(ro1);
        drop(ro2);

        // Exclusive RW lock succeeds once RO locks are dropped; second RW lock fails
        let rw1 = RawApfsBackend::open_locked(&path, false).unwrap();
        assert!(RawApfsBackend::open_locked(&path, false).is_err());
        assert!(RawApfsBackend::open_locked(&path, true).is_err());

        rw1.write_at(0, &[0xAB; 4096]).unwrap();
        rw1.discard(0, 4096).unwrap();
        let mut buf = [0xFFu8; 4096];
        rw1.read_at(0, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0));
    }

    #[test]
    fn open_data_disk_raw_cow_and_obd_cow() {
        let dir = tempfile::tempdir().unwrap();
        let raw_src = dir.path().join("data.raw");
        {
            let b = RawApfsBackend::create(&raw_src, 2 * 1024 * 1024).unwrap();
            b.write_at(0, b"ORIGINAL_DATA___").unwrap();
            b.flush().unwrap();
        }
        let spec = DiskMountSpec {
            id: "d1".into(),
            source_path: raw_src.clone(),
            guest_path: Some(PathBuf::from("/mnt/d1")),
            backend: Some(DiskBackendKind::RawApfs),
            mode: DiskMountMode::Cow,
            snapshot: false,
            fs_type: None,
            overlaybd_lower_layers: Vec::new(),
        };
        let run1 = dir.path().join("run1");
        std::fs::create_dir_all(&run1).unwrap();
        let disk = open_data_disk(&spec, &run1, &[]).unwrap();
        disk.write_at(0, b"MUTATED_BY_COW!!").unwrap();
        disk.flush().unwrap();

        let orig = RawApfsBackend::open(&raw_src, true).unwrap();
        let mut orig_buf = [0u8; 16];
        orig.read_at(0, &mut orig_buf).unwrap();
        assert_eq!(&orig_buf, b"ORIGINAL_DATA___");

        let obd_src = dir.path().join("base.obd");
        create_empty_obd_disk(&obd_src, 4 * 1024 * 1024).unwrap();
        let obd_spec = DiskMountSpec {
            id: "obd1".into(),
            source_path: obd_src,
            guest_path: None,
            backend: None,
            mode: DiskMountMode::Cow,
            snapshot: false,
            fs_type: None,
            overlaybd_lower_layers: Vec::new(),
        };
        let run2 = dir.path().join("run2");
        std::fs::create_dir_all(&run2).unwrap();
        let obd_disk = open_data_disk(&obd_spec, &run2, &[]).unwrap();
        assert_eq!(obd_disk.kind(), DiskBackendKind::OverlayBd);
        assert_eq!(obd_disk.capacity_bytes(), 4 * 1024 * 1024);
    }
}
