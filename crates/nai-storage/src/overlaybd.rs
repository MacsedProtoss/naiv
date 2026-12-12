use crate::{durable_path, sync_dir, BlockBackend, OBD_MAX_IO};
use anyhow::{bail, ensure, Context, Result};
use nai_protocol::DiskBackendKind;
use ::overlaybd::{
    backend::local::LocalFile,
    config::UpperMode,
    helper::prepare_runtime_upper,
    index_file::{
        open_file_rw, open_files_ro, stack_files, CommitArgs, LSMTFile, LSMTReadOnlyFile,
    },
    virtual_file::VirtualFile,
    zfile::{is_zfile, zfile_open_ro_vfile, CompressArgs, CompressOptions, ZFileCompactWriter},
};
use parking_lot::Mutex;
use std::fs::{File, OpenOptions};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::runtime::{Handle, Runtime};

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

/// Export compression codec using upstream OverlayBD `zfile` (`ZFileCompactWriter`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ObdCompression {
    None,
    Lz4,
    Zstd,
}

impl ObdCompression {
    fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "none" | "raw" => Ok(Self::None),
            "lz4" => Ok(Self::Lz4),
            "zstd" => Ok(Self::Zstd),
            other => bail!(
                "unsupported OverlayBD zfile compression `{other}` (expected none, lz4, or zstd)"
            ),
        }
    }

    async fn make_commit_args(self, out: Arc<dyn VirtualFile>) -> Result<CommitArgs> {
        // 16 KiB zfile block size aligns 1:1 with Apple Silicon ARM64 guest pages
        // (zero extra read amplification) while improving zstd compression ratio ~15-25%
        // over 4 KiB blocks.
        const ZFILE_BLOCK_SIZE: u32 = 16 * 1024;
        let algo = match self {
            Self::None => return Ok(CommitArgs::new(out)),
            Self::Lz4 => CompressOptions::LZ4,
            Self::Zstd => CompressOptions::ZSTD,
        };
        let mut args = CompressArgs::new(CompressOptions::new(algo, ZFILE_BLOCK_SIZE, 0));
        args.workers = std::thread::available_parallelism()
            .map(|n| n.get().min(4))
            .unwrap_or(1);
        let writer = ZFileCompactWriter::new(out, &args).await?;
        Ok(CommitArgs::from_writer(Arc::new(writer)))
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
    export_compression: ObdCompression,
}

impl OverlayBdBackend {
    async fn open_ro_layer(path: &Path) -> Result<Arc<dyn VirtualFile>> {
        let vf: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_ro(path)?);
        if is_zfile(vf.clone()).await? == 1 {
            return zfile_open_ro_vfile(vf, false)
                .await
                .with_context(|| format!("open zfile OverlayBD layer {}", path.display()));
        }
        Ok(vf)
    }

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
            ro_files.push(Self::open_ro_layer(layer_path).await?);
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
        compression: &str,
        rt: Option<Handle>,
    ) -> Result<Self> {
        let export_compression = ObdCompression::parse(compression)?;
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
            export_compression,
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
            export_compression: ObdCompression::None,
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
                ro_files.push(Self::open_ro_layer(layer_path).await?);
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
            export_compression: ObdCompression::None,
        })
    }

    /// Probe the virtual disk capacity (in bytes) of a sealed read-only OverlayBD layer file.
    pub fn probe_layer_virtual_size(layer_path: &Path) -> Result<u64> {
        let rt_owner = Self::make_rt(None)?;
        rt_owner.block_on(async {
            let vf = Self::open_ro_layer(layer_path).await?;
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
        // `LSMTFile::discard_range()` records zeroed index mappings without writing
        // physical zero bytes and guarantees zero readback (shadowing lower layers).
        self.discard(offset, len)
    }

    fn discard(&self, offset: u64, len: usize) -> Result<()> {
        ensure!(!self.read_only, "OverlayBD disk is read-only");
        if len == 0 {
            return Ok(());
        }
        let end = offset
            .checked_add(len as u64)
            .filter(|&e| e <= self.virtual_size)
            .context("OverlayBD discard out of bounds")?;

        // `LSMTFile::discard_range` requires 512-byte alignment.
        let aligned_start = offset.div_ceil(512) * 512;
        let aligned_end = (end / 512) * 512;

        if aligned_start >= aligned_end {
            let zeros = vec![0u8; len];
            return self.write_at(offset, &zeros);
        }

        if offset < aligned_start {
            let head = (aligned_start - offset) as usize;
            let zeros = vec![0u8; head];
            self.write_at(offset, &zeros)?;
        }

        self.rt.block_on(async {
            let img_guard = self.image.write().await;
            let img = img_guard.as_rw()?;
            img.discard_range(aligned_start, aligned_end - aligned_start)
                .await
        })?;

        if aligned_end < end {
            let tail = (end - aligned_end) as usize;
            let zeros = vec![0u8; tail];
            self.write_at(aligned_end, &zeros)?;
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
            let commit_args = self
                .export_compression
                .make_commit_args(out.clone())
                .await?;
            // Upstream `LSMTFile::commit_with_args` commits a single writable upper layer
            // (producing a true incremental delta layer without flattening lower read-only layers).
            if self.lower_layers.lock().is_empty() {
                img.commit_with_args(commit_args).await?;
            } else {
                let data_vf: Arc<dyn VirtualFile> =
                    Arc::new(LocalFile::open_rw(&self.upper_dir.join("upper.data"), false)?);
                let index_vf: Arc<dyn VirtualFile> =
                    Arc::new(LocalFile::open_rw(&self.upper_dir.join("upper.index"), false)?);
                let rw_upper = open_file_rw(data_vf, Some(index_vf))
                    .await
                    .context("re-open OverlayBD upper for incremental delta commit")?;
                rw_upper.commit_with_args(commit_args).await?;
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

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(ro.discard(0, 512).is_err());
    }

    #[test]
    fn overlaybd_discard_and_write_zeroes_avoid_zero_bloat() {
        let dir = tempfile::tempdir().unwrap();
        let cap = 8 * 1024 * 1024; // 8 MiB

        // Base layer with 2 MiB of non-zero data at offset 1 MiB.
        let base_upper = dir.path().join("base-upper");
        let base =
            OverlayBdBackend::create_and_open(&base_upper, &[], cap, 512, "none", None).unwrap();
        let payload = vec![0xA5u8; 2 * 1024 * 1024];
        base.write_at(1024 * 1024, &payload).unwrap();
        base.flush().unwrap();
        let base_layer = dir.path().join("base.obd");
        base.export_snapshot_layer(&base_layer).unwrap();

        // Stacked COW child discards 1 MiB and write_zeroes 512 KiB over the lower layer.
        let child_upper = dir.path().join("child-upper");
        let child = OverlayBdBackend::create_and_open(
            &child_upper,
            std::slice::from_ref(&base_layer),
            cap,
            512,
            "none",
            None,
        )
        .unwrap();

        let upper_data_before = std::fs::metadata(child_upper.join("upper.data"))
            .unwrap()
            .len();

        // 1 MiB aligned discard + 512 KiB aligned write_zeroes
        child.discard(1024 * 1024, 1024 * 1024).unwrap();
        child.write_zeroes(2 * 1024 * 1024, 512 * 1024).unwrap();
        // Unaligned sub-sector write_zeroes edge case inside the remaining 512 KiB
        child
            .write_zeroes(2 * 1024 * 1024 + 512 * 1024 + 100, 200)
            .unwrap();
        child.flush().unwrap();

        let upper_data_after = std::fs::metadata(child_upper.join("upper.data"))
            .unwrap()
            .len();
        // Aligned discard/write_zeroes must NOT write 1.5 MiB of physical zero bytes to upper.data.
        assert!(
            upper_data_after - upper_data_before < 64 * 1024,
            "upper.data grew unexpectedly from {upper_data_before} to {upper_data_after}"
        );

        // Readback verification on live child
        let mut buf = vec![0xFFu8; 2 * 1024 * 1024];
        child.read_at(1024 * 1024, &mut buf).unwrap();
        assert!(buf[..(1536 * 1024)].iter().all(|&b| b == 0));
        assert!(buf[(1536 * 1024)..(1536 * 1024 + 100)]
            .iter()
            .all(|&b| b == 0xA5));
        assert!(buf[(1536 * 1024 + 100)..(1536 * 1024 + 300)]
            .iter()
            .all(|&b| b == 0));
        assert!(buf[(1536 * 1024 + 300)..].iter().all(|&b| b == 0xA5));

        // Export incremental delta layer: zeroed mappings take zero physical payload bytes!
        let delta_layer = dir.path().join("delta.obd");
        child.export_snapshot_layer(&delta_layer).unwrap();
        let delta_size = std::fs::metadata(&delta_layer).unwrap().len();
        assert!(
            delta_size < 64 * 1024,
            "exported delta layer bloated to {delta_size} bytes"
        );

        // Re-open [base, delta] read-only and verify discarded range still shadows base as zeros.
        let ro =
            OverlayBdBackend::open_read_only(&[base_layer.clone(), delta_layer], 512, None).unwrap();
        let mut ro_buf = vec![0xFFu8; 2 * 1024 * 1024];
        ro.read_at(1024 * 1024, &mut ro_buf).unwrap();
        assert_eq!(ro_buf, buf);
    }

    #[test]
    fn overlaybd_zfile_compression_roundtrip_zstd_and_lz4() {
        let dir = tempfile::tempdir().unwrap();
        let cap = 4 * 1024 * 1024; // 4 MiB
        let raw_path = dir.path().join("disk.raw");

        // Build a 4 MiB raw disk with 2 MiB of highly compressible non-zero data + 2 MiB zeros.
        let mut raw_data = vec![0u8; cap as usize];
        for (i, chunk) in raw_data[..2 * 1024 * 1024].chunks_mut(64).enumerate() {
            let line = format!("naiOS-zfile-block-{i:08x}-padding-0123456789abcdef-naiOS-01234567");
            chunk.copy_from_slice(&line.as_bytes()[..64]);
        }
        std::fs::write(&raw_path, &raw_data).unwrap();

        let raw_layer = dir.path().join("raw.obd");
        let zstd_layer = dir.path().join("zstd.obd");
        let lz4_layer = dir.path().join("lz4.obd");

        assert_eq!(import_raw_to_layer(&raw_path, &raw_layer, "none").unwrap(), cap);
        assert_eq!(import_raw_to_layer(&raw_path, &zstd_layer, "zstd").unwrap(), cap);
        assert_eq!(import_raw_to_layer(&raw_path, &lz4_layer, "lz4").unwrap(), cap);

        // Verify authentic upstream OverlayBD ZFile magic header.
        let zfile_magic = b"ZFile\0\x01\0";
        assert_eq!(&std::fs::read(&zstd_layer).unwrap()[..8], zfile_magic);
        assert_eq!(&std::fs::read(&lz4_layer).unwrap()[..8], zfile_magic);
        assert_ne!(&std::fs::read(&raw_layer).unwrap()[..8], zfile_magic);

        let raw_len = std::fs::metadata(&raw_layer).unwrap().len();
        let zstd_len = std::fs::metadata(&zstd_layer).unwrap().len();
        let lz4_len = std::fs::metadata(&lz4_layer).unwrap().len();
        assert!(
            zstd_len < raw_len / 5,
            "expected zstd zfile ({zstd_len}) << raw ({raw_len})"
        );
        assert!(
            lz4_len < raw_len / 3,
            "expected lz4 zfile ({lz4_len}) << raw ({raw_len})"
        );

        // Verify probe_layer_virtual_size, open_read_only, and stacked COW over zfile layers.
        for layer in [&zstd_layer, &lz4_layer] {
            assert_eq!(OverlayBdBackend::probe_layer_virtual_size(layer).unwrap(), cap);

            let ro = OverlayBdBackend::open_read_only(std::slice::from_ref(layer), 512, None).unwrap();
            let mut readback = vec![0u8; cap as usize];
            ro.read_at(0, &mut readback).unwrap();
            assert_eq!(readback, raw_data);

            let upper_dir = dir.path().join(format!("upper-{}", layer.file_name().unwrap().to_string_lossy()));
            let cow = OverlayBdBackend::create_and_open(
                &upper_dir,
                std::slice::from_ref(layer),
                cap,
                512,
                "zstd",
                None,
            )
            .unwrap();
            cow.write_at(4096, b"COW_OVER_ZFILE!").unwrap();
            cow.flush().unwrap();

            let delta = dir.path().join(format!("delta-{}.obd", layer.file_name().unwrap().to_string_lossy()));
            cow.export_snapshot_layer(&delta).unwrap();
            assert_eq!(&std::fs::read(&delta).unwrap()[..8], zfile_magic);

            let stacked_ro =
                OverlayBdBackend::open_read_only(&[layer.clone(), delta], 512, None).unwrap();
            let mut head = [0u8; 15];
            stacked_ro.read_at(4096, &mut head).unwrap();
            assert_eq!(&head, b"COW_OVER_ZFILE!");
        }
    }
}
