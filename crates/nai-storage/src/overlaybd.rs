use crate::lazy_oci::{is_oci_uri, open_lazy_oci_layers, LazyOciConfig};
use crate::lazy_remote::{
    is_http_uri, is_s3_uri, open_lazy_http_layers, open_lazy_s3_layers, LazyHttpConfig,
    LazyS3Config,
};
use crate::storaged_proto::{StorageDaemonClient, StorageDaemonRoStack};
use crate::{durable_path, sync_dir, BlockBackend, OBD_MAX_IO};
use ::overlaybd::backend::cache::CachedFile;
use ::overlaybd::backend::switch::SwitchFile;
use anyhow::{bail, ensure, Context, Result};
use nai_protocol::DiskBackendKind;
use ::overlaybd::{
    backend::local::LocalFile,
    config::UpperMode,
    format::NO_PHYSICAL_OFFSET,
    helper::prepare_runtime_upper,
    index::{LogIndex, Segment, SegmentMapping},
    index_file::{
        compact_to, open_file_rw, open_files_ro, stack_files, CommitArgs, LSMTFile,
        LSMTReadOnlyFile,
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
    /// Read-shared / Write-local split backed by `nai-storaged`:
    /// - `upper`: per-VM writable `LSMTFile` directly on local APFS (zero write IPC)
    /// - `lower`: node-shared read-only lower stack over UDS + mmap shm slots
    SplitDaemon {
        upper: Arc<LSMTFile>,
        lower: Arc<StorageDaemonRoStack>,
    },
    /// Read-only stack served directly by `nai-storaged` (no writable upper).
    DaemonRo(Arc<StorageDaemonRoStack>),
}

async fn read_split_daemon(
    upper: &Arc<LSMTFile>,
    lower: &Arc<StorageDaemonRoStack>,
    offset: u64,
    dst: &mut [u8],
) -> Result<usize> {
    const ALIGN: u64 = 512;
    if dst.is_empty() {
        return Ok(0);
    }
    let end = offset.saturating_add(dst.len() as u64);
    let start_blk = offset / ALIGN;
    let end_blk = end.div_ceil(ALIGN);
    let blk_count = (end_blk - start_blk) as u32;

    let upper_segs = {
        let idx = upper.index();
        let guard = idx.read().await;
        let mut segs = Vec::new();
        guard
            .upper
            .lookup(Segment::new(start_blk, blk_count), &mut segs);
        segs
    };

    // Fast path 1: 100% untouched by this VM -> single zero-copy shm read from nai-storaged.
    if upper_segs.is_empty() {
        return lower.read_at_into(offset, dst).await;
    }

    // Fast path 2: 100% covered by local upper (written or discarded/zeroed) -> ZERO IPC.
    if upper_segs.len() == 1
        && upper_segs[0].offset() <= start_blk
        && upper_segs[0].end() >= end_blk
    {
        return upper.read_at_into(offset, dst).await;
    }

    // General mixed case: read gaps from nai-storaged and present spans from local upper.
    let mut cursor = offset;
    let mut total_read = 0usize;
    for m in upper_segs {
        let seg_start = (m.offset() * ALIGN).max(offset);
        let seg_end = (m.end() * ALIGN).min(end);
        if seg_start > cursor {
            let gap_len = (seg_start - cursor) as usize;
            let dst_off = (cursor - offset) as usize;
            let n = lower
                .read_at_into(cursor, &mut dst[dst_off..dst_off + gap_len])
                .await?;
            total_read += n;
            if n < gap_len {
                return Ok(total_read);
            }
            cursor = seg_start;
        }
        if seg_end > cursor {
            let span_len = (seg_end - cursor) as usize;
            let dst_off = (cursor - offset) as usize;
            let n = upper
                .read_at_into(cursor, &mut dst[dst_off..dst_off + span_len])
                .await?;
            total_read += n;
            if n < span_len {
                return Ok(total_read);
            }
            cursor = seg_end;
        }
    }
    if cursor < end {
        let tail_len = (end - cursor) as usize;
        let dst_off = (cursor - offset) as usize;
        let n = lower
            .read_at_into(cursor, &mut dst[dst_off..dst_off + tail_len])
            .await?;
        total_read += n;
    }
    Ok(total_read)
}

impl ObdImage {
    async fn read_at_into(&self, offset: u64, dst: &mut [u8]) -> Result<usize> {
        match self {
            Self::Rw(f) => f.read_at_into(offset, dst).await,
            Self::Ro(f) => f.read_at_into(offset, dst).await,
            Self::SplitDaemon { upper, lower } => read_split_daemon(upper, lower, offset, dst).await,
            Self::DaemonRo(lower) => lower.read_at_into(offset, dst).await,
        }
    }

    async fn read_at(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        match self {
            Self::Rw(f) => Ok(f.read_at(offset, len).await?.to_vec()),
            Self::Ro(f) => Ok(f.read_at(offset, len).await?.to_vec()),
            Self::SplitDaemon { upper, lower } => {
                let mut buf = vec![0u8; len];
                let n = read_split_daemon(upper, lower, offset, &mut buf).await?;
                buf.truncate(n);
                Ok(buf)
            }
            Self::DaemonRo(lower) => {
                let mut buf = vec![0u8; len];
                let n = lower.read_at_into(offset, &mut buf).await?;
                buf.truncate(n);
                Ok(buf)
            }
        }
    }

    fn as_rw(&self) -> Result<&Arc<LSMTFile>> {
        match self {
            Self::Rw(f) | Self::SplitDaemon { upper: f, .. } => Ok(f),
            Self::Ro(_) | Self::DaemonRo(_) => bail!("OverlayBD disk is read-only"),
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
        let workers = std::thread::available_parallelism()
            .map(|n| n.get().min(12))
            .unwrap_or(1);
        let mut commit_args = match self {
            Self::None => CommitArgs::new(out),
            Self::Lz4 | Self::Zstd => {
                let algo = match self {
                    Self::Lz4 => CompressOptions::LZ4,
                    Self::Zstd => CompressOptions::ZSTD,
                    Self::None => unreachable!(),
                };
                let mut args = CompressArgs::new(CompressOptions::new(algo, ZFILE_BLOCK_SIZE, 0));
                args.workers = workers;
                let writer = ZFileCompactWriter::new(out, &args).await?;
                CommitArgs::from_writer(Arc::new(writer))
            }
        };
        commit_args.concurrency = workers.clamp(2, 16);
        Ok(commit_args)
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
    oci_cached_files: Vec<Arc<CachedFile>>,
    remote_layers: Vec<Arc<dyn VirtualFile>>,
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
            oci_cached_files: Vec::new(),
            remote_layers: Vec::new(),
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
            oci_cached_files: Vec::new(),
            remote_layers: Vec::new(),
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
            oci_cached_files: Vec::new(),
            remote_layers: Vec::new(),
        })
    }

    /// Open a remote `oci://` OverlayBD layer stack lazily via upstream `RegistryFsV2` and `CachedFs`.
    pub fn open_oci(
        config: LazyOciConfig,
        upper_dir: Option<&Path>,
        read_only: bool,
        sector_size: u32,
        rt: Option<Handle>,
    ) -> Result<Self> {
        let rt_owner = Self::make_rt(rt)?;
        let (layer_vfs, cached_files) = rt_owner.block_on(open_lazy_oci_layers(config))?;
        Self::finish_open_remote_stack(rt_owner, layer_vfs, cached_files, upper_dir, read_only, sector_size)
    }

    /// Open one or more remote `s3://` / `oss://` OverlayBD layers lazily via upstream
    /// `OssBackend` and `CachedFs`.
    pub fn open_s3(
        urls: &[String],
        config: LazyS3Config,
        upper_dir: Option<&Path>,
        read_only: bool,
        sector_size: u32,
        rt: Option<Handle>,
    ) -> Result<Self> {
        let rt_owner = Self::make_rt(rt)?;
        let (layer_vfs, cached_files) = rt_owner.block_on(open_lazy_s3_layers(urls, &config))?;
        Self::finish_open_remote_stack(rt_owner, layer_vfs, cached_files, upper_dir, read_only, sector_size)
    }

    /// Open one or more remote `http://` / `https://` OverlayBD layers lazily via HTTP `Range`
    /// and upstream `CachedFs`.
    pub fn open_http(
        urls: &[String],
        config: LazyHttpConfig,
        upper_dir: Option<&Path>,
        read_only: bool,
        sector_size: u32,
        rt: Option<Handle>,
    ) -> Result<Self> {
        let rt_owner = Self::make_rt(rt)?;
        let (layer_vfs, cached_files) = rt_owner.block_on(open_lazy_http_layers(urls, &config))?;
        Self::finish_open_remote_stack(rt_owner, layer_vfs, cached_files, upper_dir, read_only, sector_size)
    }

    /// Open an ordered stack of lower layers where entries may be `oci://`, `s3://`, `oss://`,
    /// `http://`, `https://`, or local `.obd` file paths.
    pub fn open_remote(
        layer_specs: &[String],
        cache_dir: &Path,
        upper_dir: Option<&Path>,
        read_only: bool,
        sector_size: u32,
        rt: Option<Handle>,
    ) -> Result<Self> {
        ensure!(
            !layer_specs.is_empty(),
            "open_remote requires at least one layer URI or path"
        );
        let rt_owner = Self::make_rt(rt)?;
        let s3_cfg = LazyS3Config::from_env(cache_dir.join("s3"));
        let http_cfg = LazyHttpConfig::from_env(cache_dir.join("http"));

        let (layer_vfs, cached_files) = rt_owner.block_on(async {
            let mut vfs: Vec<Arc<dyn VirtualFile>> = Vec::new();
            let mut cached: Vec<Arc<CachedFile>> = Vec::new();
            for spec in layer_specs {
                let s = spec.trim();
                if is_oci_uri(s) {
                    let (mut lv, mut cf) =
                        open_lazy_oci_layers(LazyOciConfig::new(s, cache_dir.join("oci"))).await?;
                    vfs.append(&mut lv);
                    cached.append(&mut cf);
                } else if is_s3_uri(s) {
                    let (mut lv, mut cf) =
                        open_lazy_s3_layers(&[s.to_string()], &s3_cfg).await?;
                    vfs.append(&mut lv);
                    cached.append(&mut cf);
                } else if is_http_uri(s) {
                    let (mut lv, mut cf) =
                        open_lazy_http_layers(&[s.to_string()], &http_cfg).await?;
                    vfs.append(&mut lv);
                    cached.append(&mut cf);
                } else {
                    vfs.push(Self::open_ro_layer(Path::new(s)).await?);
                }
            }
            Ok::<_, anyhow::Error>((vfs, cached))
        })?;

        Self::finish_open_remote_stack(rt_owner, layer_vfs, cached_files, upper_dir, read_only, sector_size)
    }

    fn finish_open_remote_stack(
        rt_owner: RtOwner,
        layer_vfs: Vec<Arc<dyn VirtualFile>>,
        cached_files: Vec<Arc<CachedFile>>,
        upper_dir: Option<&Path>,
        read_only: bool,
        sector_size: u32,
    ) -> Result<Self> {
        let (image, virtual_size) = rt_owner.block_on(async {
            let ro_stack = open_files_ro(&layer_vfs)
                .await
                .context("open OverlayBD read-only stack over remote layers")?;
            let vsize = ro_stack.size().await?;
            if read_only {
                return Ok::<_, anyhow::Error>((ObdImage::Ro(Arc::new(ro_stack)), vsize));
            }
            let udir = upper_dir.context("writable remote OverlayBD mode requires upper_dir")?;
            std::fs::create_dir_all(udir)?;
            let (data_path, index_path) = (udir.join("upper.data"), udir.join("upper.index"));
            if !data_path.exists() {
                prepare_runtime_upper(
                    &data_path,
                    Some(index_path.as_path()),
                    vsize,
                    UpperMode::HybridLogStructured,
                )?;
                durable_path(&data_path)?;
                durable_path(&index_path)?;
                sync_dir(udir)?;
            }
            let data_vf: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_rw(data_path, false)?);
            let index_vf: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_rw(index_path, false)?);
            let rw_upper = open_file_rw(data_vf, Some(index_vf)).await?;
            let stacked = stack_files(&rw_upper, &ro_stack, false).await?;
            Ok((ObdImage::Rw(Arc::new(stacked)), vsize))
        })?;
        Ok(Self {
            rt: rt_owner,
            image: tokio::sync::RwLock::new(image),
            upper_dir: upper_dir.map(Path::to_path_buf).unwrap_or_default(),
            lower_layers: Mutex::new(Vec::new()),
            virtual_size,
            sector_size,
            read_only,
            export_compression: ObdCompression::Zstd,
            oci_cached_files: cached_files,
            remote_layers: layer_vfs,
        })
    }

    /// Open a read-shared / write-local OverlayBD disk stack backed by a node-level `nai-storaged`
    /// daemon (`storaged_sock`):
    /// - Read-only lower layers (`layer_specs`, bottom -> top) are shared across all VMs on the
    ///   node inside `nai-storaged`'s singleton `FileCacheBackend` and read zero-copy over
    ///   `mmap` shared-memory slots.
    /// - When `!read_only`, each VM keeps its own writable `upper.data` / `upper.index` directly
    ///   on local APFS (`upper_dir`) with zero IPC on writes, flushes, discards, or snapshot exports.
    pub fn open_remote_via_daemon(
        storaged_sock: &Path,
        layer_specs: &[String],
        upper_dir: Option<&Path>,
        read_only: bool,
        sector_size: u32,
        rt: Option<Handle>,
    ) -> Result<Self> {
        Self::open_remote_via_daemon_with_device(
            storaged_sock,
            layer_specs,
            upper_dir,
            read_only,
            sector_size,
            rt,
            None,
        )
    }

    /// Variant of [`Self::open_remote_via_daemon`] that associates the opened read-only stack with
    /// `device_key` (typically `vm_id`) so `nai-storaged`'s boot-storm `download_gate` defers
    /// background prefetch until `nai-manager` sends `NotifyVmReady(device_key)`.
    pub fn open_remote_via_daemon_with_device(
        storaged_sock: &Path,
        layer_specs: &[String],
        upper_dir: Option<&Path>,
        read_only: bool,
        sector_size: u32,
        rt: Option<Handle>,
        device_key: Option<&str>,
    ) -> Result<Self> {
        ensure!(
            !layer_specs.is_empty(),
            "open_remote_via_daemon requires at least one layer URI or path"
        );
        let rt_owner = Self::make_rt(rt)?;
        let (image, virtual_size) = rt_owner.block_on(async {
            let client = StorageDaemonClient::connect(storaged_sock).await?;
            let ro_stack = Arc::new(
                client
                    .open_ro_stack_with_device(layer_specs, device_key)
                    .await?,
            );
            let vsize = ro_stack.virtual_size();
            tracing::info!(
                socket = %storaged_sock.display(),
                stack_id = ro_stack.stack_id(),
                stack_key = %ro_stack.stack_key(),
                device_key = ?device_key,
                reused = ro_stack.reused(),
                virtual_size = vsize,
                "connected OverlayBdBackend to node-level nai-storaged"
            );
            if read_only {
                return Ok::<_, anyhow::Error>((ObdImage::DaemonRo(ro_stack), vsize));
            }
            let udir = upper_dir.context("writable daemon OverlayBD mode requires upper_dir")?;
            std::fs::create_dir_all(udir)?;
            let (data_path, index_path) = (udir.join("upper.data"), udir.join("upper.index"));
            if !data_path.exists() {
                prepare_runtime_upper(
                    &data_path,
                    Some(index_path.as_path()),
                    vsize,
                    UpperMode::HybridLogStructured,
                )?;
                durable_path(&data_path)?;
                durable_path(&index_path)?;
                sync_dir(udir)?;
            }
            let data_vf: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_rw(data_path, false)?);
            let index_vf: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_rw(index_path, false)?);
            let rw_upper = Arc::new(open_file_rw(data_vf, Some(index_vf)).await?);
            Ok((
                ObdImage::SplitDaemon {
                    upper: rw_upper,
                    lower: ro_stack,
                },
                vsize,
            ))
        })?;

        Ok(Self {
            rt: rt_owner,
            image: tokio::sync::RwLock::new(image),
            upper_dir: upper_dir.map(Path::to_path_buf).unwrap_or_default(),
            lower_layers: Mutex::new(Vec::new()),
            virtual_size,
            sector_size,
            read_only,
            export_compression: ObdCompression::Zstd,
            oci_cached_files: Vec::new(),
            remote_layers: Vec::new(),
        })
    }

    /// Number of remote/lower layers tracked for live `SwitchFile` hot-swapping.
    pub fn remote_layer_count(&self) -> usize {
        self.remote_layers.len()
    }

    /// Hot-swap a running remote lower layer (0 = bottom-most) to a local sealed `.obd` / `.zstd.obd`
    /// file using upstream `overlaybd::backend::switch::SwitchFile::set_switch_file`.
    /// All subsequent reads go directly to local disk with zero VM downtime.
    pub fn switch_layer_to_local(
        &self,
        layer_index: usize,
        local_path: impl AsRef<Path>,
    ) -> Result<()> {
        let vf = self
            .remote_layers
            .get(layer_index)
            .with_context(|| {
                format!(
                    "remote layer index {layer_index} out of bounds (len={})",
                    self.remote_layers.len()
                )
            })?;
        let switch = vf
            .as_any()
            .and_then(|a| a.downcast_ref::<SwitchFile>())
            .with_context(|| format!("layer {layer_index} is not backed by SwitchFile"))?;
        let path = local_path.as_ref().to_path_buf();
        self.rt.block_on(switch.set_switch_file(&path))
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
        ensure!(self.oci_cached_files.is_empty(), "restack_upper is not supported for lazy OCI backends");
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
        for cf in &self.oci_cached_files {
            self.rt.block_on(cf.sync())?;
        }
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
            if self.lower_layers.lock().is_empty() && self.oci_cached_files.is_empty() {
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

/// Statistics returned by [`import_raw_diff_to_layer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiffImportStats {
    pub virtual_size: u64,
    pub written_bytes: u64,
    pub zeroed_bytes: u64,
    pub skipped_bytes: u64,
}

#[cfg(unix)]
fn next_data_offset(file: &File, offset: u64, file_len: u64) -> u64 {
    use std::os::fd::AsRawFd;
    if offset >= file_len {
        return file_len;
    }
    // `SEEK_DATA` returns the next offset >= `offset` containing non-hole data,
    // or `-1` with `ENXIO` if no data exists before EOF.
    let res = unsafe { libc::lseek(file.as_raw_fd(), offset as libc::off_t, libc::SEEK_DATA) };
    if res < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENXIO) {
            return file_len;
        }
        // Fallback for filesystems without SEEK_DATA support
        return offset;
    }
    (res as u64).min(file_len)
}

#[cfg(not(unix))]
fn next_data_offset(_file: &File, offset: u64, file_len: u64) -> u64 {
    offset.min(file_len)
}

fn is_all_zero(slice: &[u8]) -> bool {
    let (prefix, middle, suffix) = unsafe { slice.align_to::<u128>() };
    prefix.iter().all(|&b| b == 0)
        && middle.iter().all(|&w| w == 0)
        && suffix.iter().all(|&b| b == 0)
}

fn push_segment_mappings(
    mappings: &mut Vec<SegmentMapping>,
    byte_offset: u64,
    byte_len: u64,
    zeroed: bool,
) {
    debug_assert!(byte_offset % 512 == 0 && byte_len % 512 == 0);
    if byte_len == 0 {
        return;
    }
    let mut sector = byte_offset / 512;
    let mut remaining = byte_len / 512;
    if let Some(last) = mappings.last_mut() {
        if last.zeroed == zeroed && last.end() == sector {
            let can_add = (Segment::MAX_LENGTH as u64 - last.length() as u64).min(remaining);
            if can_add > 0 && (zeroed || last.mend() == sector) {
                last.segment.length += can_add as u32;
                sector += can_add;
                remaining -= can_add;
            }
        }
    }
    while remaining > 0 {
        let step = remaining.min(Segment::MAX_LENGTH as u64);
        let moffset = if zeroed { NO_PHYSICAL_OFFSET } else { sector };
        mappings.push(SegmentMapping::new(sector, step as u32, moffset, zeroed, 0));
        sector += step;
        remaining -= step;
    }
}

#[cfg(target_os = "macos")]
#[repr(C, packed(4))]
struct MacLog2Phys {
    l2p_flags: u32,
    l2p_contigbytes: libc::off_t,
    l2p_devoffset: libc::off_t,
}

#[cfg(target_os = "macos")]
const _: () = assert!(std::mem::size_of::<MacLog2Phys>() == 20);

#[cfg(target_os = "macos")]
fn log2phys_ext(file: &File, offset: u64, max_len: u64) -> Option<(i64, u64)> {
    use std::os::fd::AsRawFd;
    if max_len == 0 {
        return None;
    }
    let mut l2p = MacLog2Phys {
        l2p_flags: 0,
        l2p_contigbytes: max_len.min(i64::MAX as u64) as libc::off_t,
        l2p_devoffset: offset.min(i64::MAX as u64) as libc::off_t,
    };
    let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_LOG2PHYS_EXT, &mut l2p) };
    if rc == 0 && l2p.l2p_contigbytes > 0 {
        Some((l2p.l2p_devoffset as i64, l2p.l2p_contigbytes as u64))
    } else {
        None
    }
}

fn compact_raw_mappings_to_layer(
    raw_path: Option<&Path>,
    mappings: &[SegmentMapping],
    virtual_size: u64,
    dest_layer: &Path,
    compression: &str,
) -> Result<()> {
    let codec = ObdCompression::parse(compression)?;
    if let Some(parent) = dest_layer.parent() {
        std::fs::create_dir_all(parent)?;
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dest_layer)
        .with_context(|| format!("create OverlayBD layer {}", dest_layer.display()))?;

    let rt_owner = OverlayBdBackend::make_rt(None)?;
    let res: Result<()> = rt_owner.block_on(async {
        let src_layers: Vec<Arc<dyn VirtualFile>> = match raw_path {
            Some(path) => vec![Arc::new(LocalFile::open_ro(path)?)],
            None => Vec::new(),
        };
        let out: Arc<dyn VirtualFile> = Arc::new(LocalFile::open_rw(dest_layer, false)?);
        let commit_args = codec.make_commit_args(out.clone()).await?;
        compact_to(&src_layers, mappings, virtual_size, commit_args).await?;
        out.sync().await?;
        durable_path(dest_layer)?;
        if let Some(parent) = dest_layer.parent() {
            sync_dir(parent)?;
        }
        Ok(())
    });
    if res.is_err() {
        let _ = std::fs::remove_file(dest_layer);
    }
    res
}

/// Import a raw disk image file into a sealed read-only OverlayBD base layer file.
pub fn import_raw_to_layer(raw_path: &Path, dest_layer: &Path, compression: &str) -> Result<u64> {
    let raw = File::open(raw_path)
        .with_context(|| format!("open raw image {}", raw_path.display()))?;
    let raw_size = raw.metadata()?.len();
    if raw_size == 0 || raw_size % 512 != 0 {
        bail!("raw disk size {raw_size} must be a non-zero multiple of 512 bytes");
    }

    let mut mappings = Vec::new();
    let mut buf = vec![0u8; OBD_MAX_IO];
    const SUB_CHUNK: usize = 64 * 1024;
    let mut offset = 0u64;
    while offset < raw_size {
        let data_off = next_data_offset(&raw, offset, raw_size);
        if data_off >= raw_size {
            break;
        }
        offset = (data_off / 512) * 512;
        let to_read = ((raw_size - offset) as usize).min(buf.len());
        raw.read_exact_at(&mut buf[..to_read], offset)?;
        let mut sub = 0usize;
        let mut dirty_start: Option<usize> = None;
        while sub < to_read {
            let sub_end = (sub + SUB_CHUNK).min(to_read);
            if !is_all_zero(&buf[sub..sub_end]) {
                if dirty_start.is_none() {
                    dirty_start = Some(sub);
                }
            } else if let Some(ds) = dirty_start.take() {
                push_segment_mappings(&mut mappings, offset + ds as u64, (sub - ds) as u64, false);
            }
            sub = sub_end;
        }
        if let Some(ds) = dirty_start {
            push_segment_mappings(
                &mut mappings,
                offset + ds as u64,
                (to_read - ds) as u64,
                false,
            );
        }
        offset += to_read as u64;
    }

    compact_raw_mappings_to_layer(Some(raw_path), &mappings, raw_size, dest_layer, compression)?;
    Ok(raw_size)
}

/// Export an incremental OverlayBD delta layer containing only the block differences
/// between `base_raw_path` (lower state) and `raw_path` (target upper state).
///
/// Unchanged blocks (such as an untouched 2.7 GiB `Preboot/os.dmg` cryptex) are omitted
/// completely so they resolve from lower OverlayBD layers; blocks that became all-zero
/// in `raw_path` are recorded via zero-shadow mappings.
pub fn import_raw_diff_to_layer(
    raw_path: &Path,
    base_raw_path: &Path,
    dest_layer: &Path,
    compression: &str,
) -> Result<DiffImportStats> {
    let raw = File::open(raw_path)
        .with_context(|| format!("open target raw image {}", raw_path.display()))?;
    let base = File::open(base_raw_path)
        .with_context(|| format!("open base raw image {}", base_raw_path.display()))?;
    let raw_meta = raw.metadata()?;
    let base_meta = base.metadata()?;
    let raw_size = raw_meta.len();
    let base_size = base_meta.len();
    if raw_size == 0 || raw_size % 512 != 0 {
        bail!("raw disk size {raw_size} must be a non-zero multiple of 512 bytes");
    }
    ensure!(
        raw_size == base_size,
        "raw disk size mismatch: target={} bytes vs base={} bytes",
        raw_size,
        base_size
    );

    #[cfg(target_os = "macos")]
    let same_dev = {
        use std::os::unix::fs::MetadataExt;
        raw_meta.dev() == base_meta.dev()
    };

    let mut mappings = Vec::new();
    let mut raw_buf = vec![0u8; OBD_MAX_IO];
    let mut base_buf = vec![0u8; OBD_MAX_IO];
    const DIFF_CHUNK: usize = 16 * 1024;
    #[cfg(target_os = "macos")]
    const MAX_EXTENT_QUERY: u64 = 256 * 1024 * 1024;

    let mut written_bytes = 0u64;
    let mut zeroed_bytes = 0u64;
    let mut skipped_bytes = 0u64;
    let mut offset = 0u64;

    while offset < raw_size {
        let next_raw = next_data_offset(&raw, offset, raw_size);
        let next_base = next_data_offset(&base, offset, raw_size);
        let next_any = next_raw.min(next_base);
        if next_any >= raw_size {
            skipped_bytes += raw_size - offset;
            break;
        }
        let aligned_next = (next_any / 512) * 512;
        if aligned_next > offset {
            skipped_bytes += aligned_next - offset;
            offset = aligned_next;
        }

        let mut max_read = ((raw_size - offset) as usize).min(raw_buf.len());

        #[cfg(target_os = "macos")]
        if same_dev {
            let query_len = (raw_size - offset).min(MAX_EXTENT_QUERY);
            if let (Some((raw_dev, raw_contig)), Some((base_dev, base_contig))) = (
                log2phys_ext(&raw, offset, query_len),
                log2phys_ext(&base, offset, query_len),
            ) {
                if (raw_dev < 0 && base_dev < 0) || (raw_dev >= 0 && raw_dev == base_dev) {
                    let skip = (raw_contig.min(base_contig).min(raw_size - offset) / 512) * 512;
                    if skip > 0 {
                        skipped_bytes += skip;
                        offset += skip;
                        continue;
                    }
                } else if base_dev < 0 && raw_dev >= 0 {
                    let region_len = (base_contig.min(raw_size - offset) / 512) * 512;
                    if region_len > 0 {
                        let region_end = offset + region_len;
                        let mut cur = offset;
                        while cur < region_end {
                            let next_r = next_data_offset(&raw, cur, region_end);
                            if next_r >= region_end {
                                skipped_bytes += region_end - cur;
                                break;
                            }
                            let aligned_r = (next_r / 512) * 512;
                            if aligned_r > cur {
                                skipped_bytes += aligned_r - cur;
                                cur = aligned_r;
                            }
                            let chunk_len = ((region_end - cur) as usize).min(raw_buf.len());
                            raw.read_exact_at(&mut raw_buf[..chunk_len], cur)?;
                            let mut sub = 0usize;
                            let mut dirty_start: Option<usize> = None;
                            while sub < chunk_len {
                                let sub_end = (sub + DIFF_CHUNK).min(chunk_len);
                                if !is_all_zero(&raw_buf[sub..sub_end]) {
                                    if dirty_start.is_none() {
                                        dirty_start = Some(sub);
                                    }
                                } else {
                                    if let Some(ds) = dirty_start.take() {
                                        let len = (sub - ds) as u64;
                                        push_segment_mappings(
                                            &mut mappings,
                                            cur + ds as u64,
                                            len,
                                            false,
                                        );
                                        written_bytes += len;
                                    }
                                    skipped_bytes += (sub_end - sub) as u64;
                                }
                                sub = sub_end;
                            }
                            if let Some(ds) = dirty_start {
                                let len = (chunk_len - ds) as u64;
                                push_segment_mappings(&mut mappings, cur + ds as u64, len, false);
                                written_bytes += len;
                            }
                            cur += chunk_len as u64;
                        }
                        offset = region_end;
                        continue;
                    }
                } else if raw_dev < 0 && base_dev >= 0 {
                    let region_len = (raw_contig.min(raw_size - offset) / 512) * 512;
                    if region_len > 0 {
                        let region_end = offset + region_len;
                        let mut cur = offset;
                        while cur < region_end {
                            let next_b = next_data_offset(&base, cur, region_end);
                            if next_b >= region_end {
                                skipped_bytes += region_end - cur;
                                break;
                            }
                            let aligned_b = (next_b / 512) * 512;
                            if aligned_b > cur {
                                skipped_bytes += aligned_b - cur;
                                cur = aligned_b;
                            }
                            let chunk_len = ((region_end - cur) as usize).min(base_buf.len());
                            base.read_exact_at(&mut base_buf[..chunk_len], cur)?;
                            let mut sub = 0usize;
                            while sub < chunk_len {
                                let sub_end = (sub + DIFF_CHUNK).min(chunk_len);
                                if is_all_zero(&base_buf[sub..sub_end]) {
                                    skipped_bytes += (sub_end - sub) as u64;
                                } else {
                                    let len = (sub_end - sub) as u64;
                                    push_segment_mappings(
                                        &mut mappings,
                                        cur + sub as u64,
                                        len,
                                        true,
                                    );
                                    zeroed_bytes += len;
                                }
                                sub = sub_end;
                            }
                            cur += chunk_len as u64;
                        }
                        offset = region_end;
                        continue;
                    }
                } else {
                    let window = (raw_contig.min(base_contig).min(raw_size - offset) / 512) * 512;
                    if window > 0 {
                        max_read = (window as usize).min(max_read);
                    }
                }
            }
        }

        let to_read = max_read;
        raw.read_exact_at(&mut raw_buf[..to_read], offset)?;
        base.read_exact_at(&mut base_buf[..to_read], offset)?;

        if raw_buf[..to_read] == base_buf[..to_read] {
            skipped_bytes += to_read as u64;
            offset += to_read as u64;
            continue;
        }

        let mut sub = 0usize;
        let mut dirty_start: Option<usize> = None;
        while sub < to_read {
            let sub_end = (sub + DIFF_CHUNK).min(to_read);
            let r_slice = &raw_buf[sub..sub_end];
            let b_slice = &base_buf[sub..sub_end];
            if r_slice == b_slice {
                if let Some(ds) = dirty_start.take() {
                    let len = (sub - ds) as u64;
                    push_segment_mappings(&mut mappings, offset + ds as u64, len, false);
                    written_bytes += len;
                }
                skipped_bytes += (sub_end - sub) as u64;
            } else if is_all_zero(r_slice) {
                if let Some(ds) = dirty_start.take() {
                    let len = (sub - ds) as u64;
                    push_segment_mappings(&mut mappings, offset + ds as u64, len, false);
                    written_bytes += len;
                }
                let len = (sub_end - sub) as u64;
                push_segment_mappings(&mut mappings, offset + sub as u64, len, true);
                zeroed_bytes += len;
            } else if dirty_start.is_none() {
                dirty_start = Some(sub);
            }
            sub = sub_end;
        }
        if let Some(ds) = dirty_start {
            let len = (to_read - ds) as u64;
            push_segment_mappings(&mut mappings, offset + ds as u64, len, false);
            written_bytes += len;
        }
        offset += to_read as u64;
    }

    compact_raw_mappings_to_layer(Some(raw_path), &mappings, raw_size, dest_layer, compression)?;

    Ok(DiffImportStats {
        virtual_size: raw_size,
        written_bytes,
        zeroed_bytes,
        skipped_bytes,
    })
}

/// Create an empty sealed read-only OverlayBD base layer file of `capacity_bytes`.
pub fn create_empty_obd_disk(dest_layer: &Path, capacity_bytes: u64) -> Result<()> {
    ensure!(
        capacity_bytes > 0 && capacity_bytes % 512 == 0,
        "OverlayBD disk size {capacity_bytes} must be a non-zero multiple of 512 bytes"
    );
    compact_raw_mappings_to_layer(None, &[], capacity_bytes, dest_layer, "none")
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

    #[test]
    fn overlaybd_import_raw_diff_three_layer_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let cap: u64 = 12 * 1024 * 1024; // 12 MiB

        // Layer 0 (simulated Preboot + os.dmg): 2 MiB pseudo-random block at offset 1 MiB
        // and 1 MiB pattern at offset 4 MiB.
        let mut raw0 = vec![0u8; cap as usize];
        for (i, b) in raw0[1024 * 1024..3 * 1024 * 1024].iter_mut().enumerate() {
            *b = ((i.wrapping_mul(251) ^ (i >> 8)) & 0xff) as u8 | 1;
        }
        raw0[4 * 1024 * 1024..5 * 1024 * 1024].fill(0x5A);
        let raw0_path = dir.path().join("raw0.img");
        std::fs::write(&raw0_path, &raw0).unwrap();

        // Layer 1 (simulated Core): keeps Layer 0's 2 MiB untouched, adds 256 KiB at offset 6 MiB,
        // modifies 32 KiB inside offset 4 MiB, and zeroes 64 KiB inside offset 4 MiB.
        let mut raw1 = raw0.clone();
        raw1[6 * 1024 * 1024..6 * 1024 * 1024 + 256 * 1024].fill(0xC1);
        raw1[4 * 1024 * 1024..4 * 1024 * 1024 + 32 * 1024].fill(0x77);
        raw1[4 * 1024 * 1024 + 128 * 1024..4 * 1024 * 1024 + 192 * 1024].fill(0x00);
        let raw1_path = dir.path().join("raw1.img");
        std::fs::write(&raw1_path, &raw1).unwrap();

        // Layer 2 (simulated GUI): keeps Layer 0 + most of Layer 1 untouched, adds 128 KiB at 9 MiB,
        // and zeroes 32 KiB of Layer 1's 6 MiB region.
        let mut raw2 = raw1.clone();
        raw2[9 * 1024 * 1024..9 * 1024 * 1024 + 128 * 1024].fill(0xE2);
        raw2[6 * 1024 * 1024..6 * 1024 * 1024 + 32 * 1024].fill(0x00);
        let raw2_path = dir.path().join("raw2.img");
        std::fs::write(&raw2_path, &raw2).unwrap();

        let l0 = dir.path().join("layer0.zstd.obd");
        let l1 = dir.path().join("layer1.zstd.obd");
        let l2 = dir.path().join("layer2.zstd.obd");

        assert_eq!(import_raw_to_layer(&raw0_path, &l0, "zstd").unwrap(), cap);
        let s1 = import_raw_diff_to_layer(&raw1_path, &raw0_path, &l1, "zstd").unwrap();
        assert_eq!(s1.written_bytes, (256 + 32) * 1024);
        assert_eq!(s1.zeroed_bytes, 64 * 1024);

        let s2 = import_raw_diff_to_layer(&raw2_path, &raw1_path, &l2, "zstd").unwrap();
        assert_eq!(s2.written_bytes, 128 * 1024);
        assert_eq!(s2.zeroed_bytes, 32 * 1024);

        // Delta layers must be dramatically smaller than the 2 MiB base layer.
        let l0_len = std::fs::metadata(&l0).unwrap().len();
        let l1_len = std::fs::metadata(&l1).unwrap().len();
        let l2_len = std::fs::metadata(&l2).unwrap().len();
        assert!(l1_len < l0_len / 5, "l1 ({l1_len}) should not include l0 ({l0_len})");
        assert!(l2_len < l0_len / 5, "l2 ({l2_len}) should not include l0 ({l0_len})");

        // Verify [l0, l1] matches raw1 byte-for-byte.
        let ro1 = OverlayBdBackend::open_read_only(&[l0.clone(), l1.clone()], 512, None).unwrap();
        let mut buf1 = vec![0u8; cap as usize];
        ro1.read_at(0, &mut buf1).unwrap();
        assert_eq!(buf1, raw1);

        // Verify [l0, l1, l2] matches raw2 byte-for-byte (including zero-shadows across layers).
        let ro2 = OverlayBdBackend::open_read_only(&[l0, l1, l2], 512, None).unwrap();
        let mut buf2 = vec![0u8; cap as usize];
        ro2.read_at(0, &mut buf2).unwrap();
        assert_eq!(buf2, raw2);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn overlaybd_import_raw_diff_apfs_cow_clone_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let cap: u64 = 32 * 1024 * 1024;
        let base_path = dir.path().join("base.raw");
        let child_path = dir.path().join("child.raw");

        {
            let f = OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(&base_path)
                .unwrap();
            f.set_len(cap).unwrap();
            let mut block_a = vec![0u8; 4 * 1024 * 1024];
            for (i, b) in block_a.iter_mut().enumerate() {
                *b = ((i.wrapping_mul(131) ^ (i >> 7)) & 0xff) as u8 | 1;
            }
            f.write_all_at(&block_a, 2 * 1024 * 1024).unwrap();
            let block_b = vec![0x5Au8; 2 * 1024 * 1024];
            f.write_all_at(&block_b, 10 * 1024 * 1024).unwrap();
            f.sync_all().unwrap();
        }

        let status = std::process::Command::new("cp")
            .args(["-c", base_path.to_str().unwrap(), child_path.to_str().unwrap()])
            .status()
            .unwrap();
        assert!(status.success(), "cp -c APFS CoW clone failed");

        {
            let f = OpenOptions::new().read(true).write(true).open(&child_path).unwrap();
            // Modify a single 4 KiB block inside a shared 2 MiB region
            f.write_all_at(&vec![0x77u8; 4096], 10 * 1024 * 1024 + 64 * 1024).unwrap();
            // Zero 64 KiB inside a shared region
            f.write_all_at(&vec![0u8; 64 * 1024], 10 * 1024 * 1024 + 256 * 1024).unwrap();
            // Write 256 KiB into a previously sparse hole
            f.write_all_at(&vec![0xC3u8; 256 * 1024], 20 * 1024 * 1024).unwrap();
            f.sync_all().unwrap();
        }

        let l0 = dir.path().join("l0.zstd.obd");
        let l1 = dir.path().join("l1.zstd.obd");
        assert_eq!(import_raw_to_layer(&base_path, &l0, "zstd").unwrap(), cap);
        let stats = import_raw_diff_to_layer(&child_path, &base_path, &l1, "zstd").unwrap();
        assert_eq!(stats.written_bytes, 16 * 1024 + 256 * 1024);
        assert_eq!(stats.zeroed_bytes, 64 * 1024);
        assert_eq!(stats.written_bytes + stats.zeroed_bytes + stats.skipped_bytes, cap);

        let ro = OverlayBdBackend::open_read_only(&[l0, l1], 512, None).unwrap();
        let mut expected = vec![0u8; cap as usize];
        File::open(&child_path).unwrap().read_exact_at(&mut expected, 0).unwrap();
        let mut actual = vec![0u8; cap as usize];
        ro.read_at(0, &mut actual).unwrap();
        assert_eq!(actual, expected);
    }
}
