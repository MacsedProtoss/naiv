//! Pure-userspace `nai-unpack` engine for APFS and ext4 OverlayBD disks (OCI or local `.obd`).
//!
//! Supports:
//! - Extracting full disk or `--subpath` into a directory (streaming, bounded RAM, Zip-Slip safe),
//! - Streaming a single file directly to `stdout` (`-o -`),
//! - Listing entries (`--list`),
//! - Materializing a sparse raw image (`--raw`, for `fsck_apfs` / `e2fsck`).

use crate::apfs::{
    read_apfs_file_to_writer, scan_apfs_tree, unpack_apfs_from_backend, unpack_apfs_to_tar,
};
use crate::ext4::{
    read_ext4_file_to_writer, scan_ext4_tree, unpack_ext4_from_backend, unpack_ext4_to_tar,
};
use crate::ops::{normalize_disk_path, EntryStat};
use crate::pack::{
    detect_fs_on_backend, disk_layers_from_manifest, is_local_obd_ref, strip_oci_scheme,
    to_lazy_oci_uri, DiskFs,
};
use anyhow::{ensure, Context, Result};
use nai_oci::{download_layer_blob, fetch_manifest};
use nai_storage::{BlockBackend, LazyOciConfig, OverlayBdBackend};
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Clone, Debug, Default, Serialize)]
pub struct UnpackStats {
    pub files: u64,
    pub dirs: u64,
    pub symlinks: u64,
    pub bytes: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct UnpackOutcome {
    pub reference: String,
    pub fs: String,
    pub subpath: String,
    pub out: String,
    pub mode: String,
    pub layer_count: usize,
    pub files: u64,
    pub dirs: u64,
    pub symlinks: u64,
    pub bytes: u64,
    pub elapsed_ms: u128,
}

async fn resolve_layers_for_read(
    data_dir: &Path,
    reference: &str,
    lazy: bool,
    username: Option<String>,
    password: Option<String>,
) -> Result<(Option<Vec<PathBuf>>, usize)> {
    if is_local_obd_ref(reference) {
        let p = PathBuf::from(reference);
        ensure!(p.is_file(), "local .obd file not found: {}", p.display());
        return Ok((Some(vec![p]), 1));
    }
    let clean = strip_oci_scheme(reference);
    let (manifest, _, _) = fetch_manifest(data_dir, &clean, username.clone(), password.clone())
        .await?
        .with_context(|| format!("manifest not found for '{clean}'"))?;
    let layers = disk_layers_from_manifest(&manifest);
    ensure!(!layers.is_empty(), "manifest '{clean}' has no disk layers");
    if lazy {
        return Ok((None, layers.len()));
    }
    let mut local = Vec::with_capacity(layers.len());
    for (i, d) in layers.iter().enumerate() {
        let p = download_layer_blob(
            data_dir,
            &clean,
            &d.digest,
            d.size,
            &format!("unpack-{i}"),
            username.clone(),
            password.clone(),
        )
        .await?;
        local.push(p);
    }
    Ok((Some(local), layers.len()))
}

fn open_ro_backend(
    reference: &str,
    local_layers: Option<&[PathBuf]>,
    cache_dir: &Path,
    lazy_block_size: u64,
) -> Result<OverlayBdBackend> {
    if let Some(paths) = local_layers {
        OverlayBdBackend::open_read_only(paths, 512, None)
    } else {
        std::fs::create_dir_all(cache_dir)?;
        let cfg = LazyOciConfig::new(to_lazy_oci_uri(reference), cache_dir.to_path_buf())
            .with_block_size(lazy_block_size);
        OverlayBdBackend::open_oci(cfg, None, true, 512, None)
    }
}

/// Stream a single file (`subpath`) directly to `stdout` (`nai unpack <ref> --subpath <p> -o -`).
#[allow(clippy::too_many_arguments)]
pub async fn run_unpack_stdout(
    data_dir: &Path,
    cache_dir: &Path,
    reference: &str,
    subpath: &str,
    lazy: bool,
    lazy_block_size: u64,
    username: Option<String>,
    password: Option<String>,
) -> Result<u64> {
    let norm_sub = normalize_disk_path(subpath)?;
    let (local_layers, _) =
        resolve_layers_for_read(data_dir, reference, lazy, username, password).await?;
    let ref_owned = reference.to_string();
    let cache = cache_dir.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<u64> {
        let ro = open_ro_backend(&ref_owned, local_layers.as_deref(), &cache, lazy_block_size)?;
        let fs = detect_fs_on_backend(&ro)?;
        let stdout = std::io::stdout();
        let mut handle = stdout.lock();
        let n = match fs {
            DiskFs::Apfs => read_apfs_file_to_writer(&ro, &norm_sub, &mut handle)?,
            DiskFs::Ext4 => read_ext4_file_to_writer(&ro, &norm_sub, &mut handle)?,
        };
        handle.flush()?;
        Ok(n)
    })
    .await
    .context("join unpack stdout worker")?
}

/// List entries under `subpath` directly from the APFS or ext4 disk.
#[allow(clippy::too_many_arguments)]
pub async fn run_unpack_list(
    data_dir: &Path,
    cache_dir: &Path,
    reference: &str,
    subpath: &str,
    lazy: bool,
    lazy_block_size: u64,
    username: Option<String>,
    password: Option<String>,
) -> Result<(DiskFs, BTreeMap<String, EntryStat>)> {
    let norm_sub = normalize_disk_path(subpath)?;
    let (local_layers, _) =
        resolve_layers_for_read(data_dir, reference, lazy, username, password).await?;
    let ref_owned = reference.to_string();
    let cache = cache_dir.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<(DiskFs, BTreeMap<String, EntryStat>)> {
        let ro = open_ro_backend(&ref_owned, local_layers.as_deref(), &cache, lazy_block_size)?;
        let fs = detect_fs_on_backend(&ro)?;
        let entries = match fs {
            DiskFs::Apfs => scan_apfs_tree(&ro, &norm_sub)?,
            DiskFs::Ext4 => scan_ext4_tree(&ro, &norm_sub)?,
        }
        .with_context(|| format!("directory '{norm_sub}' not found in '{ref_owned}'"))?;
        Ok((fs, entries))
    })
    .await
    .context("join unpack list worker")?
}

/// Materialize all layers into a sparse raw disk image (`nai unpack <ref> --raw -o disk.raw`).
pub async fn run_unpack_raw(
    data_dir: &Path,
    reference: &str,
    out_raw: &Path,
    username: Option<String>,
    password: Option<String>,
) -> Result<(u64, usize)> {
    let (local_layers, nlayers) =
        resolve_layers_for_read(data_dir, reference, false, username, password).await?;
    let paths = local_layers.context("expected local layers for raw materialize")?;
    let out_owned = out_raw.to_path_buf();
    let vsize = tokio::task::spawn_blocking(move || -> Result<u64> {
        let ro = OverlayBdBackend::open_read_only(&paths, 512, None)?;
        let vsize = ro.capacity_bytes();
        if let Some(p) = out_owned.parent() {
            std::fs::create_dir_all(p)?;
        }
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&out_owned)?;
        f.set_len(vsize)?;
        let mut buf = vec![0u8; 4 * 1024 * 1024];
        const SUB: usize = 64 * 1024;
        let mut off = 0u64;
        while off < vsize {
            let n = ((vsize - off) as usize).min(buf.len());
            ro.read_at(off, &mut buf[..n])?;
            let mut s = 0usize;
            while s < n {
                let e = (s + SUB).min(n);
                if buf[s..e].iter().any(|&b| b != 0) {
                    f.write_all_at(&buf[s..e], off + s as u64)?;
                }
                s = e;
            }
            off += n as u64;
        }
        f.sync_all()?;
        Ok(vsize)
    })
    .await
    .context("join raw materialize worker")??;
    Ok((vsize, nlayers))
}

/// Extract files or a subtree from a remote OCI or local `.obd` disk into `out_dir`.
#[allow(clippy::too_many_arguments)]
pub async fn run_unpack_dir(
    data_dir: &Path,
    cache_dir: &Path,
    reference: &str,
    subpath: &str,
    out_dir: &Path,
    lazy: bool,
    lazy_block_size: u64,
    username: Option<String>,
    password: Option<String>,
) -> Result<UnpackOutcome> {
    let t0 = Instant::now();
    let norm_sub = normalize_disk_path(subpath)?;
    let (local_layers, nlayers) =
        resolve_layers_for_read(data_dir, reference, lazy, username, password).await?;
    let ref_owned = reference.to_string();
    let cache = cache_dir.to_path_buf();
    let out_owned = out_dir.to_path_buf();
    let sub_owned = norm_sub.clone();

    let (fs, stats) =
        tokio::task::spawn_blocking(move || -> Result<(DiskFs, UnpackStats)> {
            let ro = open_ro_backend(&ref_owned, local_layers.as_deref(), &cache, lazy_block_size)?;
            let fs = detect_fs_on_backend(&ro)?;
            let st = match fs {
                DiskFs::Apfs => unpack_apfs_from_backend(&ro, &sub_owned, &out_owned)?,
                DiskFs::Ext4 => unpack_ext4_from_backend(&ro, &sub_owned, &out_owned)?,
            };
            Ok((fs, st))
        })
        .await
        .context("join unpack dir worker")??;

    Ok(UnpackOutcome {
        reference: reference.to_string(),
        fs: fs.as_str().to_string(),
        subpath: norm_sub,
        out: out_dir.display().to_string(),
        mode: if is_local_obd_ref(reference) {
            "local"
        } else if lazy {
            "lazy"
        } else {
            "full"
        }
        .to_string(),
        layer_count: nlayers,
        files: stats.files,
        dirs: stats.dirs,
        symlinks: stats.symlinks,
        bytes: stats.bytes,
        elapsed_ms: t0.elapsed().as_millis(),
    })
}

/// Stream an APFS or ext4 subtree directly out as a standard `tar` archive to `-` (stdout) or file.
#[allow(clippy::too_many_arguments)]
pub async fn run_unpack_tar(
    data_dir: &Path,
    cache_dir: &Path,
    reference: &str,
    subpath: &str,
    out_target: &str,
    lazy: bool,
    lazy_block_size: u64,
    username: Option<String>,
    password: Option<String>,
) -> Result<UnpackOutcome> {
    let t0 = Instant::now();
    let norm_sub = normalize_disk_path(subpath)?;
    let (local_layers, nlayers) =
        resolve_layers_for_read(data_dir, reference, lazy, username, password).await?;
    let ref_owned = reference.to_string();
    let cache = cache_dir.to_path_buf();
    let sub_owned = norm_sub.clone();
    let out_owned = out_target.to_string();

    let (fs, stats) =
        tokio::task::spawn_blocking(move || -> Result<(DiskFs, UnpackStats)> {
            let ro = open_ro_backend(&ref_owned, local_layers.as_deref(), &cache, lazy_block_size)?;
            let fs = detect_fs_on_backend(&ro)?;
            let writer: Box<dyn Write> = if out_owned == "-" {
                Box::new(std::io::BufWriter::with_capacity(256 * 1024, std::io::stdout()))
            } else {
                let p = PathBuf::from(&out_owned);
                if let Some(parent) = p.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                Box::new(std::io::BufWriter::with_capacity(
                    256 * 1024,
                    std::fs::File::create(&p)?,
                ))
            };
            let st = match fs {
                DiskFs::Apfs => unpack_apfs_to_tar(&ro, &sub_owned, writer)?,
                DiskFs::Ext4 => unpack_ext4_to_tar(&ro, &sub_owned, writer)?,
            };
            Ok((fs, st))
        })
        .await
        .context("join unpack tar worker")??;

    Ok(UnpackOutcome {
        reference: reference.to_string(),
        fs: fs.as_str().to_string(),
        subpath: norm_sub,
        out: out_target.to_string(),
        mode: "tar".to_string(),
        layer_count: nlayers,
        files: stats.files,
        dirs: stats.dirs,
        symlinks: stats.symlinks,
        bytes: stats.bytes,
        elapsed_ms: t0.elapsed().as_millis(),
    })
}
