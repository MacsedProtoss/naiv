//! Core `nai-pack` engine: pure userspace APFS & ext4 OverlayBD disk builder/mutator.
//!
//! Design invariants (First Principles + UNIX KISS):
//! - Single Source of Truth: `dir` diffs read the actual APFS/ext4 volume metadata directly (no
//!   shadow `TreeManifest` sidecar blobs, no custom Git annotations).
//! - Explicit output targets: user owns the exact OCI tag(s) (`-o repo:tag`, repeatable) or local
//!   `.obd` path.
//! - Stateless size-tiered compaction: `--max-layers` decides suffix compaction purely from
//!   `manifest.layers[1..]` sizes, never touching `L0` during routine updates.

use crate::apfs::{
    apply_apfs_ops_on_backend, apply_apfs_tar_on_backend, init_apfs_on_backend,
    init_apfs_tar_on_backend, scan_apfs_tree, verify_apfs_on_backend,
};
use crate::compact::{needs_l0_rebase, plan_suffix_compaction};
use crate::ext4::{
    apply_ext4_ops_on_backend, apply_ext4_tar_on_backend, build_ext4_base_layer, scan_ext4_tree,
    verify_ext4_on_backend,
};
use crate::gpt::find_apfs_partition;
use crate::ops::{
    build_exclude_globset, diff_host_against_disk, normalize_disk_path, scan_host_dir, FsOp,
};
use anyhow::{bail, ensure, Context, Result};
use nai_oci::{
    download_layer_blob, fetch_manifest, push_oci_image, OciDescriptor, OciManifest, PushArgs,
    NAI_LAYER_MEDIA_TYPE, NAI_LZ4_LAYER_MEDIA_TYPE, NAI_RAW_LAYER_MEDIA_TYPE,
};
use nai_protocol::{ImageKind, ImageLineage, LayerRef, MachineType, RootfsFsKind};
use nai_storage::{
    flatten_layers_to_layer, seal_upper_offline, BlockBackend, LazyOciConfig, OverlayBdBackend,
};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskFs {
    Apfs,
    Ext4,
}

impl DiskFs {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "apfs" => Ok(Self::Apfs),
            "ext4" => Ok(Self::Ext4),
            other => bail!("unsupported filesystem '{other}' (expected 'apfs' or 'ext4')"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Apfs => "apfs",
            Self::Ext4 => "ext4",
        }
    }

    pub fn rootfs_fs_kind(self) -> RootfsFsKind {
        match self {
            Self::Apfs => RootfsFsKind::Apfs,
            Self::Ext4 => RootfsFsKind::Ext4,
        }
    }
}

pub enum PackInput {
    Dir {
        src: PathBuf,
        dest: String,
        excludes: Vec<String>,
    },
    ApplyOps {
        ops: Vec<FsOp>,
        cleanup_dirs: Vec<PathBuf>,
    },
    /// Streaming PAX/USTAR `tar` archive (`source == "-"` reads stdin, else opens local `.tar`).
    /// Supports OCI `.wh.<name>` whiteouts for zero-`/tmp` deletions.
    Tar { source: String, dest: String },
}

pub struct PackOpts {
    pub data_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub from: Option<String>,
    /// Output targets (`oci://host/repo:tag`, `host/repo:tag`, or local `.obd` file path).
    /// When multiple OCI tags in the same repo are passed, they are published atomically together.
    pub outputs: Vec<String>,
    pub fs: Option<DiskFs>,
    pub size_bytes: Option<u64>,
    pub label: String,
    pub max_layers: usize,
    pub max_delta_ratio: f64,
    pub rebase: bool,
    pub rebase_if_needed: bool,
    pub force: bool,
    pub dry_run: bool,
    pub consumer_block_size: u64,
    pub lazy_block_size: u64,
    pub username: Option<String>,
    pub password: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PackOutcome {
    pub action: String,
    pub fs: String,
    pub output: String,
    pub extra_tags: Vec<String>,
    pub ops_applied: usize,
    pub layer_count: usize,
    pub new_layer_bytes: u64,
    pub manifest_digest: Option<String>,
    pub elapsed_ms: u128,
}

#[derive(Clone, Debug, Serialize)]
pub struct InspectOutcome {
    pub reference: String,
    pub manifest_digest: String,
    pub layer_count: usize,
    pub l0_bytes: u64,
    pub delta_bytes: u64,
    pub delta_ratio_pct: f64,
    pub rebase_recommended: Option<String>,
    pub layers: Vec<InspectLayerInfo>,
}

#[derive(Clone, Debug, Serialize)]
pub struct InspectLayerInfo {
    pub index: usize,
    pub digest: String,
    pub size: u64,
    pub media_type: String,
}

pub fn parse_size_bytes(raw: &str) -> Result<u64> {
    let parsed: bytesize::ByteSize = raw
        .trim()
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid disk size '{raw}': {e}"))?;
    let bytes = parsed.as_u64().div_ceil(4096) * 4096;
    ensure!(
        bytes >= 64_000_000,
        "disk size must be at least 64 MB / 64 MiB (got {bytes} bytes)"
    );
    Ok(bytes)
}

pub fn is_local_obd_ref(r: &str) -> bool {
    let t = r.trim();
    if t.starts_with("oci://")
        || t.starts_with("oci+http://")
        || t.starts_with("http://")
        || t.starts_with("https://")
    {
        return false;
    }
    t.starts_with('/') || t.starts_with("./") || t.starts_with("../") || t.ends_with(".obd")
}

pub fn strip_oci_scheme(r: &str) -> String {
    if let Some(rest) = r.strip_prefix("oci+http://") {
        format!("http://{rest}")
    } else if let Some(rest) = r.strip_prefix("oci://") {
        rest.to_string()
    } else {
        r.to_string()
    }
}

pub fn to_lazy_oci_uri(r: &str) -> String {
    if r.starts_with("oci://") || r.starts_with("oci+http://") {
        r.to_string()
    } else if let Some(rest) = r.strip_prefix("http://") {
        format!("oci+http://{rest}")
    } else if let Some(rest) = r.strip_prefix("https://") {
        format!("oci://{rest}")
    } else {
        format!("oci://{r}")
    }
}

pub fn disk_layers_from_manifest(manifest: &OciManifest) -> Vec<&OciDescriptor> {
    manifest
        .layers
        .iter()
        .filter(|d| {
            let role = d
                .annotations
                .as_ref()
                .and_then(|a| a.get("io.nai.layer.role"))
                .map(String::as_str);
            if matches!(role, Some("aux-disk" | "kernel" | "startup-manifest")) {
                return false;
            }
            matches!(
                d.media_type.as_str(),
                NAI_LAYER_MEDIA_TYPE | NAI_LZ4_LAYER_MEDIA_TYPE | NAI_RAW_LAYER_MEDIA_TYPE
            )
        })
        .collect()
}

pub fn detect_fs_on_backend(backend: &dyn BlockBackend) -> Result<DiskFs> {
    if let Ok(layout) = find_apfs_partition(backend) {
        let mut hdr = [0u8; 40];
        if backend.read_at(layout.part_offset_bytes, &mut hdr).is_ok() && &hdr[32..36] == b"NXSB" {
            return Ok(DiskFs::Apfs);
        }
    }
    let mut sb = [0u8; 64];
    if backend.read_at(1024, &mut sb).is_ok() && u16::from_le_bytes([sb[56], sb[57]]) == 0xEF53 {
        return Ok(DiskFs::Ext4);
    }
    bail!("unrecognized filesystem on OverlayBD disk (expected GPT+APFS or ext4)")
}

fn now_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_700_000_000)
}

fn auto_disk_size_for_dir(dir: &Path) -> u64 {
    let mut used = 0u64;
    for entry in walkdir::WalkDir::new(dir)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if let Ok(m) = entry.metadata() {
            if !m.is_dir() {
                used = used.saturating_add(m.len());
            }
        }
    }
    let target = (used.saturating_mul(4)).max(512 * 1024 * 1024);
    let gib = 1024u64 * 1024 * 1024;
    if target < gib {
        let m256 = 256 * 1024 * 1024;
        target.div_ceil(m256) * m256
    } else {
        target.div_ceil(gib) * gib
    }
}

fn auto_disk_size_for_ops(ops: &[FsOp]) -> u64 {
    let mut used = 0u64;
    for op in ops {
        if let FsOp::Put { src, .. } = op {
            if let Ok(m) = std::fs::metadata(src) {
                used = used.saturating_add(m.len());
            }
        }
    }
    let target = (used.saturating_mul(4)).max(512 * 1024 * 1024);
    let gib = 1024u64 * 1024 * 1024;
    if target < gib {
        let m256 = 256 * 1024 * 1024;
        target.div_ceil(m256) * m256
    } else {
        target.div_ceil(gib) * gib
    }
}

fn split_extra_tags(primary: &str, all_outputs: &[String]) -> Result<Vec<String>> {
    let primary_clean = strip_oci_scheme(primary);
    let (primary_repo, _) = primary_clean
        .rsplit_once(':')
        .with_context(|| format!("OCI output '{primary}' must include an explicit :tag"))?;
    let mut extra = Vec::new();
    for out in all_outputs.iter().skip(1) {
        let clean = strip_oci_scheme(out);
        let (repo, tag) = clean
            .rsplit_once(':')
            .with_context(|| format!("OCI output '{out}' must include an explicit :tag"))?;
        ensure!(
            repo == primary_repo,
            "multiple -o OCI targets must share repository '{primary_repo}' (got '{repo}')"
        );
        extra.push(tag.to_string());
    }
    Ok(extra)
}

fn parse_external_ref(base_ref: &str, desc: &OciDescriptor, idx: usize) -> LayerRef {
    let title = desc
        .annotations
        .as_ref()
        .and_then(|a| a.get("org.opencontainers.image.title"))
        .cloned()
        .unwrap_or_else(|| format!("layer-{idx}.zstd.obd"));
    LayerRef::External {
        oci_ref: base_ref.to_string(),
        digest: desc.digest.clone(),
        size_bytes: desc.size,
        media_type: Some(desc.media_type.clone()),
        title: Some(title),
    }
}

fn cleanup_paths(paths: &[PathBuf]) {
    for p in paths {
        if p.is_dir() {
            let _ = std::fs::remove_dir_all(p);
        } else if p.exists() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Execute `nai-pack` (supports local `.obd` or remote OCI, cold init, direct-FS incremental dir
/// diff, `--apply` JSONL pipe, `--from` chaining, stateless `--max-layers` compaction, and rebase).
pub async fn run_pack(opts: PackOpts, input: PackInput) -> Result<PackOutcome> {
    let t0 = Instant::now();
    ensure!(
        !opts.outputs.is_empty(),
        "at least one -o/--output is required"
    );

    let cleanup_dirs = match &input {
        PackInput::ApplyOps { cleanup_dirs, .. } => cleanup_dirs.clone(),
        PackInput::Dir { .. } | PackInput::Tar { .. } => Vec::new(),
    };
    let result = run_pack_inner(&opts, input, t0).await;
    cleanup_paths(&cleanup_dirs);
    result
}

async fn run_pack_inner(opts: &PackOpts, input: PackInput, t0: Instant) -> Result<PackOutcome> {
    let primary_out = opts.outputs[0].clone();
    let is_local_out = is_local_obd_ref(&primary_out);
    if is_local_out {
        ensure!(
            opts.outputs.len() == 1,
            "local .obd output supports only a single -o path"
        );
    }
    let extra_tags = if is_local_out {
        Vec::new()
    } else {
        split_extra_tags(&primary_out, &opts.outputs)?
    };
    let primary_oci = strip_oci_scheme(&primary_out);
    let now_sec = now_unix_sec();

    // Determine effective base reference:
    // - Explicit `--from` always wins unless `--rebase` is forced.
    // - Otherwise, if `-o` is an existing OCI image (and not `--rebase`), update it in-place with CAS!
    let mut base_oci_state: Option<(String, OciManifest, String, bool)> = None; // (ref, manifest, digest, is_inplace)
    let mut base_local_path: Option<PathBuf> = None;

    if !opts.rebase {
        if let Some(ref from_raw) = opts.from {
            if is_local_obd_ref(from_raw) {
                let p = PathBuf::from(from_raw);
                ensure!(p.is_file(), "--from local .obd not found: {}", p.display());
                base_local_path = Some(p);
            } else {
                let from_clean = strip_oci_scheme(from_raw);
                let (m, _, d) = fetch_manifest(
                    &opts.data_dir,
                    &from_clean,
                    opts.username.clone(),
                    opts.password.clone(),
                )
                .await?
                .with_context(|| format!("--from image '{from_clean}' not found in registry"))?;
                let same_as_out = !is_local_out && from_clean == primary_oci;
                base_oci_state = Some((from_clean, m, d, same_as_out));
            }
        } else if !is_local_out {
            if let Some((m, _, d)) = fetch_manifest(
                &opts.data_dir,
                &primary_oci,
                opts.username.clone(),
                opts.password.clone(),
            )
            .await?
            {
                base_oci_state = Some((primary_oci.clone(), m, d, true));
            }
        }
    }

    // Handle `--rebase-if-needed`: if we have an existing OCI base and it does NOT exceed thresholds,
    // skip rebuilding cleanly unless user is also updating content.
    let mut triggered_rebase = opts.rebase;
    if opts.rebase_if_needed {
        if let Some((_, ref m, _, _)) = base_oci_state {
            let sizes: Vec<u64> = disk_layers_from_manifest(m)
                .iter()
                .map(|d| d.size)
                .collect();
            if let Some(reason) = needs_l0_rebase(&sizes, opts.max_layers, opts.max_delta_ratio) {
                tracing::info!(reason, "rebase-if-needed triggered full L0 rebuild");
                base_oci_state = None;
                triggered_rebase = true;
            } else if matches!(&input, PackInput::ApplyOps { ops, .. } if ops.is_empty()) {
                return Ok(PackOutcome {
                    action: "noop".to_string(),
                    fs: opts.fs.map(|f| f.as_str()).unwrap_or("auto").to_string(),
                    output: primary_oci,
                    extra_tags,
                    ops_applied: 0,
                    layer_count: sizes.len(),
                    new_layer_bytes: 0,
                    manifest_digest: None,
                    elapsed_ms: t0.elapsed().as_millis(),
                });
            }
        }
    }

    // =========================================================================
    // PATH A: Cold L0 creation (no base image, or `--rebase` triggered)
    // =========================================================================
    if base_oci_state.is_none() && base_local_path.is_none() {
        let fs = opts.fs.unwrap_or(DiskFs::Apfs);
        let work = tempfile::tempdir().context("create L0 temp workdir")?;
        let layer0_path = work.path().join("layer-0.zstd.obd");

        let ops_applied: usize = match &input {
            PackInput::Tar { source, dest } => {
                ensure!(
                    !opts.dry_run,
                    "--dry-run is not supported with streaming --tar"
                );
                let norm_dest = normalize_disk_path(dest)?;
                let disk_size = opts.size_bytes.unwrap_or(1024 * 1024 * 1024);
                let reader: Box<dyn std::io::Read + Send> = if source == "-" {
                    Box::new(std::io::BufReader::with_capacity(
                        256 * 1024,
                        std::io::stdin(),
                    ))
                } else {
                    Box::new(std::io::BufReader::with_capacity(
                        256 * 1024,
                        std::fs::File::open(source)
                            .with_context(|| format!("open tar source '{source}'"))?,
                    ))
                };
                match fs {
                    DiskFs::Apfs => {
                        let upper_dir = work.path().join("apfs-upper");
                        std::fs::create_dir_all(&upper_dir)?;
                        let backend = OverlayBdBackend::create_and_open(
                            &upper_dir,
                            &[],
                            disk_size,
                            512,
                            "zstd",
                            None,
                        )?;
                        let (_layout, stats, applied) = init_apfs_tar_on_backend(
                            &backend,
                            &opts.label,
                            reader,
                            &norm_dest,
                            now_sec,
                        )?;
                        let (xid, files, dirs) = verify_apfs_on_backend(&backend)?;
                        drop(backend);
                        tracing::info!(
                            fs = "apfs",
                            xid,
                            files,
                            dirs,
                            applied,
                            write_mib = (stats.write_bytes as f64) / 1_048_576.0,
                            "APFS L0 built directly from tar stream on OverlayBD"
                        );
                        seal_upper_offline(&upper_dir, &layer0_path, "zstd")?;
                        applied
                    }
                    DiskFs::Ext4 => {
                        let empty = work.path().join("ext4-empty");
                        std::fs::create_dir_all(&empty)?;
                        let base_obd = work.path().join("ext4-empty.zstd.obd");
                        build_ext4_base_layer(
                            &empty,
                            disk_size,
                            &base_obd,
                            work.path(),
                            &opts.label,
                        )?;
                        let upper_dir = work.path().join("ext4-upper");
                        std::fs::create_dir_all(&upper_dir)?;
                        let backend = OverlayBdBackend::create_and_open(
                            &upper_dir,
                            &[base_obd.clone()],
                            disk_size,
                            512,
                            "zstd",
                            None,
                        )?;
                        let (stats, applied) =
                            apply_ext4_tar_on_backend(&backend, reader, &norm_dest, now_sec)?;
                        drop(backend);
                        let delta_obd = work.path().join("ext4-pop.zstd.obd");
                        seal_upper_offline(&upper_dir, &delta_obd, "zstd")?;
                        flatten_layers_to_layer(&[base_obd, delta_obd], &layer0_path, "zstd")?;
                        let ro =
                            OverlayBdBackend::open_read_only(&[layer0_path.clone()], 512, None)?;
                        let _ = verify_ext4_on_backend(&ro)?;
                        tracing::info!(
                            fs = "ext4",
                            applied,
                            inodes_used = stats.inodes_used,
                            "ext4 L0 built directly from tar stream on OverlayBD"
                        );
                        applied
                    }
                }
            }
            PackInput::Dir { .. } | PackInput::ApplyOps { .. } => {
                let (ops, direct_ext4_dir, auto_size) = match &input {
                    PackInput::Dir {
                        src,
                        dest,
                        excludes,
                    } => {
                        let norm_dest = normalize_disk_path(dest)?;
                        let gs = build_exclude_globset(excludes)?;
                        let host = scan_host_dir(src, &gs)?;
                        let ops = diff_host_against_disk(
                            src,
                            &norm_dest,
                            None,
                            &host,
                            fs == DiskFs::Apfs,
                        );
                        let direct = if norm_dest == "/" && excludes.is_empty() {
                            Some(src.as_path())
                        } else {
                            None
                        };
                        (ops, direct, auto_disk_size_for_dir(src))
                    }
                    PackInput::ApplyOps { ops, .. } => {
                        (ops.clone(), None, auto_disk_size_for_ops(ops))
                    }
                    PackInput::Tar { .. } => unreachable!(),
                };

                if opts.dry_run {
                    crate::ops::write_ops_jsonl(&ops, std::io::stdout())?;
                    return Ok(PackOutcome {
                        action: "dry-run".to_string(),
                        fs: fs.as_str().to_string(),
                        output: primary_out,
                        extra_tags,
                        ops_applied: ops.len(),
                        layer_count: 1,
                        new_layer_bytes: 0,
                        manifest_digest: None,
                        elapsed_ms: t0.elapsed().as_millis(),
                    });
                }

                let disk_size = opts.size_bytes.unwrap_or(auto_size);
                match fs {
                    DiskFs::Apfs => {
                        let upper_dir = work.path().join("apfs-upper");
                        std::fs::create_dir_all(&upper_dir)?;
                        let backend = OverlayBdBackend::create_and_open(
                            &upper_dir,
                            &[],
                            disk_size,
                            512,
                            "zstd",
                            None,
                        )?;
                        let (_layout, stats) =
                            init_apfs_on_backend(&backend, &opts.label, &ops, now_sec)?;
                        let (xid, files, dirs) = verify_apfs_on_backend(&backend)?;
                        drop(backend);
                        tracing::info!(
                            fs = "apfs",
                            xid,
                            files,
                            dirs,
                            write_mib = (stats.write_bytes as f64) / 1_048_576.0,
                            "APFS L0 built directly on OverlayBD"
                        );
                        seal_upper_offline(&upper_dir, &layer0_path, "zstd")?;
                    }
                    DiskFs::Ext4 => {
                        if let Some(dir) = direct_ext4_dir {
                            build_ext4_base_layer(
                                dir,
                                disk_size,
                                &layer0_path,
                                work.path(),
                                &opts.label,
                            )?;
                        } else {
                            let empty = work.path().join("ext4-empty");
                            std::fs::create_dir_all(&empty)?;
                            let base_obd = work.path().join("ext4-empty.zstd.obd");
                            build_ext4_base_layer(
                                &empty,
                                disk_size,
                                &base_obd,
                                work.path(),
                                &opts.label,
                            )?;
                            let upper_dir = work.path().join("ext4-upper");
                            std::fs::create_dir_all(&upper_dir)?;
                            let backend = OverlayBdBackend::create_and_open(
                                &upper_dir,
                                &[base_obd.clone()],
                                disk_size,
                                512,
                                "zstd",
                                None,
                            )?;
                            let _ = apply_ext4_ops_on_backend(&backend, &ops, now_sec)?;
                            drop(backend);
                            let delta_obd = work.path().join("ext4-pop.zstd.obd");
                            seal_upper_offline(&upper_dir, &delta_obd, "zstd")?;
                            flatten_layers_to_layer(&[base_obd, delta_obd], &layer0_path, "zstd")?;
                        }
                        let ro =
                            OverlayBdBackend::open_read_only(&[layer0_path.clone()], 512, None)?;
                        let inodes = verify_ext4_on_backend(&ro)?;
                        tracing::info!(
                            fs = "ext4",
                            inodes_used = inodes,
                            "ext4 L0 built on OverlayBD"
                        );
                    }
                }
                ops.len()
            }
        };

        let l0_bytes = std::fs::metadata(&layer0_path)?.len();
        if is_local_out {
            let out_p = PathBuf::from(&primary_out);
            if let Some(p) = out_p.parent() {
                std::fs::create_dir_all(p)?;
            }
            std::fs::copy(&layer0_path, &out_p)?;
            return Ok(PackOutcome {
                action: if triggered_rebase { "rebase" } else { "create" }.to_string(),
                fs: fs.as_str().to_string(),
                output: primary_out,
                extra_tags: Vec::new(),
                ops_applied,
                layer_count: 1,
                new_layer_bytes: l0_bytes,
                manifest_digest: None,
                elapsed_ms: t0.elapsed().as_millis(),
            });
        }

        let pushed = push_oci_image(
            &opts.data_dir,
            PushArgs {
                reference: primary_oci.clone(),
                layers: vec![layer0_path],
                layer_refs: Vec::new(),
                aux_disk: None,
                kernel_path: None,
                lineage: ImageLineage::default(),
                ecid: None,
                boot_args: None,
                extra_tags: extra_tags.clone(),
                devices: Default::default(),
                runtime_config: None,
                recommend: None,
                image_kind: ImageKind::DataDisk,
                rootfs_fs: fs.rootfs_fs_kind(),
                machine_type: MachineType::default(),
                block_size_hint: Some(opts.consumer_block_size),
                prefetch_hint: Some("on-demand".to_string()),
                startup_manifest_path: None,
                extra_annotations: BTreeMap::new(),
                username: opts.username.clone(),
                password: opts.password.clone(),
            },
        )
        .await?;

        return Ok(PackOutcome {
            action: if triggered_rebase { "rebase" } else { "create" }.to_string(),
            fs: fs.as_str().to_string(),
            output: primary_oci,
            extra_tags,
            ops_applied,
            layer_count: 1,
            new_layer_bytes: l0_bytes,
            manifest_digest: pushed
                .get("manifestDigest")
                .and_then(|v| v.as_str())
                .map(String::from),
            elapsed_ms: t0.elapsed().as_millis(),
        });
    }

    // =========================================================================
    // PATH B: Incremental update or `--from` layering on top of existing disk!
    // =========================================================================
    let work = tempfile::tempdir().context("create incremental temp workdir")?;
    let upper_dir = work.path().join("upper");
    std::fs::create_dir_all(&upper_dir)?;
    std::fs::create_dir_all(&opts.cache_dir)?;

    // Open base (lazy OCI or local `.obd`), auto-detect FS, compute ops (if `Dir`, reading the
    // disk's ACTUAL filesystem tree directly — single source of truth!), and apply in-place!
    let base_oci_uri = base_oci_state.as_ref().map(|(r, ..)| to_lazy_oci_uri(r));
    let base_local_clone = base_local_path.clone();
    let cache_dir_clone = opts.cache_dir.clone();
    let upper_clone = upper_dir.clone();
    let lazy_bs = opts.lazy_block_size;
    let force = opts.force;
    let dry_run = opts.dry_run;
    let fs_override = opts.fs;

    let (detected_fs, ops_count, dry_ops): (DiskFs, usize, Option<Vec<FsOp>>) =
        tokio::task::spawn_blocking(move || -> Result<(DiskFs, usize, Option<Vec<FsOp>>)> {
            let backend = if let Some(ref oci_uri) = base_oci_uri {
                let cfg =
                    LazyOciConfig::new(oci_uri.clone(), cache_dir_clone).with_block_size(lazy_bs);
                OverlayBdBackend::open_oci(cfg, Some(&upper_clone), false, 512, None)
                    .with_context(|| format!("open lazy OCI '{oci_uri}'"))?
            } else {
                let p = base_local_clone.unwrap();
                let ro = OverlayBdBackend::open_read_only(std::slice::from_ref(&p), 512, None)?;
                let cap = ro.capacity_bytes();
                drop(ro);
                OverlayBdBackend::create_and_open(&upper_clone, &[p], cap, 512, "zstd", None)?
            };

            let fs = detect_fs_on_backend(&backend)?;
            if let Some(wanted) = fs_override {
                ensure!(
                    wanted == fs,
                    "--fs {} does not match base disk filesystem {}",
                    wanted.as_str(),
                    fs.as_str()
                );
            }

            if let PackInput::Tar { source, dest } = input {
                ensure!(!dry_run, "--dry-run is not supported with streaming --tar");
                let norm_dest = normalize_disk_path(&dest)?;
                let reader: Box<dyn std::io::Read + Send> = if source == "-" {
                    Box::new(std::io::BufReader::with_capacity(
                        256 * 1024,
                        std::io::stdin(),
                    ))
                } else {
                    Box::new(std::io::BufReader::with_capacity(
                        256 * 1024,
                        std::fs::File::open(&source)
                            .with_context(|| format!("open tar source '{source}'"))?,
                    ))
                };
                let applied = match fs {
                    DiskFs::Apfs => {
                        let (stats, applied) =
                            apply_apfs_tar_on_backend(&backend, reader, &norm_dest, now_sec)?;
                        if applied > 0 {
                            let (xid, files, dirs) = verify_apfs_on_backend(&backend)?;
                            tracing::info!(
                                fs = "apfs",
                                applied,
                                xid,
                                files,
                                dirs,
                                read_kib = stats.read_bytes / 1024,
                                write_kib = stats.write_bytes / 1024,
                                discard_kib = stats.discard_bytes / 1024,
                                "APFS tar delta applied directly on lazy OverlayBD"
                            );
                        }
                        applied
                    }
                    DiskFs::Ext4 => {
                        let (stats, applied) =
                            apply_ext4_tar_on_backend(&backend, reader, &norm_dest, now_sec)?;
                        if applied > 0 {
                            let _ = verify_ext4_on_backend(&backend)?;
                            tracing::info!(
                                fs = "ext4",
                                applied,
                                inodes_used = stats.inodes_used,
                                read_kib = stats.read_bytes / 1024,
                                write_kib = stats.write_bytes / 1024,
                                discard_kib = stats.discard_bytes / 1024,
                                "ext4 tar delta applied directly on lazy OverlayBD"
                            );
                        }
                        applied
                    }
                };
                if applied > 0 {
                    backend.flush()?;
                }
                drop(backend);
                return Ok((fs, applied, None));
            }

            let ops = match input {
                PackInput::Dir {
                    src,
                    dest,
                    excludes,
                } => {
                    let norm_dest = normalize_disk_path(&dest)?;
                    let gs = build_exclude_globset(&excludes)?;
                    let host = scan_host_dir(&src, &gs)?;
                    let disk = match fs {
                        DiskFs::Apfs => scan_apfs_tree(&backend, &norm_dest)?,
                        DiskFs::Ext4 => scan_ext4_tree(&backend, &norm_dest)?,
                    };
                    diff_host_against_disk(
                        &src,
                        &norm_dest,
                        disk.as_ref(),
                        &host,
                        fs == DiskFs::Apfs,
                    )
                }
                PackInput::ApplyOps { ops, .. } => ops,
                PackInput::Tar { .. } => unreachable!(),
            };

            if dry_run {
                return Ok((fs, ops.len(), Some(ops)));
            }
            if !force && ops.is_empty() {
                return Ok((fs, 0, None));
            }

            match fs {
                DiskFs::Apfs => {
                    let stats = apply_apfs_ops_on_backend(&backend, &ops, now_sec)?;
                    let (xid, files, dirs) = verify_apfs_on_backend(&backend)?;
                    tracing::info!(
                        fs = "apfs",
                        ops = ops.len(),
                        xid,
                        files,
                        dirs,
                        read_kib = stats.read_bytes / 1024,
                        write_kib = stats.write_bytes / 1024,
                        discard_kib = stats.discard_bytes / 1024,
                        "APFS delta applied directly on OverlayBD"
                    );
                }
                DiskFs::Ext4 => {
                    let stats = apply_ext4_ops_on_backend(&backend, &ops, now_sec)?;
                    let _ = verify_ext4_on_backend(&backend)?;
                    tracing::info!(
                        fs = "ext4",
                        ops = ops.len(),
                        inodes_used = stats.inodes_used,
                        read_kib = stats.read_bytes / 1024,
                        write_kib = stats.write_bytes / 1024,
                        discard_kib = stats.discard_bytes / 1024,
                        "ext4 delta applied directly on OverlayBD"
                    );
                }
            }
            backend.flush()?;
            drop(backend);
            Ok((fs, ops.len(), None))
        })
        .await
        .context("join incremental OBD worker")??;

    if let Some(ops) = dry_ops {
        crate::ops::write_ops_jsonl(&ops, std::io::stdout())?;
        return Ok(PackOutcome {
            action: "dry-run".to_string(),
            fs: detected_fs.as_str().to_string(),
            output: primary_out,
            extra_tags,
            ops_applied: ops_count,
            layer_count: 0,
            new_layer_bytes: 0,
            manifest_digest: None,
            elapsed_ms: t0.elapsed().as_millis(),
        });
    }

    if !force && ops_count == 0 {
        let (lcount, dig) = match &base_oci_state {
            Some((_, m, d, _)) => (disk_layers_from_manifest(m).len(), Some(d.clone())),
            None => (1, None),
        };
        return Ok(PackOutcome {
            action: "noop".to_string(),
            fs: detected_fs.as_str().to_string(),
            output: if is_local_out {
                primary_out
            } else {
                primary_oci
            },
            extra_tags,
            ops_applied: 0,
            layer_count: lcount,
            new_layer_bytes: 0,
            manifest_digest: dig,
            elapsed_ms: t0.elapsed().as_millis(),
        });
    }

    let delta_obd = work.path().join("delta.zstd.obd");
    seal_upper_offline(&upper_dir, &delta_obd, "zstd")
        .context("seal upper into zstd OverlayBD delta layer")?;
    let delta_bytes = std::fs::metadata(&delta_obd)?.len();

    if is_local_out {
        let out_p = PathBuf::from(&primary_out);
        if let Some(p) = out_p.parent() {
            std::fs::create_dir_all(p)?;
        }
        std::fs::copy(&delta_obd, &out_p)?;
        return Ok(PackOutcome {
            action: "delta".to_string(),
            fs: detected_fs.as_str().to_string(),
            output: primary_out,
            extra_tags: Vec::new(),
            ops_applied: ops_count,
            layer_count: 2,
            new_layer_bytes: delta_bytes,
            manifest_digest: None,
            elapsed_ms: t0.elapsed().as_millis(),
        });
    }

    // OCI push with External base-layer reuse + stateless size-tiered suffix compaction!
    let (base_ref, base_manifest, base_digest, is_inplace) = base_oci_state
        .context("cannot push incremental delta from a local .obd base directly to OCI; pass --from oci://...")?;
    let base_layers = disk_layers_from_manifest(&base_manifest);
    let base_sizes: Vec<u64> = base_layers.iter().map(|d| d.size).collect();

    let (action, final_layer_refs, uploaded_bytes) = if let Some(keep_prefix) =
        plan_suffix_compaction(&base_sizes, delta_bytes, opts.max_layers)
    {
        let mut suffix_paths = Vec::with_capacity(base_layers.len() - keep_prefix + 1);
        for (i, desc) in base_layers.iter().enumerate().skip(keep_prefix) {
            let p = download_layer_blob(
                &opts.data_dir,
                &base_ref,
                &desc.digest,
                desc.size,
                &format!("compact-{i}"),
                opts.username.clone(),
                opts.password.clone(),
            )
            .await?;
            suffix_paths.push(p);
        }
        suffix_paths.push(delta_obd.clone());
        let compacted = work.path().join("compacted-suffix.zstd.obd");
        let sp = suffix_paths.clone();
        let cp = compacted.clone();
        tokio::task::spawn_blocking(move || flatten_layers_to_layer(&sp, &cp, "zstd"))
            .await
            .context("join suffix compaction worker")??;
        let sz = std::fs::metadata(&compacted)?.len();
        tracing::info!(
            fs = detected_fs.as_str(),
            kept_prefix = keep_prefix,
            merged_inputs = suffix_paths.len(),
            merged_kib = sz / 1024,
            "stateless size-tiered suffix compaction complete (L0 untouched)"
        );
        let mut refs: Vec<LayerRef> = base_layers[..keep_prefix]
            .iter()
            .enumerate()
            .map(|(i, d)| parse_external_ref(&base_ref, d, i))
            .collect();
        refs.push(LayerRef::Local {
            path: compacted,
            digest: None,
            size_bytes: Some(sz),
        });
        ("compact", refs, sz)
    } else {
        let mut refs: Vec<LayerRef> = base_layers
            .iter()
            .enumerate()
            .map(|(i, d)| parse_external_ref(&base_ref, d, i))
            .collect();
        refs.push(LayerRef::Local {
            path: delta_obd,
            digest: None,
            size_bytes: Some(delta_bytes),
        });
        (
            if is_inplace { "update" } else { "layer" },
            refs,
            delta_bytes,
        )
    };

    // CAS check before moving in-place tag so concurrent writers never silently clobber each other.
    if is_inplace {
        if let Some((_, _, cur_dig)) = fetch_manifest(
            &opts.data_dir,
            &primary_oci,
            opts.username.clone(),
            opts.password.clone(),
        )
        .await?
        {
            if cur_dig != base_digest {
                bail!(
                    "CAS conflict on '{primary_oci}': changed from {base_digest} to {cur_dig} during pack; re-run"
                );
            }
        }
    }

    let layer_count = final_layer_refs.len();
    let pushed = push_oci_image(
        &opts.data_dir,
        PushArgs {
            reference: primary_oci.clone(),
            layers: Vec::new(),
            layer_refs: final_layer_refs,
            aux_disk: None,
            kernel_path: None,
            lineage: ImageLineage::default(),
            ecid: None,
            boot_args: None,
            extra_tags: extra_tags.clone(),
            devices: Default::default(),
            runtime_config: None,
            recommend: None,
            image_kind: ImageKind::DataDisk,
            rootfs_fs: detected_fs.rootfs_fs_kind(),
            machine_type: MachineType::default(),
            block_size_hint: Some(opts.consumer_block_size),
            prefetch_hint: Some("on-demand".to_string()),
            startup_manifest_path: None,
            extra_annotations: BTreeMap::new(),
            username: opts.username.clone(),
            password: opts.password.clone(),
        },
    )
    .await?;

    Ok(PackOutcome {
        action: action.to_string(),
        fs: detected_fs.as_str().to_string(),
        output: primary_oci,
        extra_tags,
        ops_applied: ops_count,
        layer_count,
        new_layer_bytes: uploaded_bytes,
        manifest_digest: pushed
            .get("manifestDigest")
            .and_then(|v| v.as_str())
            .map(String::from),
        elapsed_ms: t0.elapsed().as_millis(),
    })
}

pub async fn run_inspect(
    data_dir: &Path,
    reference: &str,
    max_layers: usize,
    max_delta_ratio: f64,
    username: Option<String>,
    password: Option<String>,
) -> Result<InspectOutcome> {
    let clean_ref = strip_oci_scheme(reference);
    let (manifest, _, digest) = fetch_manifest(data_dir, &clean_ref, username, password)
        .await?
        .with_context(|| format!("manifest not found for '{clean_ref}'"))?;
    let dlayers = disk_layers_from_manifest(&manifest);
    let sizes: Vec<u64> = dlayers.iter().map(|d| d.size).collect();
    let l0_bytes = sizes.first().copied().unwrap_or(0);
    let delta_bytes: u64 = sizes.iter().skip(1).copied().sum();
    let delta_ratio_pct = if l0_bytes > 0 {
        (delta_bytes as f64 / l0_bytes as f64) * 100.0
    } else {
        0.0
    };
    let rebase_recommended = needs_l0_rebase(&sizes, max_layers, max_delta_ratio);
    let layers = dlayers
        .iter()
        .enumerate()
        .map(|(i, d)| InspectLayerInfo {
            index: i,
            digest: d.digest.clone(),
            size: d.size,
            media_type: d.media_type.clone(),
        })
        .collect();
    Ok(InspectOutcome {
        reference: clean_ref,
        manifest_digest: digest,
        layer_count: sizes.len(),
        l0_bytes,
        delta_bytes,
        delta_ratio_pct,
        rebase_recommended,
        layers,
    })
}
