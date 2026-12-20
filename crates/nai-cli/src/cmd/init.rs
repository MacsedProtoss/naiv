//! `nai image init`, `nai image ipsw ls|prune`, and hidden `nai __internal-mkrootfs` worker.
//!
//! Implements the complete `image-init-and-distribution-design.md` workflow:
//! - Streamlined CLI (`--variant stock|headless|gui`, `--kernel`, advanced `--from`/`--builder-image`)
//! - Signed native `nai-ipsw-helper` for Apple IPSW resolve / inspect / unattended VZ install
//! - Pure-Rust `nai-mkrootfs` (zero Python, zero `diskutil`) running either on host, via `sudo`,
//!   or completely rootless inside a temporary `--builder-image` VM
//! - Content-addressed `blobs/sha256/` storage, full `ImageLineage` (`os_version`, `os_build`,
//!   `dyld_uuid`, `variant`, `kernel_type`, `kernel_digest`), multi-tag registration, and default
//!   local APFS Warm Snapshot capture.

use crate::client::{find_internal_bin, percent_encode, NaiClient};
use crate::output::OutputCtx;
use crate::parse::{absolutize_path, parse_byte_size};
use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use futures_util::StreamExt;
use nai_mkrootfs::{
    build_layered, prepare_stock_raw, LayeredBuildArgs, LayeredBuildResult, StockPrepareArgs,
    StockPrepareResult,
};
use nai_net::{default_dial_sock_path, dial_guest_tcp};
use nai_protocol::{
    BootContractKind, BootMode, DiskBackendKind, DiskMountMode, DiskMountSpec, ImageDetail,
    ImageKind, ImageLineage, ImageRecord, LayerRef, MachineProfile, MountSpec, NetworkMode,
    RootfsFsKind, VmConfig, VmRecord, NAI_AGENT_GUEST_PORT,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as AsyncBufReader};

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum InitVariant {
    /// Unmodified Apple SSV macOS base + offline Data injection of `nai-agent` (default).
    Stock,
    /// Layered minimal headless macOS (`preboot + core`, default Rosetta-stripped).
    Headless,
    /// Layered minimal GUI macOS (`preboot + core + gui`, shares Layer 0/1 with headless).
    Gui,
}

impl InitVariant {
    pub fn as_lineage_variant(self) -> &'static str {
        match self {
            Self::Stock => "stock",
            Self::Headless | Self::Gui => "minimal",
        }
    }
}

#[derive(Args, Debug, Clone)]
pub struct InitArgs {
    /// Target macOS release (`macos:latest`, `macos:26.5`, or `macos:26.5-25F71`).
    #[arg(default_value = "macos:latest")]
    pub target: String,

    /// Base image variant: `stock` (default), `headless` (minimal CLI), or `gui` (minimal desktop).
    #[arg(long, value_enum, default_value_t = InitVariant::Stock)]
    pub variant: InitVariant,

    /// Custom kernel registered via `nai kernel` (e.g. `naios`) or path to a local `.im4p` file.
    #[arg(long)]
    pub kernel: Option<String>,

    /// Explicit source: local `.ipsw` path, official IPSW URL, or local base image name.
    #[arg(long, help_heading = "Advanced Options")]
    pub from: Option<String>,

    /// Rootless Builder VM image for APFS offline preparation (never invokes host `sudo`).
    #[arg(long, env = "NAI_BUILDER_IMAGE", help_heading = "Advanced Options")]
    pub builder_image: Option<String>,

    /// Additional or custom output image tag(s) (repeatable).
    #[arg(short = 't', long = "tag", help_heading = "Advanced Options")]
    pub tags: Vec<String>,

    /// Logical virtual disk capacity (e.g. `64G`, `100G`).
    #[arg(long, default_value = "64G", help_heading = "Advanced Options")]
    pub disk_size: String,

    /// Default guest administrator account name.
    #[arg(long, default_value = "nai", help_heading = "Advanced Options")]
    pub user: String,

    /// Default guest administrator account password.
    #[arg(long, default_value = "nai", help_heading = "Advanced Options")]
    pub password: String,

    /// Skip capturing a default local APFS Warm Snapshot after initialization.
    #[arg(long = "no-snapshot", help_heading = "Advanced Options")]
    pub no_snapshot: bool,

    /// Keep x86_64/Rosetta slices when building `headless`/`gui` variants (stripped by default).
    #[arg(long = "keep-rosetta", help_heading = "Advanced Options")]
    pub keep_rosetta: bool,

    /// Escape hatch: skip injecting `nai-agent` (raw OS import only).
    #[arg(long = "no-agent", help_heading = "Advanced Options")]
    pub no_agent: bool,
}

#[derive(Subcommand, Debug)]
pub enum IpswCmd {
    /// List cached local IPSW files (add `--remote` to query Apple's public IPSW catalog).
    Ls {
        #[arg(long)]
        remote: bool,
    },
    /// Remove cached `.ipsw` downloads from `<data_dir>/cache/ipsw/`.
    Prune {
        /// Keep the newest cached IPSW file and remove older ones.
        #[arg(long)]
        keep_latest: bool,
    },
}

/// Hidden internal worker subcommand (`nai __internal-mkrootfs`) invoked either under `sudo` on
/// host or mounted read-only via `virtio-fs` inside a rootless `--builder-image` VM.
#[derive(Subcommand, Debug)]
pub enum InternalMkrootfsCmd {
    /// Prepare a Stock macOS `root.raw` Data volume offline (leaves SSV System untouched).
    Stock {
        #[arg(long)]
        root_disk: PathBuf,
        #[arg(long)]
        is_block_dev: bool,
        #[arg(long)]
        agent_bin: Option<PathBuf>,
        #[arg(long)]
        inject_agent: bool,
        #[arg(long)]
        user: String,
        #[arg(long)]
        password: String,
        #[arg(long)]
        meta_out: PathBuf,
        #[arg(long)]
        chown_uid: Option<u32>,
        #[arg(long)]
        chown_gid: Option<u32>,
    },
    /// Run pure-Rust `layered` minimal stripping (`preboot + core [+ gui]`).
    Layered {
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        source_is_block_dev: bool,
        #[arg(long)]
        source_live_root: bool,
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long)]
        os_tag: String,
        #[arg(long, default_value_t = 64)]
        virtual_size_gib: u64,
        #[arg(long)]
        with_gui: bool,
        #[arg(long)]
        strip_rosetta: bool,
        #[arg(long)]
        agent_bin: PathBuf,
        #[arg(long)]
        netinit_bin: Option<PathBuf>,
        #[arg(long, default_value = "admin")]
        gui_user: String,
        #[arg(long, default_value = "admin")]
        gui_password: String,
        #[arg(long, default_value = "zstd")]
        compression: String,
        #[arg(long)]
        raw_only: bool,
        #[arg(long)]
        keep_raw: bool,
        #[arg(long)]
        meta_out: PathBuf,
        #[arg(long)]
        chown_uid: Option<u32>,
        #[arg(long)]
        chown_gid: Option<u32>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecMode {
    HostDirect,
    HostSudo,
    BuilderVm { image: String },
}

/// Pure 4-rule privilege & execution mode selector (matching `image-init-and-distribution-design.md` §2.1):
/// 1. Explicit non-empty `--builder-image <IMAGE>` -> strictly `BuilderVm` (never host `sudo`).
/// 2. `is_root` -> `HostDirect`.
/// 3. Non-root with a matching local Stock base image -> automatic `BuilderVm` (rootless).
/// 4. Non-root without any local base image -> `HostSudo` on interactive TTY, else fail fast.
pub fn select_exec_mode(
    explicit_builder: Option<&str>,
    local_stock_base: Option<&str>,
    is_root: bool,
    is_tty: bool,
) -> Result<ExecMode> {
    if let Some(b) = explicit_builder.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(ExecMode::BuilderVm {
            image: b.to_string(),
        });
    }
    if is_root {
        return Ok(ExecMode::HostDirect);
    }
    if let Some(stock) = local_stock_base.filter(|s| !s.trim().is_empty()) {
        return Ok(ExecMode::BuilderVm {
            image: stock.to_string(),
        });
    }
    if is_tty {
        return Ok(ExecMode::HostSudo);
    }
    bail!("APFS offline preparation requires root privileges or a Builder VM; pass --builder-image <image> for rootless in-VM init, or run with sudo")
}

#[derive(Debug, Deserialize)]
struct HelperResolveOut {
    url: String,
    os_version: String,
    os_build: String,
}

#[derive(Debug, Deserialize)]
struct HelperInstallMeta {
    root_raw: PathBuf,
    aux_raw: PathBuf,
    ecid: u64,
    os_version: String,
    os_build: String,
}

#[derive(Debug, Deserialize)]
struct KernelMetadata {
    name: String,
    os_build: String,
    sha256: String,
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn sha256_file(path: &Path) -> Result<(String, u64)> {
    let mut f = File::open(path).with_context(|| format!("open '{}'", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((format!("sha256:{}", hex::encode(hasher.finalize())), total))
}

fn safe_dir_name(name: &str) -> String {
    name.chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' | '.' => c,
            _ => '_',
        })
        .collect()
}

/// Content-addressed ingest of `src` into `<data_dir>/blobs/sha256/<hex>` with symlink at `link`,
/// caching `(src_path -> (digest, size, blob_path))` in `cache` so multi-tag registration hashes
/// every multi-GiB layer at most ONCE.
fn ingest_blob_and_symlink(
    data_dir: &Path,
    src: &Path,
    link: &Path,
    cache: &mut std::collections::HashMap<PathBuf, (String, u64, PathBuf)>,
) -> Result<(String, u64)> {
    let (digest, size, blob_path) = if let Some(hit) = cache.get(src) {
        hit.clone()
    } else {
        let (digest, size) = sha256_file(src)?;
        let hex_hash = digest.strip_prefix("sha256:").unwrap_or(&digest);
        let blobs_dir = data_dir.join("blobs").join("sha256");
        fs::create_dir_all(&blobs_dir)?;
        let blob_path = blobs_dir.join(hex_hash);
        if !blob_path.is_file() {
            let tmp = blobs_dir.join(format!(".{hex_hash}.tmp.{}", std::process::id()));
            nai_mkrootfs::fs::cow_clone_file(src, &tmp)?;
            fs::rename(&tmp, &blob_path)?;
        }
        cache.insert(src.to_path_buf(), (digest.clone(), size, blob_path.clone()));
        (digest, size, blob_path)
    };
    if let Some(parent) = link.parent() {
        fs::create_dir_all(parent)?;
    }
    if link.symlink_metadata().is_ok() {
        let _ = fs::remove_file(link);
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(&blob_path, link).with_context(|| {
        format!(
            "symlink '{}' -> '{}'",
            link.display(),
            blob_path.display()
        )
    })?;
    #[cfg(not(unix))]
    fs::copy(&blob_path, link)?;
    Ok((digest, size))
}

fn chown_if_requested(path: &Path, uid: Option<u32>, gid: Option<u32>) {
    if let (Some(u), Some(g)) = (uid, gid) {
        if let Ok(c) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) {
            unsafe {
                libc::chown(c.as_ptr(), u, g);
            }
        }
    }
}

/// Run the hidden `nai __internal-mkrootfs` worker (executed either under `sudo` or inside Guest VM).
pub fn handle_internal_mkrootfs(cmd: InternalMkrootfsCmd) -> Result<()> {
    match cmd {
        InternalMkrootfsCmd::Stock {
            root_disk,
            is_block_dev,
            agent_bin,
            inject_agent,
            user,
            password,
            meta_out,
            chown_uid,
            chown_gid,
        } => {
            let res = prepare_stock_raw(&StockPrepareArgs {
                root_disk: root_disk.clone(),
                is_block_dev,
                agent_bin,
                inject_agent,
                user,
                password,
            })?;
            if let Some(p) = meta_out.parent() {
                fs::create_dir_all(p)?;
            }
            fs::write(&meta_out, serde_json::to_vec_pretty(&res)?)?;
            chown_if_requested(&meta_out, chown_uid, chown_gid);
            if !is_block_dev {
                chown_if_requested(&root_disk, chown_uid, chown_gid);
            }
            Ok(())
        }
        InternalMkrootfsCmd::Layered {
            source,
            source_is_block_dev,
            source_live_root,
            out_dir,
            os_tag,
            virtual_size_gib,
            with_gui,
            strip_rosetta,
            agent_bin,
            netinit_bin,
            gui_user,
            gui_password,
            compression,
            raw_only,
            keep_raw,
            meta_out,
            chown_uid,
            chown_gid,
        } => {
            let res = build_layered(&LayeredBuildArgs {
                source_img: source,
                source_is_block_dev,
                source_live_root,
                out_dir: out_dir.clone(),
                os_tag,
                virtual_size_gib,
                with_gui,
                strip_rosetta,
                agent_bin,
                netinit_bin,
                gui_user,
                gui_password,
                compression,
                raw_only,
                keep_raw,
            })?;
            if let Some(p) = meta_out.parent() {
                fs::create_dir_all(p)?;
            }
            fs::write(&meta_out, serde_json::to_vec_pretty(&res)?)?;
            chown_if_requested(&meta_out, chown_uid, chown_gid);
            for opt in [
                &res.preboot_raw,
                &res.core_raw,
                &res.gui_raw,
                &res.preboot_obd,
                &res.core_obd,
                &res.gui_obd,
            ] {
                if let Some(p) = opt {
                    chown_if_requested(p, chown_uid, chown_gid);
                }
            }
            Ok(())
        }
    }
}

fn find_ipsw_helper() -> Result<PathBuf> {
    let bin = find_internal_bin("nai-ipsw-helper");
    if bin.is_file() {
        return Ok(bin);
    }
    bail!(
        "nai-ipsw-helper not found (looked at '{}'); run `scripts/build-ipsw-helper.sh` to build and sign it",
        bin.display()
    )
}

fn find_agent_bin() -> Result<PathBuf> {
    let bin = find_internal_bin("nai-agent");
    if bin.is_file() {
        return Ok(bin);
    }
    bail!(
        "nai-agent binary not found beside `nai` (looked at '{}'); build with `cargo build --release -p nai-agent`",
        bin.display()
    )
}

fn find_netinit_bin() -> Option<PathBuf> {
    let bin = find_internal_bin("nai-netinit");
    bin.is_file().then_some(bin)
}

fn run_helper_json<T: for<'de> Deserialize<'de>>(helper: &Path, args: &[&str]) -> Result<T> {
    let out = Command::new(helper)
        .args(args)
        .output()
        .with_context(|| format!("spawn {} {:?}", helper.display(), args))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("nai-ipsw-helper {:?} failed: {}", args, stderr.trim());
    }
    serde_json::from_slice(&out.stdout)
        .with_context(|| format!("parse nai-ipsw-helper {:?} JSON output", args))
}

async fn download_ipsw_resumable(url: &str, dest: &Path) -> Result<()> {
    if dest.is_file() {
        eprintln!("[init] reusing cached IPSW: {}", dest.display());
        return Ok(());
    }
    if let Some(p) = dest.parent() {
        fs::create_dir_all(p)?;
    }
    let part = dest.with_extension("ipsw.part");
    let existing_len = fs::metadata(&part).map(|m| m.len()).unwrap_or(0);

    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(30))
        .build()?;
    let mut req = client.get(url);
    if existing_len > 0 {
        req = req.header(reqwest::header::RANGE, format!("bytes={existing_len}-"));
    }
    let resp = req
        .send()
        .await
        .with_context(|| format!("download IPSW from {url}"))?;
    if !resp.status().is_success() && resp.status() != reqwest::StatusCode::PARTIAL_CONTENT {
        bail!("IPSW download failed: HTTP {}", resp.status());
    }
    let resuming = resp.status() == reqwest::StatusCode::PARTIAL_CONTENT && existing_len > 0;
    let total = resp
        .content_length()
        .map(|l| if resuming { l + existing_len } else { l });

    let mut file = if resuming {
        OpenOptions::new().create(true).append(true).open(&part)?
    } else {
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&part)?
    };

    let mut downloaded = if resuming { existing_len } else { 0 };
    let mut last_pct = 999u64;
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk?;
        file.write_all(&bytes)?;
        downloaded += bytes.len() as u64;
        if let Some(tot) = total.filter(|&t| t > 0) {
            let pct = (downloaded * 100) / tot;
            if pct != last_pct {
                last_pct = pct;
                eprint!(
                    "\r[init] downloading IPSW: {:>3}% ({:.2} / {:.2} GiB)",
                    pct,
                    downloaded as f64 / (1024.0 * 1024.0 * 1024.0),
                    tot as f64 / (1024.0 * 1024.0 * 1024.0),
                );
                let _ = std::io::stderr().flush();
            }
        }
    }
    eprintln!();
    file.sync_all()?;
    drop(file);
    fs::rename(&part, dest)?;
    Ok(())
}

fn run_ipsw_install(
    helper: &Path,
    ipsw_path: &Path,
    out_dir: &Path,
    disk_gb: u64,
) -> Result<HelperInstallMeta> {
    eprintln!(
        "[init] installing macOS IPSW via Virtualization.framework ({} -> {}, {} GiB)...",
        ipsw_path.display(),
        out_dir.display(),
        disk_gb
    );
    let mut child = Command::new(helper)
        .arg("install")
        .arg(ipsw_path)
        .arg(out_dir)
        .arg(disk_gb.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawn nai-ipsw-helper install")?;

    let stderr = child.stderr.take().unwrap();
    let reader = BufReader::new(stderr);
    for line in reader.lines().map_while(Result::ok) {
        if let Ok(v) = serde_json::from_str::<Value>(&line) {
            if let Some(pct) = v.get("percent").and_then(|p| p.as_u64()) {
                eprint!("\r[init] installing macOS: {:>3}%", pct);
                let _ = std::io::stderr().flush();
                continue;
            }
        }
        eprintln!("{line}");
    }
    eprintln!();

    let output = child.wait_with_output()?;
    if !output.status.success() {
        bail!("nai-ipsw-helper install failed ({})", output.status);
    }
    let meta_path = out_dir.join("install-meta.json");
    let raw = fs::read(&meta_path)
        .with_context(|| format!("read '{}'", meta_path.display()))?;
    serde_json::from_slice(&raw).context("parse install-meta.json")
}

/// Resolve `--kernel <NAME|PATH>` and enforce `os_build` match when using a registered kernel.
fn resolve_kernel_spec(
    data_dir: &Path,
    spec: &str,
    target_os_build: &str,
) -> Result<(PathBuf, String)> {
    let as_path = Path::new(spec);
    if as_path.is_file() || spec.contains('/') || spec.ends_with(".im4p") || spec.ends_with(".macho")
    {
        let abs = absolutize_path(as_path)?;
        if !abs.is_file() {
            bail!("kernel file not found: '{}'", abs.display());
        }
        let (digest, _) = sha256_file(&abs)?;
        return Ok((abs, digest));
    }

    // Look up registered kernel under `<data_dir>/kernels/<build>/<name>/`
    let kernels_root = data_dir.join("kernels");
    let exact_dir = kernels_root.join(target_os_build).join(spec);
    let exact_meta = exact_dir.join("metadata.json");
    let exact_kc = exact_dir.join("kernelcache.im4p");
    if exact_meta.is_file() && exact_kc.is_file() {
        let meta: KernelMetadata = serde_json::from_slice(&fs::read(&exact_meta)?)?;
        if !meta.os_build.eq_ignore_ascii_case(target_os_build) {
            bail!(
                "kernel '{}' is built for macOS Build '{}' which does not match target Build '{}'",
                meta.name,
                meta.os_build,
                target_os_build
            );
        }
        return Ok((exact_kc, meta.sha256));
    }

    // Check if the kernel exists for a *different* build so we can report an exact build-mismatch error!
    if let Ok(builds) = fs::read_dir(&kernels_root) {
        for ent in builds.flatten() {
            let b_name = ent.file_name().to_string_lossy().to_string();
            let cand = ent.path().join(spec).join("metadata.json");
            if cand.is_file() {
                bail!(
                    "kernel '{spec}' is registered for macOS Build '{b_name}', which does not match target Build '{target_os_build}' (run `nai kernel build <ver>-{target_os_build} --name {spec}`)"
                );
            }
        }
    }

    bail!(
        "kernel '{spec}' not found for Build '{target_os_build}' under '{}'; run `nai kernel ls` or `nai kernel import <path.im4p> --build {target_os_build} --name {spec}`",
        kernels_root.display()
    )
}

async fn find_matching_local_stock_base(
    client: &NaiClient,
    target: &str,
) -> Option<ImageDetail> {
    let imgs: Vec<ImageDetail> = client.get_typed("/v1/images").await.ok()?;
    let cleaned = target.strip_prefix("macos:").unwrap_or(target);
    // Exact name match first
    if let Some(hit) = imgs
        .iter()
        .find(|i| i.name == target || i.name == format!("macos:{cleaned}-base"))
    {
        return Some(hit.clone());
    }
    // Match by lineage (variant == "stock") & version/build
    imgs.into_iter().find(|i| {
        let is_stock = i.lineage.variant.as_deref() == Some("stock")
            || i.name.ends_with("-base");
        if !is_stock {
            return false;
        }
        if cleaned == "latest" || cleaned.is_empty() {
            return true;
        }
        let ver = i.lineage.os_version.as_deref().unwrap_or("");
        let bld = i.lineage.os_build.as_deref().unwrap_or("");
        ver == cleaned
            || bld.eq_ignore_ascii_case(cleaned)
            || format!("{ver}-{bld}").eq_ignore_ascii_case(cleaned)
    })
}

/// Export an existing local OverlayBD image's layer stack into a sparse raw disk file (`out_raw`)
/// so `--variant headless|gui` can derive offline from a local Stock base without re-installing IPSW.
fn export_image_to_raw(detail: &ImageDetail, out_raw: &Path) -> Result<()> {
    let layers: Vec<PathBuf> = detail
        .layers
        .iter()
        .map(|l| PathBuf::from(&l.path))
        .filter(|p| p.is_file())
        .collect();
    if layers.is_empty() {
        bail!(
            "source image '{}' has no local materialized OverlayBD layers (run `nai image materialize {}` first)",
            detail.name,
            detail.name
        );
    }
    eprintln!(
        "[init] materializing sparse raw source disk from '{}' ({} layer(s))...",
        detail.name,
        layers.len()
    );
    let backend = nai_storage::OverlayBdBackend::open_read_only(&layers, 512, None)?;
    let vsize = <nai_storage::OverlayBdBackend as nai_storage::BlockBackend>::capacity_bytes(&backend);
    let mut dst = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(out_raw)?;
    dst.set_len(vsize)?;

    let chunk_sz: usize = 4 * 1024 * 1024;
    let mut buf = vec![0u8; chunk_sz];
    let mut off: u64 = 0;
    while off < vsize {
        let want = ((vsize - off) as usize).min(chunk_sz);
        <nai_storage::OverlayBdBackend as nai_storage::BlockBackend>::read_at(
            &backend,
            off,
            &mut buf[..want],
        )?;
        if buf[..want].iter().any(|&b| b != 0) {
            std::io::Seek::seek(&mut dst, std::io::SeekFrom::Start(off))?;
            dst.write_all(&buf[..want])?;
        }
        off += want as u64;
    }
    dst.sync_all()?;
    Ok(())
}

/// Send a single JSON-line RPC request directly to guest `nai-agent` over `dial_sock`.
async fn send_agent_rpc(dial_sock: &Path, payload: Value, timeout: Duration) -> Result<Value> {
    let stream = tokio::time::timeout(
        Duration::from_secs(10),
        dial_guest_tcp(dial_sock, NAI_AGENT_GUEST_PORT),
    )
    .await
    .context("timed out dialing guest nai-agent")??;
    let (r, mut w) = stream.into_split();
    let mut line = serde_json::to_vec(&payload)?;
    line.push(b'\n');
    w.write_all(&line).await?;
    w.flush().await?;
    let mut reader = AsyncBufReader::new(r);
    let mut resp_line = String::new();
    let n = tokio::time::timeout(timeout, reader.read_line(&mut resp_line))
        .await
        .context("timed out waiting for nai-agent response")??;
    if n == 0 {
        bail!("nai-agent closed connection without response");
    }
    let val: Value = serde_json::from_str(resp_line.trim())?;
    Ok(val)
}

async fn agent_exec_checked(dial_sock: &Path, shell_cmd: &str, timeout: Duration) -> Result<String> {
    let val = send_agent_rpc(
        dial_sock,
        json!({
            "op": "exec",
            "cmd": "/bin/sh",
            "args": ["-c", shell_cmd],
        }),
        timeout,
    )
    .await?;
    if !val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        let err = val
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown agent exec error");
        let out = val.get("output").and_then(|v| v.as_str()).unwrap_or("");
        bail!("in-VM command failed: {err}{}", if out.is_empty() { String::new() } else { format!("\n{out}") });
    }
    Ok(val
        .get("output")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string())
}

/// Run an ephemeral Builder VM from `builder_image`, mount `nai` + `nai-agent` RO via `virtio-fs`,
/// attach `source_raw` as RO `virtio-blk` (or RW `root.raw` for Stock), and run
/// `nai-mkrootfs` inside Guest root without ever invoking host `sudo`.
async fn run_in_builder_vm(
    client: &NaiClient,
    builder_image: &str,
    disk_mounts: Vec<MountSpec>,
    stage_dir: &Path,
    mkrootfs_args: Vec<String>,
) -> Result<()> {
    let self_exe = std::env::current_exe().context("resolve current nai binary path")?;
    let bin_dir = self_exe
        .parent()
        .ok_or_else(|| anyhow!("cannot determine directory of nai binary"))?;
    let self_name = self_exe
        .file_name()
        .ok_or_else(|| anyhow!("invalid nai binary name"))?
        .to_string_lossy()
        .to_string();

    // Prefer lightweight standalone `nai-mkrootfs` (zero GUI frameworks -> runs in Headless VMs too!)
    let mut full_cmd = if bin_dir.join("nai-mkrootfs").is_file() {
        vec!["/tmp/nai-mkrootfs-work/bin/nai-mkrootfs".to_string()]
    } else {
        vec![
            format!("/tmp/nai-mkrootfs-work/bin/{self_name}"),
            "__internal-mkrootfs".to_string(),
        ]
    };
    full_cmd.extend(mkrootfs_args);
    let shell_cmd = full_cmd
        .iter()
        .map(|a| format!("'{}'", a.replace('\'', "'\\''")))
        .collect::<Vec<_>>()
        .join(" ");

    run_shell_in_builder_vm(
        client,
        builder_image,
        disk_mounts,
        stage_dir,
        stage_dir,
        &shell_cmd,
    )
    .await
}

async fn wait_vm_agent_ready(
    client: &NaiClient,
    vm_id: &str,
    dial_sock: &Path,
    timeout: Duration,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Ok(val) = send_agent_rpc(dial_sock, json!({ "op": "ping" }), Duration::from_secs(5)).await {
            if val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                return Ok(());
            }
        }
        // Fail fast if VM exited prematurely
        if let Ok(info) = client
            .get_json(&format!("/v1/vms/{}", percent_encode(vm_id)))
            .await
        {
            let state = info
                .get("state")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if state == "stopped" || state == "error" {
                bail!("temporary VM '{vm_id}' exited prematurely (state={state})");
            }
        }
        if tokio::time::Instant::now() >= deadline {
            let serial_path = client.data_dir().join("run").join(vm_id).join("serial.log");
            let hint = fs::read_to_string(&serial_path)
                .ok()
                .map(|s| {
                    let tail: Vec<&str> = s.lines().rev().take(10).collect();
                    let mut rev = tail;
                    rev.reverse();
                    rev.join("\n  ")
                })
                .unwrap_or_default();
            bail!(
                "VM '{vm_id}' did not reach nai-agent readiness within {:?}{}",
                timeout,
                if hint.is_empty() {
                    String::new()
                } else {
                    format!("\nserial.log tail:\n  {hint}")
                }
            );
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Boot Stock `root.raw` once in headless mode so `firstboot.sh` creates the default user and
/// disables Spotlight/Updates, extracts `dyld_shared_cache_arm64e` UUID if not yet known, then
/// cleanly `quiesce_fs` + `poweroff` before OverlayBD sealing.
async fn converge_stock_firstboot(
    client: &NaiClient,
    root_raw: &Path,
    aux_raw: &Path,
    ecid: u64,
) -> Result<Option<String>> {
    let short = &uuid::Uuid::new_v4().to_string()[..8];
    let vm_id = format!("init-stock-{short}");
    let run_dir = client.data_dir().join("run").join(&vm_id);
    let cfg = VmConfig {
        vm_id: vm_id.clone(),
        name: vm_id.clone(),
        profile: MachineProfile::MacosHeadless,
        boot_mode: BootMode::Ambrosia {
            firmware_path: nai_protocol::default_firmware_path(),
            boot_args: Some("serial=3".to_string()),
            ecid: Some(ecid),
        },
        cpus: 4,
        memory_mib: 4096,
        disk_backend: DiskBackendKind::RawApfs,
        root_disk: root_raw.to_path_buf(),
        aux_disk: Some(aux_raw.to_path_buf()),
        overlaybd_lower_layers: vec![],
        overlaybd_upper_dir: None,
        image_id: None,
        snapshot_parent_id: None,
        restore_from: None,
        network_mode: NetworkMode::DynamicProxy,
        networks: vec![],
        network_policy: Default::default(),
        network_airgapped: false,
        always_denied_cidrs: vec![],
        serial_log: Some(run_dir.join("serial.log")),
        control_sock: run_dir.join(format!("vm-{vm_id}.ctrl.sock")),
        dial_sock: default_dial_sock_path(&run_dir, &vm_id),
        vsock_sock: None,
        inherited_lease_fds: vec![],
        display_width: None,
        display_height: None,
        display_hidpi: false,
        mounts: vec![],
        reserved_fs_slots: 0,
        ports: vec![],
        camera: None,
        camera_label: None,
        memory_reclaim: Default::default(),
        kernel_override: None,
        kernel_digest: None,
        dax_mode: nai_protocol::DaxMode::Auto,
        dax_file: None,
        labels: Default::default(),
    };

    eprintln!("[init] running Stock headless first-boot convergence ({vm_id})...");
    let started: VmRecord = client
        .post_typed(
            "/v1/vms",
            &json!({ "config": cfg, "start": true, "cold": true }),
        )
        .await?;

    let conv_res = async {
        wait_vm_agent_ready(client, &vm_id, &started.dial_sock, Duration::from_secs(300)).await?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(180);
        loop {
            if agent_exec_checked(
                &started.dial_sock,
                "test -f /var/db/.nai-firstboot-done",
                Duration::from_secs(15),
            )
            .await
            .is_ok()
            {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                bail!("Stock firstboot.sh did not complete within 180s");
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        // Read the 16-byte dyld_shared_cache_arm64e UUID at header offset 0x58 while Cryptex is mounted.
        let probed_dyld_uuid = agent_exec_checked(
            &started.dial_sock,
            "for p in /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e /System/Library/dyld/dyld_shared_cache_arm64e; do if [ -f \"$p\" ]; then dd if=\"$p\" bs=1 skip=88 count=16 2>/dev/null | xxd -p -c 16; break; fi; done",
            Duration::from_secs(15),
        )
        .await
        .ok()
        .and_then(|hex_str| {
            let clean = hex_str.trim();
            if clean.len() == 32 && clean.chars().all(|c| c.is_ascii_hexdigit()) {
                let u = clean.to_ascii_uppercase();
                Some(format!(
                    "{}-{}-{}-{}-{}",
                    &u[0..8],
                    &u[8..12],
                    &u[12..16],
                    &u[16..20],
                    &u[20..32]
                ))
            } else {
                None
            }
        });

        // Clean filesystem quiesce + graceful PSCI poweroff
        let _ = send_agent_rpc(
            &started.dial_sock,
            json!({
                "op": "quiesce_fs",
                "clean_caches": true,
                "trim": true,
                "trim_ubc": false,
            }),
            Duration::from_secs(60),
        )
        .await;
        let _ = send_agent_rpc(
            &started.dial_sock,
            json!({ "op": "poweroff", "timeout_secs": 30 }),
            Duration::from_secs(15),
        )
        .await;
        // Wait for clean VM exit (up to 45s) before stopping/deleting
        for _ in 0..45 {
            if let Ok(info) = client
                .get_json(&format!("/v1/vms/{}", percent_encode(&vm_id)))
                .await
            {
                if info.get("state").and_then(|v| v.as_str()) == Some("stopped") {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        Ok(probed_dyld_uuid)
    }
    .await;

    let _ = client
        .delete_json(&format!("/v1/vms/{}?force=true", percent_encode(&vm_id)))
        .await;
    conv_res
}

fn invoke_sudo_mkrootfs(args: &[String]) -> Result<()> {
    let self_exe = std::env::current_exe().context("resolve current nai binary path")?;
    eprintln!("[init] requesting sudo ONLY for APFS offline disk preparation...");
    let status = Command::new("sudo")
        .arg(&self_exe)
        .arg("__internal-mkrootfs")
        .args(args)
        .status()
        .context("invoke sudo nai __internal-mkrootfs")?;
    if !status.success() {
        bail!("sudo nai __internal-mkrootfs exited with {status}");
    }
    Ok(())
}

/// Register one or more tags pointing to the same content-addressed blobs under `<data_dir>`.
#[allow(clippy::too_many_arguments)]
async fn register_image_tags(
    client: &NaiClient,
    tags: &[String],
    layer_src_paths: &[(&str, &Path)],
    aux_src: Option<&Path>,
    kernel_src: Option<&Path>,
    ecid: Option<u64>,
    boot_args: Option<String>,
    profile: MachineProfile,
    lineage: ImageLineage,
    virtual_size: u64,
    blob_cache: &mut std::collections::HashMap<PathBuf, (String, u64, PathBuf)>,
) -> Result<Vec<ImageRecord>> {
    let data_dir = client.data_dir();
    let mut records = Vec::with_capacity(tags.len());
    for tag in tags {
        let img_dir = data_dir.join("images").join(safe_dir_name(tag));
        fs::create_dir_all(&img_dir)?;

        let mut layers = Vec::with_capacity(layer_src_paths.len());
        let mut layer_refs = Vec::with_capacity(layer_src_paths.len());
        for (title, src) in layer_src_paths {
            let link = img_dir.join(title);
            let (digest, size_bytes) = ingest_blob_and_symlink(data_dir, src, &link, blob_cache)?;
            layers.push(link.clone());
            layer_refs.push(LayerRef::Local {
                path: link,
                digest: Some(digest),
                size_bytes: Some(size_bytes),
            });
        }

        let (aux_path, aux_digest) = if let Some(a) = aux_src {
            let link = img_dir.join("aux.img");
            let (d, _) = ingest_blob_and_symlink(data_dir, a, &link, blob_cache)?;
            (Some(link), Some(d))
        } else {
            (None, None)
        };

        let mut eff_lineage = lineage.clone();
        let kernel_path = if let Some(k) = kernel_src {
            let link = img_dir.join("kernelcache.im4p");
            let (d, _) = ingest_blob_and_symlink(data_dir, k, &link, blob_cache)?;
            eff_lineage.kernel_digest = Some(d);
            if eff_lineage.kernel_type.is_none() {
                eff_lineage.kernel_type = Some("naios-xnu".to_string());
            }
            Some(link)
        } else {
            if eff_lineage.kernel_type.is_none() {
                eff_lineage.kernel_type = Some("stock".to_string());
            }
            None
        };

        let root_path = layers[0].clone();
        let rec = ImageRecord {
            name: tag.clone(),
            backend: DiskBackendKind::OverlayBd,
            root_path,
            layers,
            layer_refs,
            aux_path,
            aux_digest,
            storage_block_size: None,
            storage_prefetch: None,
            startup_manifest_path: None,
            startup_manifest_digest: None,
            ecid,
            kernel_path,
            lineage: eff_lineage,
            boot_args: boot_args.clone(),
            oci_reference: None,
            oci_digest: None,
            profile,
            kind: ImageKind::Macos,
            rootfs_fs: RootfsFsKind::Apfs,
            boot_contract: BootContractKind::VmappleDirect,
            runtime_config: Default::default(),
            warm_snapshot_id: None,
            build_provenance: None,
            virtual_size,
            created_at_unix_ms: now_unix_ms(),
        };

        let _: Value = client
            .post_json("/v1/images/register", &json!({ "record": &rec }))
            .await
            .with_context(|| format!("register image '{tag}'"))?;
        records.push(rec);
    }
    Ok(records)
}

/// Main `nai image init` orchestrator.
pub async fn handle_init(client: &NaiClient, args: InitArgs, out: OutputCtx) -> Result<()> {
    let data_dir = client.data_dir();
    let disk_bytes = parse_byte_size(&args.disk_size)?;
    let disk_gb = (disk_bytes / (1024 * 1024 * 1024)).max(32);

    let staging_root = data_dir
        .join("staging")
        .join(format!("init-{}", &uuid::Uuid::new_v4().to_string()[..8]));
    fs::create_dir_all(&staging_root)?;

    let result = run_init_inner(client, &args, &staging_root, disk_gb).await;
    let _ = fs::remove_dir_all(&staging_root);

    let summary = result?;
    if out.is_json() {
        out.print_value(&summary)
    } else if out.quiet {
        if let Some(arr) = summary.get("images").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(name) = item.as_str() {
                    out.print_id(name);
                }
            }
        }
        Ok(())
    } else {
        println!(
            "Initialized macOS {} ({}) [variant={:?}]",
            summary["os_version"].as_str().unwrap_or("?"),
            summary["os_build"].as_str().unwrap_or("?"),
            args.variant
        );
        if let Some(uuid) = summary["dyld_uuid"].as_str() {
            println!("  dyld.uuid : {uuid}");
        }
        if let Some(arr) = summary["images"].as_array() {
            let names: Vec<&str> = arr.iter().filter_map(|v| v.as_str()).collect();
            println!("  tags      : {}", names.join(", "));
        }
        if let Some(ws) = summary["warm_snapshot_id"].as_str() {
            println!("  warm snap : {ws}");
        }
        Ok(())
    }
}

async fn run_init_inner(
    client: &NaiClient,
    args: &InitArgs,
    staging_root: &Path,
    disk_gb: u64,
) -> Result<Value> {
    let data_dir = client.data_dir();
    let is_root = unsafe { libc::geteuid() } == 0;
    let is_tty = std::io::stdin().is_terminal();
    let cur_uid = unsafe { libc::getuid() };
    let cur_gid = unsafe { libc::getgid() };

    // 1. Discover whether a local matching Stock base image already exists
    let local_stock = find_matching_local_stock_base(client, &args.target).await;

    // 2. Resolve input source (existing local image vs local IPSW vs Apple CDN IPSW)
    let mut source_raw = staging_root.join("root.raw");
    let mut aux_raw = staging_root.join("aux.raw");
    let ecid: Option<u64>;
    let mut os_version: String;
    let mut os_build: String;
    let mut derived_from_local_image: Option<ImageDetail> = None;

    if let Some(ref from_spec) = args.from {
        if from_spec.starts_with("http://") || from_spec.starts_with("https://") {
            let helper = find_ipsw_helper()?;
            let fname = from_spec
                .rsplit('/')
                .next()
                .filter(|s| s.ends_with(".ipsw"))
                .unwrap_or("custom.ipsw");
            let ipsw_path = data_dir.join("cache/ipsw").join(fname);
            download_ipsw_resumable(from_spec, &ipsw_path).await?;
            let meta = run_ipsw_install(&helper, &ipsw_path, staging_root, disk_gb)?;
            source_raw = meta.root_raw;
            aux_raw = meta.aux_raw;
            ecid = Some(meta.ecid);
            os_version = meta.os_version;
            os_build = meta.os_build;
        } else if Path::new(from_spec).is_file() && from_spec.ends_with(".ipsw") {
            let helper = find_ipsw_helper()?;
            let abs_ipsw = absolutize_path(Path::new(from_spec))?;
            let meta = run_ipsw_install(&helper, &abs_ipsw, staging_root, disk_gb)?;
            source_raw = meta.root_raw;
            aux_raw = meta.aux_raw;
            ecid = Some(meta.ecid);
            os_version = meta.os_version;
            os_build = meta.os_build;
        } else {
            // Treat `--from` as a local registered image name
            let detail: ImageDetail = client
                .get_typed(&format!("/v1/images/{}", percent_encode(from_spec)))
                .await
                .with_context(|| {
                    format!("--from '{from_spec}' is neither an existing .ipsw file nor a registered local image")
                })?;
            if let Some(ref ap) = detail.aux_path {
                let p = PathBuf::from(ap);
                if p.is_file() {
                    nai_mkrootfs::fs::cow_clone_file(&p, &aux_raw)?;
                }
            }
            ecid = detail.ecid;
            os_version = detail
                .lineage
                .os_version
                .clone()
                .unwrap_or_else(|| "26.5".to_string());
            os_build = detail
                .lineage
                .os_build
                .clone()
                .unwrap_or_else(|| "unknown".to_string());
            derived_from_local_image = Some(detail);
        }
    } else if args.variant != InitVariant::Stock && local_stock.is_some() {
        // Automatic Stock base reuse when building `headless` / `gui`!
        let detail = local_stock.clone().unwrap();
        eprintln!(
            "[init] reusing existing local Stock base '{}' (skipping IPSW install)",
            detail.name
        );
        if let Some(ref ap) = detail.aux_path {
            let p = PathBuf::from(ap);
            if p.is_file() {
                nai_mkrootfs::fs::cow_clone_file(&p, &aux_raw)?;
            }
        }
        ecid = detail.ecid;
        os_version = detail
            .lineage
            .os_version
            .clone()
            .unwrap_or_else(|| "26.5".to_string());
        os_build = detail
            .lineage
            .os_build
            .clone()
            .or_else(|| {
                let cleaned = args.target.strip_prefix("macos:").unwrap_or(&args.target);
                cleaned.split_once('-').map(|(_, b)| b.to_string())
            })
            .unwrap_or_else(|| "unknown".to_string());
        derived_from_local_image = Some(detail);
    } else {
        // Resolve & download official Apple IPSW into `<data_dir>/cache/ipsw/`
        let helper = find_ipsw_helper()?;
        let resolved: HelperResolveOut = run_helper_json(&helper, &["resolve", &args.target])?;
        let fname = format!(
            "UniversalMac_{}_{}_Restore.ipsw",
            resolved.os_version, resolved.os_build
        );
        let ipsw_path = data_dir.join("cache/ipsw").join(fname);
        download_ipsw_resumable(&resolved.url, &ipsw_path).await?;
        let meta = run_ipsw_install(&helper, &ipsw_path, staging_root, disk_gb)?;
        source_raw = meta.root_raw;
        aux_raw = meta.aux_raw;
        ecid = Some(meta.ecid);
        os_version = meta.os_version;
        os_build = meta.os_build;
    }

    // 3. Validate `--kernel` early (before slow APFS work!)
    let resolved_kernel = if let Some(ref kspec) = args.kernel {
        Some(resolve_kernel_spec(data_dir, kspec, &os_build)?)
    } else {
        None
    };

    // 4. Decide execution mode (4-rule matrix)
    let auto_builder_candidate = derived_from_local_image
        .as_ref()
        .map(|d| d.name.as_str())
        .or_else(|| local_stock.as_ref().map(|d| d.name.as_str()));
    let exec_mode = select_exec_mode(
        args.builder_image.as_deref(),
        auto_builder_candidate,
        is_root,
        is_tty,
    )?;

    let agent_bin = if args.no_agent {
        None
    } else {
        Some(find_agent_bin()?)
    };
    let netinit_bin = find_netinit_bin();

    // 5. Execute Stock or Minimal (`headless`/`gui`) pipeline
    let mut registered_names: Vec<String> = Vec::new();
    let mut blob_cache: std::collections::HashMap<PathBuf, (String, u64, PathBuf)> =
        std::collections::HashMap::new();
    let dyld_uuid: Option<String>;
    let primary_warm_target: String;

    match args.variant {
        InitVariant::Stock => {
            let meta_out = staging_root.join("stock-meta.json");
            let stock_res: StockPrepareResult = match &exec_mode {
                ExecMode::HostDirect => prepare_stock_raw(&StockPrepareArgs {
                    root_disk: source_raw.clone(),
                    is_block_dev: false,
                    agent_bin: agent_bin.clone(),
                    inject_agent: !args.no_agent,
                    user: args.user.clone(),
                    password: args.password.clone(),
                })?,
                ExecMode::HostSudo => {
                    let mut sargs = vec![
                        "stock".to_string(),
                        "--root-disk".to_string(),
                        source_raw.display().to_string(),
                        "--user".to_string(),
                        args.user.clone(),
                        "--password".to_string(),
                        args.password.clone(),
                        "--meta-out".to_string(),
                        meta_out.display().to_string(),
                        "--chown-uid".to_string(),
                        cur_uid.to_string(),
                        "--chown-gid".to_string(),
                        cur_gid.to_string(),
                    ];
                    if !args.no_agent {
                        sargs.push("--inject-agent".to_string());
                        if let Some(ref ab) = agent_bin {
                            sargs.push("--agent-bin".to_string());
                            sargs.push(ab.display().to_string());
                        }
                    }
                    invoke_sudo_mkrootfs(&sargs)?;
                    serde_json::from_slice(&fs::read(&meta_out)?)?
                }
                ExecMode::BuilderVm { image } => {
                    let disk_mounts = vec![MountSpec::Disk(DiskMountSpec {
                        id: "stock-root".to_string(),
                        volume_name: None,
                        source_path: source_raw.clone(),
                        guest_path: None,
                        backend: Some(DiskBackendKind::RawApfs),
                        mode: DiskMountMode::Direct,
                        snapshot: false,
                        fs_type: None,
                        overlaybd_lower_layers: vec![],
                        copy_up: false,
                    })];
                    let mut vm_args = vec![
                        "stock".to_string(),
                        "--root-disk".to_string(),
                        "$NAI_DISK_DEV".to_string(),
                        "--is-block-dev".to_string(),
                        "--user".to_string(),
                        args.user.clone(),
                        "--password".to_string(),
                        args.password.clone(),
                        "--meta-out".to_string(),
                        "/tmp/nai-mkrootfs-work/out/stock-meta.json".to_string(),
                    ];
                    if !args.no_agent {
                        vm_args.push("--inject-agent".to_string());
                        vm_args.push("--agent-bin".to_string());
                        vm_args.push("/tmp/nai-mkrootfs-work/bin/nai-agent".to_string());
                    }
                    run_in_builder_vm(client, image, disk_mounts, staging_root, vm_args).await?;
                    serde_json::from_slice(&fs::read(&meta_out)?)?
                }
            };
            let mut stock_dyld_uuid = stock_res.dyld_uuid;
            if let Some(v) = stock_res.os_version {
                os_version = v;
            }
            if let Some(b) = stock_res.os_build {
                os_build = b;
            }

            if !args.no_agent {
                if let Some(e) = ecid {
                    let probed = converge_stock_firstboot(client, &source_raw, &aux_raw, e).await?;
                    if stock_dyld_uuid.is_none() {
                        stock_dyld_uuid = probed;
                    }
                }
            }
            dyld_uuid = stock_dyld_uuid;

            let obd_path = staging_root.join(format!("macos-{os_version}-{os_build}-base.zstd.obd"));
            eprintln!("[init] compressing Stock rootfs to OverlayBD Layer 0...");
            let virtual_size = nai_storage::import_raw_to_layer(&source_raw, &obd_path, "zstd")?;

            let tags = if args.tags.is_empty() {
                vec![
                    format!("macos:{os_version}-{os_build}-base"),
                    format!("macos:{os_version}-base"),
                ]
            } else {
                args.tags.clone()
            };
            let lineage = ImageLineage {
                os_version: Some(os_version.clone()),
                os_build: Some(os_build.clone()),
                dyld_uuid: dyld_uuid.clone(),
                variant: Some("stock".to_string()),
                kernel_type: Some(if resolved_kernel.is_some() {
                    "naios-xnu".to_string()
                } else {
                    "stock".to_string()
                }),
                kernel_digest: resolved_kernel.as_ref().map(|(_, d)| d.clone()),
            };
            let boot_args = Some("serial=3".to_string());
            let recs = register_image_tags(
                client,
                &tags,
                &[(&format!("macos-{os_version}-base.zstd.obd"), &obd_path)],
                aux_raw.is_file().then_some(aux_raw.as_path()),
                resolved_kernel.as_ref().map(|(p, _)| p.as_path()),
                ecid,
                boot_args,
                MachineProfile::MacosGui,
                lineage,
                virtual_size,
                &mut blob_cache,
            )
            .await?;
            for r in &recs {
                registered_names.push(r.name.clone());
            }
            primary_warm_target = tags[0].clone();
        }
        InitVariant::Headless | InitVariant::Gui => {
            let with_gui = args.variant == InitVariant::Gui;
            let strip_rosetta = !args.keep_rosetta;
            let ab = agent_bin.ok_or_else(|| {
                anyhow!("minimal variants require `nai-agent` (omit --no-agent)")
            })?;
            let out_dir = staging_root.join("layered-out");
            fs::create_dir_all(&out_dir)?;
            let meta_out = staging_root.join("layered-meta.json");

            let layered_res: LayeredBuildResult = match &exec_mode {
                ExecMode::HostDirect => {
                    if let Some(ref detail) = derived_from_local_image {
                        export_image_to_raw(detail, &source_raw)?;
                    }
                    build_layered(&LayeredBuildArgs {
                        source_img: source_raw.clone(),
                        source_is_block_dev: false,
                        source_live_root: false,
                        out_dir: out_dir.clone(),
                        os_tag: os_version.clone(),
                        virtual_size_gib: disk_gb,
                        with_gui,
                        strip_rosetta,
                        agent_bin: ab.clone(),
                        netinit_bin: netinit_bin.clone(),
                        gui_user: args.user.clone(),
                        gui_password: args.password.clone(),
                        compression: "zstd".to_string(),
                        raw_only: false,
                        keep_raw: false,
                    })?
                }
                ExecMode::HostSudo => {
                    if let Some(ref detail) = derived_from_local_image {
                        export_image_to_raw(detail, &source_raw)?;
                    }
                    let mut sargs = vec![
                        "layered".to_string(),
                        "--source".to_string(),
                        source_raw.display().to_string(),
                        "--out-dir".to_string(),
                        out_dir.display().to_string(),
                        "--os-tag".to_string(),
                        os_version.clone(),
                        "--virtual-size-gib".to_string(),
                        disk_gb.to_string(),
                        "--agent-bin".to_string(),
                        ab.display().to_string(),
                        "--gui-user".to_string(),
                        args.user.clone(),
                        "--gui-password".to_string(),
                        args.password.clone(),
                        "--compression".to_string(),
                        "zstd".to_string(),
                        "--meta-out".to_string(),
                        meta_out.display().to_string(),
                        "--chown-uid".to_string(),
                        cur_uid.to_string(),
                        "--chown-gid".to_string(),
                        cur_gid.to_string(),
                    ];
                    if with_gui {
                        sargs.push("--with-gui".to_string());
                    }
                    if strip_rosetta {
                        sargs.push("--strip-rosetta".to_string());
                    }
                    if let Some(ref nb) = netinit_bin {
                        sargs.push("--netinit-bin".to_string());
                        sargs.push(nb.display().to_string());
                    }
                    invoke_sudo_mkrootfs(&sargs)?;
                    serde_json::from_slice(&fs::read(&meta_out)?)?
                }
                ExecMode::BuilderVm { image } => {
                    // When the Builder VM IS the source Stock base image itself, read live `/`,
                    // `/System/Volumes/Data`, `/System/Volumes/Preboot`, and root `p1` ISC directly
                    // (`--source-live-root`) — zero 64 GiB raw export and zero APFS UUID collision!
                    let same_as_builder = derived_from_local_image
                        .as_ref()
                        .is_some_and(|d| d.name == *image);
                    let (disk_mounts, mut vm_args) = if same_as_builder {
                        eprintln!(
                            "[init] self-bootstrapping directly from live root of '{image}' (zero raw export, zero sudo)"
                        );
                        (
                            Vec::new(),
                            vec![
                                "layered".to_string(),
                                "--source".to_string(),
                                "/".to_string(),
                                "--source-live-root".to_string(),
                            ],
                        )
                    } else {
                        if let Some(ref detail) = derived_from_local_image {
                            export_image_to_raw(detail, &source_raw)?;
                        }
                        // Mask p1 Apple_APFS_ISC Type GUID so Guest `apfs_boot_util` never collides
                        // with the Builder VM's own RW iSC partition during `mount-phase-1`.
                        let _ = nai_mkrootfs::apfs::set_gpt_p1_type_guid(
                            &source_raw,
                            nai_mkrootfs::apfs::GPT_TYPE_BASIC_DATA,
                        );
                        (
                            vec![MountSpec::Disk(DiskMountSpec {
                                id: "src-root".to_string(),
                                volume_name: None,
                                source_path: source_raw.clone(),
                                guest_path: None,
                                backend: Some(DiskBackendKind::RawApfs),
                                mode: DiskMountMode::ReadOnly,
                                snapshot: false,
                                fs_type: None,
                                overlaybd_lower_layers: vec![],
                                copy_up: false,
                            })],
                            vec![
                                "layered".to_string(),
                                "--source".to_string(),
                                "$NAI_DISK_DEV".to_string(),
                                "--source-is-block-dev".to_string(),
                            ],
                        )
                    };
                    vm_args.extend([
                        "--out-dir".to_string(),
                        "/tmp/nai-mkrootfs-work/out".to_string(),
                        "--os-tag".to_string(),
                        os_version.clone(),
                        "--virtual-size-gib".to_string(),
                        disk_gb.to_string(),
                        "--agent-bin".to_string(),
                        "/tmp/nai-mkrootfs-work/bin/nai-agent".to_string(),
                        "--gui-user".to_string(),
                        args.user.clone(),
                        "--gui-password".to_string(),
                        args.password.clone(),
                        "--compression".to_string(),
                        "zstd".to_string(),
                        "--meta-out".to_string(),
                        "/tmp/nai-mkrootfs-work/out/layered-meta.json".to_string(),
                    ]);
                    if with_gui {
                        vm_args.push("--with-gui".to_string());
                    }
                    if strip_rosetta {
                        vm_args.push("--strip-rosetta".to_string());
                    }
                    if netinit_bin.is_some() {
                        vm_args.push("--netinit-bin".to_string());
                        vm_args.push("/tmp/nai-mkrootfs-work/bin/nai-netinit".to_string());
                    }
                    let self_exe = std::env::current_exe()?;
                    let bin_dir = self_exe.parent().unwrap();
                    let self_name = self_exe.file_name().unwrap().to_string_lossy().to_string();
                    let guest_worker = if bin_dir.join("nai-mkrootfs").is_file() {
                        "/tmp/nai-mkrootfs-work/bin/nai-mkrootfs".to_string()
                    } else {
                        format!("/tmp/nai-mkrootfs-work/bin/{self_name} __internal-mkrootfs")
                    };

                    let inner_cmd = format!(
                        "{guest_worker} {}",
                        vm_args
                            .iter()
                            .map(|a| format!("'{}'", a.replace('\'', "'\\''")))
                            .collect::<Vec<_>>()
                            .join(" ")
                    );
                    run_shell_in_builder_vm(
                        client,
                        image,
                        disk_mounts,
                        staging_root,
                        &out_dir,
                        &inner_cmd,
                    )
                    .await?;

                    // `layered-meta.json` was unpacked directly into `out_dir/` alongside the `.obd` layers!
                    let unpacked_meta = out_dir.join("layered-meta.json");
                    let mut parsed: LayeredBuildResult =
                        serde_json::from_slice(&fs::read(&unpacked_meta)?)?;
                    // Remap guest `/tmp/nai-mkrootfs-work/out/*.obd` paths to host `out_dir/*.obd`
                    let remap = |opt: Option<PathBuf>| -> Option<PathBuf> {
                        opt.and_then(|p| p.file_name().map(|n| out_dir.join(n)))
                    };
                    parsed.preboot_obd = remap(parsed.preboot_obd);
                    parsed.core_obd = remap(parsed.core_obd);
                    parsed.gui_obd = remap(parsed.gui_obd);
                    parsed
                }
            };

            dyld_uuid = layered_res.dyld_uuid;
            if let Some(v) = layered_res.os_version {
                os_version = v;
            }
            if let Some(b) = layered_res.os_build {
                os_build = b;
            }
            let virtual_size = layered_res.virtual_size_bytes;

            let preboot_obd = layered_res
                .preboot_obd
                .ok_or_else(|| anyhow!("preboot.zstd.obd not produced"))?;
            let core_obd = layered_res
                .core_obd
                .ok_or_else(|| anyhow!("core.zstd.obd not produced"))?;

            let boot_args = if resolved_kernel.is_some() {
                Some("amfi_get_out_of_my_way=1 naios.unsealed_ssv=1 naios.free_page_report=1 naios.file_cache_max_mb=128 serial=3".to_string())
            } else {
                Some("amfi_get_out_of_my_way=1 naios.unsealed_ssv=1 serial=3".to_string())
            };
            let lineage = ImageLineage {
                os_version: Some(os_version.clone()),
                os_build: Some(os_build.clone()),
                dyld_uuid: dyld_uuid.clone(),
                variant: Some(args.variant.as_lineage_variant().to_string()),
                kernel_type: Some(if resolved_kernel.is_some() {
                    "naios-xnu".to_string()
                } else {
                    "stock".to_string()
                }),
                kernel_digest: resolved_kernel.as_ref().map(|(_, d)| d.clone()),
            };

            let headless_tags = if !with_gui && !args.tags.is_empty() {
                args.tags.clone()
            } else {
                vec![
                    format!("macos:{os_version}-{os_build}-headless"),
                    format!("macos:{os_version}-headless"),
                ]
            };
            let t_reg = std::time::Instant::now();
            let h_recs = register_image_tags(
                client,
                &headless_tags,
                &[
                    (&format!("naios-{os_version}-preboot.zstd.obd"), &preboot_obd),
                    (&format!("naios-{os_version}-core.zstd.obd"), &core_obd),
                ],
                aux_raw.is_file().then_some(aux_raw.as_path()),
                resolved_kernel.as_ref().map(|(p, _)| p.as_path()),
                ecid,
                boot_args.clone(),
                MachineProfile::MacosHeadless,
                lineage.clone(),
                virtual_size,
                &mut blob_cache,
            )
            .await?;
            for r in &h_recs {
                registered_names.push(r.name.clone());
            }

            if with_gui {
                let gui_obd = layered_res
                    .gui_obd
                    .ok_or_else(|| anyhow!("gui.zstd.obd not produced"))?;
                let gui_tags = if args.tags.is_empty() {
                    vec![
                        format!("macos:{os_version}-{os_build}-gui"),
                        format!("macos:{os_version}-gui"),
                    ]
                } else {
                    args.tags.clone()
                };
                let g_recs = register_image_tags(
                    client,
                    &gui_tags,
                    &[
                        (&format!("naios-{os_version}-preboot.zstd.obd"), &preboot_obd),
                        (&format!("naios-{os_version}-core.zstd.obd"), &core_obd),
                        (&format!("naios-{os_version}-gui.zstd.obd"), &gui_obd),
                    ],
                    aux_raw.is_file().then_some(aux_raw.as_path()),
                    resolved_kernel.as_ref().map(|(p, _)| p.as_path()),
                    ecid,
                    boot_args,
                    MachineProfile::MacosGui,
                    lineage,
                    virtual_size,
                    &mut blob_cache,
                )
                .await?;
                for r in &g_recs {
                    registered_names.push(r.name.clone());
                }
                primary_warm_target = gui_tags[0].clone();
            } else {
                primary_warm_target = headless_tags[0].clone();
            }
            eprintln!(
                "[init] [timing] register & deduplicated sha256 ({} tag(s)): {:.2}s",
                registered_names.len(),
                t_reg.elapsed().as_secs_f64()
            );
        }
    }

    // 6. Optional default Warm Snapshot + Startup Manifest capture (unless `--no-snapshot` or `--no-agent`)
    let mut warm_snapshot_id: Option<String> = None;
    let mut startup_manifest_digest: Option<String> = None;
    if !args.no_snapshot && !args.no_agent {
        let t_warm = std::time::Instant::now();
        eprintln!("[init] capturing default APFS Warm Snapshot + Startup Manifest for '{primary_warm_target}'...");
        if let Ok(w) = client
            .post_json(
                &format!("/v1/images/{}/warm", percent_encode(&primary_warm_target)),
                &json!({ "timeout_secs": 180 }),
            )
            .await
        {
            warm_snapshot_id = w
                .get("warm_snapshot_id")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            startup_manifest_digest = w
                .get("startup_manifest_digest")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let ranges = w
                .get("startup_manifest_ranges")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let covered_mib = w
                .get("startup_manifest_covered_bytes")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as f64
                / (1024.0 * 1024.0);
            eprintln!(
                "[init] [timing] default warm snapshot + startup-manifest ({ranges} ranges, {covered_mib:.1} MiB): {:.2}s",
                t_warm.elapsed().as_secs_f64()
            );
        }
    }

    Ok(json!({
        "os_version": os_version,
        "os_build": os_build,
        "dyld_uuid": dyld_uuid,
        "variant": args.variant.as_lineage_variant(),
        "images": registered_names,
        "warm_snapshot_id": warm_snapshot_id,
        "startup_manifest_digest": startup_manifest_digest,
    }))
}

async fn run_shell_in_builder_vm(
    client: &NaiClient,
    builder_image: &str,
    disk_mounts: Vec<MountSpec>,
    stage_dir: &Path,
    extract_out_dir: &Path,
    shell_cmd: &str,
) -> Result<()> {
    let self_exe = std::env::current_exe()?;
    let bin_dir = self_exe
        .parent()
        .ok_or_else(|| anyhow!("cannot determine directory of nai binary"))?;
    let short = &uuid::Uuid::new_v4().to_string()[..8];
    let vm_id = format!("init-builder-{short}");
    let run_dir = client.data_dir().join("run").join(&vm_id);

    // Stage helper binaries into a single bidirectional 16 GiB sparse `virtio-blk` transfer disk
    // (`xfer-tar.raw`, `id = "xfer-tar"`):
    //   1. Host packs helper binaries into `xfer-tar.raw` (~0.05s) and extends to 16 GiB sparse;
    //   2. Guest unpacks binaries from `/dev/rdiskN` (~0.05s, replacing 26s smoltcp upload!),
    //      runs `shell_cmd`, and writes `/tmp/nai-mkrootfs-work/out` back to `/dev/rdiskN` via DMA;
    //   3. Host unpacks `xfer-tar.raw` -> `extract_out_dir` (~4s, replacing 60s+ cp download!).
    let stage_bin_dir = stage_dir.join("bin");
    fs::create_dir_all(&stage_bin_dir)?;
    let copy_clean = |src: &Path, dst: &Path| -> Result<()> {
        let mut r = File::open(src)?;
        let mut w = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(dst)?;
        std::io::copy(&mut r, &mut w)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dst, fs::Permissions::from_mode(0o755));
        }
        Ok(())
    };
    if bin_dir.join("nai-mkrootfs").is_file() {
        copy_clean(
            &bin_dir.join("nai-mkrootfs"),
            &stage_bin_dir.join("nai-mkrootfs"),
        )?;
    } else if let Some(name) = self_exe.file_name() {
        copy_clean(&self_exe, &stage_bin_dir.join(name))?;
    }
    if bin_dir.join("nai-agent").is_file() {
        copy_clean(&bin_dir.join("nai-agent"), &stage_bin_dir.join("nai-agent"))?;
    }
    if bin_dir.join("nai-netinit").is_file() {
        copy_clean(
            &bin_dir.join("nai-netinit"),
            &stage_bin_dir.join("nai-netinit"),
        )?;
    }

    let xfer_tar_raw = stage_dir.join("xfer-tar.raw");
    let tar_pack = Command::new("/usr/bin/tar")
        .arg("-cf")
        .arg(&xfer_tar_raw)
        .arg("-C")
        .arg(&stage_bin_dir)
        .arg(".")
        .status()
        .context("pack helper binaries into xfer-tar.raw")?;
    if !tar_pack.success() {
        bail!("host tar pack of helper binaries failed ({tar_pack})");
    }
    {
        let f = OpenOptions::new().write(true).open(&xfer_tar_raw)?;
        f.set_len(16 * 1024 * 1024 * 1024)?;
    }

    let mut all_mounts = disk_mounts;
    all_mounts.push(MountSpec::Disk(DiskMountSpec {
        id: "xfer-tar".to_string(),
        volume_name: None,
        source_path: xfer_tar_raw.clone(),
        guest_path: None,
        backend: Some(DiskBackendKind::RawApfs),
        mode: DiskMountMode::Direct,
        snapshot: false,
        fs_type: None,
        overlaybd_lower_layers: vec![],
        copy_up: false,
    }));

    // Size the Builder VM to 8 vCPUs (clamped to host_cpus - 2) and 8 GiB RAM so parallel
    // APFS staging, Fat Mach-O stripping, and OverlayBD zstd compression stay CPU- and UBC-fed.
    let host_cpus = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(8);
    let builder_cpus = host_cpus.saturating_sub(2).clamp(4, 8);
    let builder_mem_mib: u64 = 8192;

    let cfg = VmConfig {
        vm_id: vm_id.clone(),
        name: vm_id.clone(),
        profile: MachineProfile::MacosHeadless,
        boot_mode: BootMode::Ambrosia {
            firmware_path: nai_protocol::default_firmware_path(),
            boot_args: None,
            ecid: None,
        },
        cpus: builder_cpus,
        memory_mib: builder_mem_mib,
        disk_backend: DiskBackendKind::OverlayBd,
        root_disk: run_dir.join("root.raw"),
        aux_disk: None,
        overlaybd_lower_layers: vec![],
        overlaybd_upper_dir: Some(run_dir.join("root-upper")),
        image_id: Some(builder_image.to_string()),
        snapshot_parent_id: None,
        restore_from: None,
        network_mode: NetworkMode::DynamicProxy,
        networks: vec![],
        network_policy: Default::default(),
        network_airgapped: false,
        always_denied_cidrs: vec![],
        serial_log: Some(run_dir.join("serial.log")),
        control_sock: run_dir.join(format!("vm-{vm_id}.ctrl.sock")),
        dial_sock: default_dial_sock_path(&run_dir, &vm_id),
        vsock_sock: None,
        inherited_lease_fds: vec![],
        display_width: None,
        display_height: None,
        display_hidpi: false,
        mounts: all_mounts,
        reserved_fs_slots: 0,
        ports: vec![],
        camera: None,
        camera_label: None,
        memory_reclaim: Default::default(),
        kernel_override: None,
        kernel_digest: None,
        dax_mode: nai_protocol::DaxMode::Auto,
        dax_file: None,
        labels: Default::default(),
    };

    let t_bvm_boot = std::time::Instant::now();
    eprintln!(
        "[init] starting rootless Builder VM '{vm_id}' from '{builder_image}' ({builder_cpus}c / {}G)...",
        builder_mem_mib / 1024
    );
    let started: VmRecord = client
        .post_typed(
            "/v1/vms",
            &json!({
                "config": cfg,
                "start": true,
                "cold": true,
                "prefer_warm_snapshot": false,
            }),
        )
        .await
        .with_context(|| format!("start rootless Builder VM from '{builder_image}'"))?;

    let exec_res: Result<()> = async {
        wait_vm_agent_ready(client, &vm_id, &started.dial_sock, Duration::from_secs(180)).await?;
        eprintln!(
            "[init] [timing] builder VM boot + agent ready: {:.2}s",
            t_bvm_boot.elapsed().as_secs_f64()
        );

        let t_sync = std::time::Instant::now();
        let sync_res = client
            .post_json(
                &format!("/v1/vms/{}/mounts/sync", percent_encode(&vm_id)),
                &json!({}),
            )
            .await
            .context("sync VirtIO-BLK mounts inside Builder VM")?;
        let find_blk = |want_id: Option<&str>| -> Option<String> {
            sync_res
                .get("mounts")
                .and_then(|v| v.as_array())
                .and_then(|arr| {
                    arr.iter().find_map(|m| {
                        let kind = m.get("kind")?.as_str()?;
                        let id = kind.strip_prefix("virtio-blk:")?;
                        if let Some(w) = want_id {
                            if id != w {
                                return None;
                            }
                        } else if id == "xfer-tar" {
                            return None;
                        }
                        let detail = m.get("detail")?.as_str()?;
                        detail
                            .split_whitespace()
                            .find(|tok| tok.starts_with("/dev/disk"))
                            .map(str::to_string)
                    })
                })
        };
        let xfer_dev = find_blk(Some("xfer-tar")).ok_or_else(|| {
            anyhow!("failed to resolve xfer-tar VirtIO-BLK disk inside Builder VM: {sync_res}")
        })?;
        let xfer_rdev = xfer_dev.replacen("/dev/disk", "/dev/rdisk", 1);

        let mut resolved_cmd = shell_cmd.to_string();
        if resolved_cmd.contains("$NAI_DISK_DEV") {
            let dev = find_blk(None).ok_or_else(|| {
                anyhow!("failed to resolve source VirtIO-BLK disk inside Builder VM: {sync_res}")
            })?;
            resolved_cmd = resolved_cmd.replace("$NAI_DISK_DEV", &dev);
        }
        eprintln!(
            "[init] [timing] mounts/sync: {:.2}s",
            t_sync.elapsed().as_secs_f64()
        );

        // Single Guest exec: unpack helper binaries from `xfer_rdev` (~0.05s) -> run `nai-mkrootfs`
        // -> pack `/tmp/nai-mkrootfs-work/out` back to `xfer_rdev` (~15s DMA)!
        let full_guest_cmd = format!(
            "rm -rf /tmp/nai-mkrootfs-work && mkdir -p /tmp/nai-mkrootfs-work/bin /tmp/nai-mkrootfs-work/out \
             && /usr/bin/tar -xf '{xfer_rdev}' -C /tmp/nai-mkrootfs-work/bin \
             && chmod 755 /tmp/nai-mkrootfs-work/bin/* \
             && {resolved_cmd} \
             && T_TAR=$(date +%s) \
             && /usr/bin/tar -cf '{xfer_rdev}' -C /tmp/nai-mkrootfs-work/out . \
             && /bin/sync \
             && echo \"[nai-mkrootfs] [timing] guest out-tar write: $(($(date +%s) - T_TAR))s\""
        );
        let t_exec = std::time::Instant::now();
        let out = agent_exec_checked(&started.dial_sock, &full_guest_cmd, Duration::from_secs(1800))
            .await?;
        eprintln!(
            "[init] [timing] guest exec wall-clock: {:.2}s",
            t_exec.elapsed().as_secs_f64()
        );
        if !out.trim().is_empty() {
            eprintln!("{out}");
        }
        Ok(())
    }
    .await;

    let t_del = std::time::Instant::now();
    let _ = client
        .delete_json(&format!("/v1/vms/{}?force=true", percent_encode(&vm_id)))
        .await;
    eprintln!(
        "[init] [timing] delete Builder VM: {:.2}s",
        t_del.elapsed().as_secs_f64()
    );
    exec_res?;

    // Unpack output metadata + compressed `.zstd.obd` layers cleanly on host from `xfer-tar.raw`.
    let t_unpack = std::time::Instant::now();
    fs::create_dir_all(extract_out_dir)?;
    let tar_st = Command::new("/usr/bin/tar")
        .arg("-xf")
        .arg(&xfer_tar_raw)
        .arg("-C")
        .arg(extract_out_dir)
        .status()
        .context("extract xfer-tar.raw on host")?;
    let _ = fs::remove_file(&xfer_tar_raw);
    if !tar_st.success() {
        bail!("host tar extraction of xfer-tar.raw failed ({tar_st})");
    }
    eprintln!(
        "[init] [timing] host xfer-tar unpack: {:.2}s",
        t_unpack.elapsed().as_secs_f64()
    );
    Ok(())
}

/// Handle `nai image ipsw ls|prune`.
pub async fn handle_ipsw(client: &NaiClient, sub: IpswCmd, out: OutputCtx) -> Result<()> {
    let cache_dir = client.data_dir().join("cache/ipsw");
    match sub {
        IpswCmd::Ls { remote } => {
            let mut local_entries = Vec::new();
            if cache_dir.is_dir() {
                for ent in fs::read_dir(&cache_dir)?.flatten() {
                    let p = ent.path();
                    if p.extension().and_then(|e| e.to_str()) == Some("ipsw") {
                        let sz = ent.metadata().map(|m| m.len()).unwrap_or(0);
                        local_entries.push(json!({
                            "file": ent.file_name().to_string_lossy(),
                            "path": p.display().to_string(),
                            "size_bytes": sz,
                        }));
                    }
                }
            }
            let remote_entries: Vec<Value> = if remote {
                let helper = find_ipsw_helper()?;
                run_helper_json(&helper, &["resolve", "catalog"]).unwrap_or_default()
            } else {
                Vec::new()
            };
            if out.is_json() {
                return out.print_value(&json!({
                    "cache_dir": cache_dir.display().to_string(),
                    "cached": local_entries,
                    "remote": remote_entries,
                }));
            }
            println!("Cached IPSWs ({}):", cache_dir.display());
            if local_entries.is_empty() {
                println!("  (none)");
            } else {
                for e in &local_entries {
                    let gib = e["size_bytes"].as_u64().unwrap_or(0) as f64
                        / (1024.0 * 1024.0 * 1024.0);
                    println!("  {}  ({:.2} GiB)", e["file"].as_str().unwrap_or("-"), gib);
                }
            }
            if remote && !remote_entries.is_empty() {
                println!("\nApple Public macOS IPSW Catalog (VirtualMac2,1):");
                for e in remote_entries.iter().take(15) {
                    println!(
                        "  macos:{}-{}  {}",
                        e["os_version"].as_str().unwrap_or("?"),
                        e["os_build"].as_str().unwrap_or("?"),
                        e["url"].as_str().unwrap_or("")
                    );
                }
            }
            Ok(())
        }
        IpswCmd::Prune { keep_latest } => {
            if !cache_dir.is_dir() {
                if out.is_json() {
                    return out.print_value(&json!({ "removed": 0, "reclaimed_bytes": 0 }));
                }
                println!("IPSW cache is empty.");
                return Ok(());
            }
            let mut files: Vec<(PathBuf, u64, SystemTime)> = Vec::new();
            for ent in fs::read_dir(&cache_dir)?.flatten() {
                let p = ent.path();
                if let Ok(md) = ent.metadata() {
                    if md.is_file() {
                        let mtime = md.modified().unwrap_or(UNIX_EPOCH);
                        files.push((p, md.len(), mtime));
                    }
                }
            }
            files.sort_by(|a, b| b.2.cmp(&a.2));
            let skip = if keep_latest && !files.is_empty() { 1 } else { 0 };
            let mut removed = 0usize;
            let mut reclaimed = 0u64;
            for (p, sz, _) in files.into_iter().skip(skip) {
                if fs::remove_file(&p).is_ok() {
                    removed += 1;
                    reclaimed += sz;
                }
            }
            if out.is_json() {
                out.print_value(&json!({ "removed": removed, "reclaimed_bytes": reclaimed }))
            } else {
                println!(
                    "Pruned {removed} cached IPSW file(s), reclaimed {:.2} GiB.",
                    reclaimed as f64 / (1024.0 * 1024.0 * 1024.0)
                );
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_exec_mode_enforces_four_rule_privilege_matrix() {
        // 1. Explicit `--builder-image` ALWAYS uses BuilderVm, even as root or non-TTY.
        assert_eq!(
            select_exec_mode(Some("custom-builder:v1"), None, true, false).unwrap(),
            ExecMode::BuilderVm {
                image: "custom-builder:v1".to_string()
            }
        );
        // 2. Root without explicit `--builder-image` runs HostDirect.
        assert_eq!(
            select_exec_mode(None, Some("macos:26.5-base"), true, false).unwrap(),
            ExecMode::HostDirect
        );
        // 3. Non-root with local Stock base automatically reuses it as rootless BuilderVm.
        assert_eq!(
            select_exec_mode(None, Some("macos:26.5-base"), false, false).unwrap(),
            ExecMode::BuilderVm {
                image: "macos:26.5-base".to_string()
            }
        );
        // 4a. Non-root without any image on interactive TTY escalates to HostSudo.
        assert_eq!(
            select_exec_mode(None, None, false, true).unwrap(),
            ExecMode::HostSudo
        );
        // 4b. Non-root without any image in non-TTY (CI) fails fast with actionable message.
        let err = select_exec_mode(None, None, false, false).unwrap_err();
        assert!(err.to_string().contains("--builder-image"));
    }

    #[test]
    fn resolve_kernel_spec_rejects_mismatched_os_build() {
        let tmp = tempfile::tempdir().unwrap();
        let kdir = tmp.path().join("kernels/25F71/naios");
        fs::create_dir_all(&kdir).unwrap();
        fs::write(kdir.join("kernelcache.im4p"), b"\x30fake").unwrap();
        fs::write(
            kdir.join("metadata.json"),
            serde_json::to_vec(&json!({
                "name": "naios",
                "os_version": "26.5",
                "os_build": "25F71",
                "sha256": "sha256:1234",
            }))
            .unwrap(),
        )
        .unwrap();

        // Matching build succeeds
        let (p, d) = resolve_kernel_spec(tmp.path(), "naios", "25F71").unwrap();
        assert_eq!(p, kdir.join("kernelcache.im4p"));
        assert_eq!(d, "sha256:1234");

        // Mismatched build is rejected with exact diagnostic
        let err = resolve_kernel_spec(tmp.path(), "naios", "26B123").unwrap_err();
        assert!(err.to_string().contains("25F71") && err.to_string().contains("26B123"));
    }
}
