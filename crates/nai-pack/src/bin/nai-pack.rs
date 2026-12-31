//! `nai-pack` — pure UNIX filesystem-to-OverlayBD disk primitive (`naiv pack ...`).
//!
//! Zero Git knowledge, zero sidecar manifests, zero opinionated tag naming.
//! Either packs/diffs a local directory directly against an APFS/ext4 disk (`naiv pack ./dir -o ...`)
//! or applies a JSONL `FsOp` stream from stdin/file (`producer | naiv pack --apply - -o ...`).

use anyhow::{ensure, Result};
use clap::Parser;
use nai_pack::ops::read_ops_jsonl;
use nai_pack::pack::{parse_size_bytes, run_inspect, run_pack, DiskFs, PackInput, PackOpts};
use std::fs::File;
use std::io::BufReader;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "nai-pack",
    about = "Pack, incrementally sync, or apply a JSONL op stream onto an APFS/ext4 OverlayBD disk (rootless, no KVM)"
)]
struct Cli {
    /// Local source directory to pack or incrementally sync (omit when using `--apply` or `--inspect`).
    src: Option<PathBuf>,

    /// Apply a JSONL `FsOp` stream from a file path or `-` for stdin (`producer | naiv pack --apply - ...`).
    #[arg(long)]
    apply: Option<String>,

    /// Stream a standard PAX/USTAR `tar` archive (with OCI `.wh.` whiteouts) from a file or `-` for stdin.
    #[arg(long)]
    tar: Option<String>,

    /// Inspect an OCI image's disk layers and rebase readiness instead of packing.
    #[arg(long)]
    inspect: Option<String>,

    /// Output target (`oci://host/repo:tag`, `host/repo:tag`, or local `.obd` path). Repeatable for alias tags.
    #[arg(short = 'o', long = "output")]
    outputs: Vec<String>,

    /// Optional base disk to layer/sync onto (`oci://...`, `host/repo:tag`, or local `.obd`).
    /// When omitted and `-o` already exists in the registry, `-o` is updated in-place with CAS.
    #[arg(long)]
    from: Option<String>,

    /// Destination subtree inside the APFS/ext4 volume when packing a directory (default `/`).
    #[arg(long, default_value = "/")]
    dest: String,

    /// Filesystem format when creating a fresh disk (`apfs` or `ext4`). Auto-detected when updating `--from`.
    #[arg(long)]
    fs: Option<String>,

    /// Thin-provisioned virtual disk size on fresh disk creation (e.g. `64G`, `512MiB`). Auto-sized if omitted.
    #[arg(long)]
    size: Option<String>,

    /// Volume label on fresh disk creation (default `NAI_DATA`).
    #[arg(long, default_value = "NAI_DATA")]
    label: String,

    /// Exclude glob patterns when packing a directory (repeatable, standard globset syntax e.g. `**/*.pyc`).
    #[arg(long)]
    exclude: Vec<String>,

    /// Max OverlayBD layer depth before stateless size-tiered suffix compaction (never touches L0; default 8).
    #[arg(long, default_value_t = 8)]
    max_layers: usize,

    /// Delta-to-L0 size ratio threshold for `--rebase-if-needed` / `--inspect` (default 0.40).
    #[arg(long, default_value_t = 0.40)]
    max_delta_ratio: f64,

    /// Force rebuilding a clean single-layer L0 disk instead of incrementing existing layers.
    #[arg(long)]
    rebase: bool,

    /// Rebuild a clean L0 only if layer count or delta ratio exceeds thresholds.
    #[arg(long)]
    rebase_if_needed: bool,

    /// Force pushing even when zero filesystem changes were detected.
    #[arg(long)]
    force: bool,

    /// Compute and print JSONL ops to stdout without mutating any disk or pushing to registry.
    #[arg(long)]
    dry_run: bool,

    /// Consumer lazy block size hint (`org.naios.storage.block-size`, default 256 KiB).
    #[arg(long, default_value_t = 262_144)]
    consumer_block_size: u64,

    /// Lazy read block size for incremental metadata Range fetches (default 64 KiB).
    #[arg(long, default_value_t = 65_536)]
    lazy_block_size: u64,

    /// Local data directory for blob cache & registry auth (inherits $NAI_DATA_DIR or ~/.nai).
    #[arg(long, env = "NAI_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// Lazy OCI chunk cache directory (defaults to <data_dir>/pack-cache).
    #[arg(long, env = "NAI_PACK_CACHE_DIR")]
    cache_dir: Option<PathBuf>,

    /// Optional OCI registry username override.
    #[arg(long, env = "NAI_REGISTRY_USER")]
    username: Option<String>,

    /// Optional OCI registry password override.
    #[arg(long, env = "NAI_REGISTRY_PASS")]
    password: Option<String>,

    /// Emit JSON output.
    #[arg(long)]
    json: bool,
}

fn default_data_dir() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME") {
        PathBuf::from(home).join(".nai")
    } else {
        PathBuf::from("/tmp/.nai")
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let json_mode = cli.json
        || std::env::var("NAI_OUTPUT")
            .map(|v| v.eq_ignore_ascii_case("json"))
            .unwrap_or(false);
    let data_dir = cli.data_dir.unwrap_or_else(default_data_dir);
    let cache_dir = cli.cache_dir.unwrap_or_else(|| data_dir.join("pack-cache"));

    if let Some(ref inspect_ref) = cli.inspect {
        let rep = run_inspect(
            &data_dir,
            inspect_ref,
            cli.max_layers,
            cli.max_delta_ratio,
            cli.username,
            cli.password,
        )
        .await?;
        if json_mode {
            println!("{}", serde_json::to_string_pretty(&rep)?);
        } else {
            println!(
                "{} | layers={} | L0={:.2}MiB deltas={:.2}MiB ({:.1}%) | rebase={}",
                rep.reference,
                rep.layer_count,
                rep.l0_bytes as f64 / 1_048_576.0,
                rep.delta_bytes as f64 / 1_048_576.0,
                rep.delta_ratio_pct,
                rep.rebase_recommended.as_deref().unwrap_or("no"),
            );
        }
        return Ok(());
    }

    let input = match (&cli.tar, &cli.apply, &cli.src) {
        (Some(tar_src), None, None) => PackInput::Tar {
            source: tar_src.clone(),
            dest: cli.dest,
        },
        (None, Some(apply_src), None) => {
            let (ops, cleanup_dirs) = if apply_src == "-" {
                let stdin = std::io::stdin();
                read_ops_jsonl(stdin.lock())?
            } else {
                let f = File::open(apply_src)?;
                read_ops_jsonl(BufReader::new(f))?
            };
            PackInput::ApplyOps { ops, cleanup_dirs }
        }
        (None, None, Some(src)) => PackInput::Dir {
            src: src.clone(),
            dest: cli.dest,
            excludes: cli.exclude,
        },
        (None, None, None) => {
            anyhow::bail!(
                "provide <src> directory, --tar <path|->, --apply <path|->, or --inspect <ref>"
            )
        }
        _ => anyhow::bail!("specify only one of <src>, --tar, or --apply"),
    };

    ensure!(
        !cli.outputs.is_empty(),
        "-o/--output <ref-or-path> is required"
    );

    let fs = match cli.fs.as_deref() {
        Some(s) => Some(DiskFs::parse(s)?),
        None => None,
    };
    let size_bytes = match cli.size.as_deref() {
        Some(s) => Some(parse_size_bytes(s)?),
        None => None,
    };

    let outcome = run_pack(
        PackOpts {
            data_dir,
            cache_dir,
            from: cli.from,
            outputs: cli.outputs,
            fs,
            size_bytes,
            label: cli.label,
            max_layers: cli.max_layers,
            max_delta_ratio: cli.max_delta_ratio,
            rebase: cli.rebase,
            rebase_if_needed: cli.rebase_if_needed,
            force: cli.force,
            dry_run: cli.dry_run,
            consumer_block_size: cli.consumer_block_size,
            lazy_block_size: cli.lazy_block_size,
            username: cli.username,
            password: cli.password,
        },
        input,
    )
    .await?;

    if !cli.dry_run {
        if json_mode {
            println!("{}", serde_json::to_string_pretty(&outcome)?);
        } else {
            println!(
                "[{}] {} | ops={} layers={} new={:.1} KiB | {}ms | {}",
                outcome.fs,
                outcome.action,
                outcome.ops_applied,
                outcome.layer_count,
                outcome.new_layer_bytes as f64 / 1024.0,
                outcome.elapsed_ms,
                outcome.output,
            );
        }
    }
    Ok(())
}
