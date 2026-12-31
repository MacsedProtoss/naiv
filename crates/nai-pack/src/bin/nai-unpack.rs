//! `nai-unpack` — pure-userspace APFS & ext4 OverlayBD disk unpacker/reader (`naiv unpack ...`).
//!
//! Symmetric counterpart to `nai-pack`. Works on both remote `oci://...` images and local `.obd`
//! files without mount, root, or KVM. Supports `-o -` to stream a single file to stdout, `--list`
//! to inspect directory entries, and `--raw` to materialize a sparse raw disk image.

use anyhow::{ensure, Result};
use clap::Parser;
use nai_pack::unpack::{
    run_unpack_dir, run_unpack_list, run_unpack_raw, run_unpack_stdout, run_unpack_tar,
};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "nai-unpack",
    about = "Unpack files, stream a subpath to stdout (-o -), list, or materialize raw APFS/ext4 OverlayBD disks"
)]
struct Cli {
    /// OCI image reference (`oci://host/repo:tag` or `host/repo:tag`) or local `.obd` file path.
    reference: String,

    /// Output destination: directory path, raw file path (with `--raw`), or `-` to stream a single file to stdout.
    #[arg(short = 'o', long = "output")]
    out: Option<String>,

    /// Subpath inside the disk to extract, stream, or list (default `/`).
    #[arg(long, default_value = "/")]
    subpath: String,

    /// List entries under `--subpath` directly from the APFS/ext4 filesystem instead of extracting.
    #[arg(long)]
    list: bool,

    /// Materialize the layered OverlayBD disk into a sparse raw block image at `-o` (for `fsck_apfs` / `e2fsck`).
    #[arg(long)]
    raw: bool,

    /// Stream the extracted subtree as a standard `tar` archive to `-o` (supports `-o -` for stdout).
    #[arg(long)]
    tar: bool,

    /// Force lazy HTTP Range reads (default: auto-enabled when `--subpath != /` or `--list` or `-o -`).
    #[arg(long)]
    lazy: Option<bool>,

    /// Lazy read block size in bytes (default 64 KiB).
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
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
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

    if cli.list {
        let use_lazy = cli.lazy.unwrap_or(true);
        let (fs, entries) = run_unpack_list(
            &data_dir,
            &cache_dir,
            &cli.reference,
            &cli.subpath,
            use_lazy,
            cli.lazy_block_size,
            cli.username,
            cli.password,
        )
        .await?;
        if json_mode {
            println!("{}", serde_json::to_string_pretty(&entries)?);
        } else {
            eprintln!(
                "[{}] {} ({} entries)",
                fs.as_str(),
                cli.subpath,
                entries.len()
            );
            for (rel, st) in &entries {
                println!("{:?}\t{:04o}\t{}\t{}", st.kind, st.mode, st.size, rel);
            }
        }
        return Ok(());
    }

    let out_str = cli.out.as_deref().ok_or_else(|| {
        anyhow::anyhow!("-o/--output is required (pass a path or `-` for stdout)")
    })?;

    if cli.raw {
        ensure!(out_str != "-", "--raw requires a file path, not `-`");
        let (vsize, nlayers) = run_unpack_raw(
            &data_dir,
            &cli.reference,
            &PathBuf::from(out_str),
            cli.username,
            cli.password,
        )
        .await?;
        println!(
            "materialized {} ({} layers, {:.1} MiB virtual) -> {}",
            cli.reference,
            nlayers,
            vsize as f64 / 1_048_576.0,
            out_str
        );
        return Ok(());
    }

    if cli.tar {
        let use_lazy = cli.lazy.unwrap_or(cli.subpath.trim() != "/");
        let outcome = run_unpack_tar(
            &data_dir,
            &cache_dir,
            &cli.reference,
            &cli.subpath,
            out_str,
            use_lazy,
            cli.lazy_block_size,
            cli.username,
            cli.password,
        )
        .await?;
        if out_str != "-" {
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&outcome)?);
            } else {
                println!(
                    "[{}] unpack (tar) | {} -> {} | files={} dirs={} symlinks={} ({:.1} KiB) | {}ms",
                    outcome.fs,
                    outcome.subpath,
                    outcome.out,
                    outcome.files,
                    outcome.dirs,
                    outcome.symlinks,
                    outcome.bytes as f64 / 1024.0,
                    outcome.elapsed_ms,
                );
            }
        }
        return Ok(());
    }

    if out_str == "-" {
        let use_lazy = cli.lazy.unwrap_or(true);
        let _n = run_unpack_stdout(
            &data_dir,
            &cache_dir,
            &cli.reference,
            &cli.subpath,
            use_lazy,
            cli.lazy_block_size,
            cli.username,
            cli.password,
        )
        .await?;
        return Ok(());
    }

    let use_lazy = cli.lazy.unwrap_or(cli.subpath.trim() != "/");
    let outcome = run_unpack_dir(
        &data_dir,
        &cache_dir,
        &cli.reference,
        &cli.subpath,
        &PathBuf::from(out_str),
        use_lazy,
        cli.lazy_block_size,
        cli.username,
        cli.password,
    )
    .await?;

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
    } else {
        println!(
            "[{}] unpack ({}) | {} -> {} | files={} dirs={} symlinks={} ({:.1} KiB) | {}ms",
            outcome.fs,
            outcome.mode,
            outcome.subpath,
            outcome.out,
            outcome.files,
            outcome.dirs,
            outcome.symlinks,
            outcome.bytes as f64 / 1024.0,
            outcome.elapsed_ms,
        );
    }
    Ok(())
}
