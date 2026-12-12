use crate::send_rpc;
use anyhow::{bail, Context, Result};
use clap::Subcommand;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Subcommand, Debug)]
pub enum ImageCmd {
    /// List imported base images.
    List,
    /// Import an existing raw disk image into an OverlayBD base layer.
    ImportRaw {
        image_id: String,
        raw_path: PathBuf,
        #[arg(long, default_value = "zstd")]
        compression: String,
    },
    /// Install a macOS IPSW via `scripts/import-ipsw-vz.swift` and import into OverlayBD.
    ImportIpsw {
        image_id: String,
        ipsw_path: PathBuf,
        #[arg(long, default_value_t = 64)]
        disk_gb: u32,
    },
}

#[derive(Subcommand, Debug)]
pub enum SnapshotCmd {
    List,
}

pub async fn handle(sub: ImageCmd, data_dir: &Path, sock: &Path) -> Result<()> {
    match sub {
        ImageCmd::List => {
            let resp = send_rpc(sock, "list_images", json!({})).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
        ImageCmd::ImportRaw {
            image_id,
            raw_path,
            compression,
        } => {
            let resp = send_rpc(
                sock,
                "import_raw_image",
                json!({
                    "image_id": image_id,
                    "raw_path": raw_path,
                    "compression": compression,
                }),
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
        ImageCmd::ImportIpsw {
            image_id,
            ipsw_path,
            disk_gb,
        } => {
            let staging = data_dir.join("staging").join(&image_id);
            std::fs::create_dir_all(&staging)?;
            let script = find_import_script()?;
            println!(
                "Running Virtualization.framework IPSW installer ({}) -> {} ...",
                script.display(),
                staging.display()
            );
            let status = Command::new("swift")
                .arg(&script)
                .arg("--ipsw")
                .arg(&ipsw_path)
                .arg("--out")
                .arg(&staging)
                .arg("--disk-gb")
                .arg(disk_gb.to_string())
                .status()
                .context("invoke swift import-ipsw-vz.swift")?;
            if !status.success() {
                bail!("import-ipsw-vz.swift exited with {status}");
            }
            let raw_path = staging.join("Disk.img");
            let resp = send_rpc(
                sock,
                "import_raw_image",
                json!({
                    "image_id": image_id,
                    "raw_path": raw_path,
                    "compression": "zstd",
                }),
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
    }
}

pub async fn handle_snapshot(sub: SnapshotCmd, sock: &Path) -> Result<()> {
    match sub {
        SnapshotCmd::List => {
            let resp = send_rpc(sock, "list_snapshots", json!({})).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
    }
}

pub async fn run_gc(sock: &Path, dry_run: bool) -> Result<()> {
    let resp = send_rpc(sock, "gc_snapshots", json!({ "dry_run": dry_run })).await?;
    println!("{}", serde_json::to_string_pretty(&resp)?);
    Ok(())
}

fn find_import_script() -> Result<PathBuf> {
    for cand in [
        PathBuf::from("scripts/import-ipsw-vz.swift"),
        PathBuf::from("../scripts/import-ipsw-vz.swift"),
    ] {
        if cand.exists() {
            return Ok(cand);
        }
    }
    bail!("could not locate scripts/import-ipsw-vz.swift")
}
