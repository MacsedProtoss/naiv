use crate::cmd::parse_byte_size;
use anyhow::{bail, Context, Result};
use clap::Subcommand;
use nai_storage::create_empty_obd_disk;
use serde_json::json;
use std::path::PathBuf;

#[derive(Subcommand, Debug)]
pub enum DiskCmd {
    /// Create a new sparse raw disk (`.raw`/`.img`) or OverlayBD COW disk (`.obd`).
    Create {
        /// Output disk file path on the host.
        path: PathBuf,
        /// Disk capacity (e.g. `10G`, `512M`, `2048K`, or exact bytes).
        #[arg(long)]
        size: String,
        /// Disk format: `raw` (sparse APFS file) or `obd` (OverlayBD COW layer).
        #[arg(long, default_value = "raw")]
        format: String,
    },
}

pub fn handle(sub: DiskCmd) -> Result<()> {
    match sub {
        DiskCmd::Create { path, size, format } => {
            let size_bytes = parse_byte_size(&size)?;
            if size_bytes == 0 || size_bytes % 512 != 0 {
                bail!("disk size ({size_bytes} bytes) must be a non-zero multiple of 512 bytes");
            }
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            match format.as_str() {
                "obd" | "overlaybd" => {
                    create_empty_obd_disk(&path, size_bytes)?;
                }
                "raw" | "img" => {
                    let f = std::fs::OpenOptions::new()
                        .create(true)
                        .truncate(true)
                        .write(true)
                        .open(&path)
                        .with_context(|| format!("create raw disk {}", path.display()))?;
                    f.set_len(size_bytes)?;
                }
                other => bail!("unsupported --format '{other}' (expected raw or obd)"),
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "path": path,
                    "size_bytes": size_bytes,
                    "format": format,
                }))?
            );
            Ok(())
        }
    }
}
