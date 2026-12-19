use crate::client::NaiClient;
use crate::output::{render_volumes, OutputCtx, VolumeRecordView};
use crate::parse::{absolutize_path, parse_byte_size};
use anyhow::{bail, Result};
use clap::Subcommand;
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Subcommand, Debug)]
pub enum VolumeCmd {
    /// Create a managed data volume (sparse raw or OverlayBD COW disk).
    Create {
        /// Volume name.
        name: String,
        /// Disk capacity (e.g. `10G`, `512M`, `2048K`, or exact bytes).
        #[arg(long)]
        size: String,
        /// Disk format: `raw` (sparse APFS file) or `obd` (OverlayBD COW layer).
        #[arg(long, default_value = "raw")]
        format: String,
        /// Attachment mode: `exclusive` (writable) or `ro` (shared read-only).
        #[arg(long, default_value = "exclusive")]
        mode: String,
        /// Optional custom host file path (defaults to `<data-dir>/volumes/<name>.<ext>`).
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// List managed volumes.
    #[command(visible_alias = "list")]
    Ls,
    /// Inspect a managed volume.
    Inspect { name: String },
    /// Remove one or more managed volumes.
    #[command(visible_alias = "delete")]
    Rm {
        #[arg(required = true)]
        names: Vec<String>,
        /// Force removal even if referenced by stopped VMs.
        #[arg(short = 'f', long)]
        force: bool,
    },
}

pub async fn handle(client: &NaiClient, sub: VolumeCmd, out: OutputCtx) -> Result<()> {
    match sub {
        VolumeCmd::Create {
            name,
            size,
            format,
            mode,
            path,
        } => {
            let size_bytes = parse_byte_size(&size)?;
            if size_bytes == 0 || !size_bytes.is_multiple_of(512) {
                bail!("volume size ({size_bytes} bytes) must be a non-zero multiple of 512 bytes");
            }
            let abs_path = path.as_deref().map(absolutize_path).transpose()?;
            let mut params = json!({
                "name": name,
                "size_bytes": size_bytes,
                "format": format,
                "mode": mode,
            });
            if let Some(p) = abs_path {
                params["path"] = json!(p);
            }
            let rec: VolumeRecordView = client
                .call_manager_typed("create_volume", params)
                .await?;
            if out.quiet || !out.is_json() {
                out.print_id(&rec.name);
            } else {
                out.print_json(&rec)?;
            }
            Ok(())
        }
        VolumeCmd::Ls => {
            let vols: Vec<VolumeRecordView> = client
                .call_manager_typed("list_volumes", json!({}))
                .await?;
            render_volumes(out, &vols)
        }
        VolumeCmd::Inspect { name } => {
            let val = client
                .call_manager("inspect_volume", json!({ "name": name }))
                .await?;
            out.print_value(&val)
        }
        VolumeCmd::Rm { names, force } => {
            let mut results: Vec<Value> = Vec::new();
            let mut errors: Vec<String> = Vec::new();
            for name in names {
                match client
                    .call_manager("delete_volume", json!({ "name": name, "force": force }))
                    .await
                {
                    Ok(v) => {
                        if !out.is_json() {
                            out.print_id(&name);
                        }
                        results.push(v);
                    }
                    Err(e) => errors.push(format!("{name}: {e}")),
                }
            }
            if out.is_json() && !results.is_empty() {
                if results.len() == 1 {
                    out.print_value(&results[0])?;
                } else {
                    out.print_json(&results)?;
                }
            }
            if !errors.is_empty() {
                bail!("{}", errors.join("; "));
            }
            Ok(())
        }
    }
}
