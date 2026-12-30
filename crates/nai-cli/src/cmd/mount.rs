use crate::client::{percent_encode, NaiClient};
use crate::output::OutputCtx;
use anyhow::Result;
use clap::Subcommand;
use serde_json::json;
use std::path::PathBuf;

#[derive(Subcommand, Debug)]
pub enum MountCmd {
    /// List configured and live `virtio-fs` & `virtio-blk` mounts for a VM.
    #[command(visible_alias = "list")]
    Ls {
        vm_id: String,
        #[arg(long, hide = true)]
        ctrl_sock: Option<PathBuf>,
    },
    /// Re-apply configured mounts inside the guest via `nai-agent`.
    Sync { vm_id: String },
}

pub async fn handle(client: &NaiClient, sub: MountCmd, out: OutputCtx) -> Result<()> {
    match sub {
        MountCmd::Ls {
            vm_id,
            ctrl_sock: _,
        } => {
            let url = format!("/v1/vms/{}/mounts", percent_encode(&vm_id));
            let val = client.get_json(&url).await?;
            out.print_value(&val)
        }
        MountCmd::Sync { vm_id } => {
            let url = format!("/v1/vms/{}/mounts/sync", percent_encode(&vm_id));
            let val = client.post_json(&url, &json!({})).await?;
            out.print_value(&val)?;
            if val.get("ok").and_then(|v| v.as_bool()) != Some(true) {
                let err = val
                    .get("error")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("guest mount reconciliation failed");
                anyhow::bail!("{err}");
            }
            Ok(())
        }
    }
}
