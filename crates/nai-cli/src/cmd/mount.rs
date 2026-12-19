use crate::client::NaiClient;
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
        MountCmd::Ls { vm_id, ctrl_sock } => {
            let val = if let Some(cs) = ctrl_sock {
                client
                    .call_vmm(&vm_id, Some(&cs), "mounts", json!({}))
                    .await?
            } else {
                client
                    .call_manager("list_mounts", json!({ "vm_id": vm_id }))
                    .await?
            };
            out.print_value(&val)
        }
        MountCmd::Sync { vm_id } => {
            let val = client
                .call_manager("sync_mounts", json!({ "vm_id": vm_id }))
                .await?;
            out.print_value(&val)
        }
    }
}
