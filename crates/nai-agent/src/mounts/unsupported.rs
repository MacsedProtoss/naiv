use super::MountResultItem;
use nai_protocol::{AgentMountDirective, AgentMountKind};
use std::path::PathBuf;

pub fn reconcile_mounts(
    mounts: &[AgentMountDirective],
    unmount_paths: &[PathBuf],
    _force_unmount: bool,
) -> (bool, Vec<MountResultItem>, Option<String>) {
    if mounts.is_empty() && unmount_paths.is_empty() {
        return (true, Vec::new(), None);
    }
    let mut items = Vec::new();
    let mut errors = Vec::new();
    for path in unmount_paths {
        let msg = format!(
            "unmount {} is unsupported on {}",
            path.display(),
            std::env::consts::OS
        );
        errors.push(msg.clone());
        items.push(MountResultItem {
            target: path.display().to_string(),
            kind: "unmount".into(),
            ok: false,
            detail: msg,
        });
    }
    for directive in mounts {
        let (kind, target) = match &directive.kind {
            AgentMountKind::VirtioFs { tag, .. } => (
                format!("virtio-fs:{tag}"),
                directive
                    .guest_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| format!("/Volumes/{tag}")),
            ),
            AgentMountKind::VirtioBlk { serial, .. } => (
                format!("virtio-blk:{serial}"),
                directive
                    .guest_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| format!("serial:{serial}")),
            ),
        };
        let msg = format!("{kind} mounts are unsupported on {}", std::env::consts::OS);
        errors.push(msg.clone());
        items.push(MountResultItem {
            target,
            kind,
            ok: false,
            detail: msg,
        });
    }
    (false, items, Some(errors.join("; ")))
}
