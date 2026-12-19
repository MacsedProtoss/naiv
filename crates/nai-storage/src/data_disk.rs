use crate::{apfs_clonefile, BlockBackend, OverlayBdBackend, RawApfsBackend};
use anyhow::Result;
use nai_protocol::{DiskBackendKind, DiskMountMode, DiskMountSpec};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Open an attached data `virtio-blk` disk according to `DiskMountSpec` (`Direct`, `ReadOnly`, or `Cow`).
///
/// `snap_lower_layers`, when non-empty, supplies ancestor snapshot layers (oldest -> newest) for
/// snapshotted OverlayBD data disks, or a single snapshot raw file path for snapshotted RawApfs disks.
pub fn open_data_disk(
    spec: &DiskMountSpec,
    run_dir: &Path,
    snap_lower_layers: &[PathBuf],
) -> Result<Arc<dyn BlockBackend>> {
    let backend_kind = spec.effective_backend();
    match backend_kind {
        DiskBackendKind::RawApfs => match spec.mode {
            DiskMountMode::Direct => {
                let b = RawApfsBackend::open_locked(&spec.source_path, false)?;
                Ok(Arc::new(b))
            }
            DiskMountMode::ReadOnly => {
                let path = snap_lower_layers
                    .last()
                    .unwrap_or(&spec.source_path);
                let b = RawApfsBackend::open_locked(path, true)?;
                Ok(Arc::new(b))
            }
            DiskMountMode::Cow => {
                let src = snap_lower_layers
                    .last()
                    .unwrap_or(&spec.source_path);
                let clone_path = run_dir.join(format!("data-{}.raw", spec.id));
                let b = if clone_path.exists() {
                    RawApfsBackend::open_locked(&clone_path, false)?
                } else {
                    apfs_clonefile(src, &clone_path)?;
                    RawApfsBackend::open_locked(&clone_path, false)?
                };
                Ok(Arc::new(b))
            }
        },
        DiskBackendKind::OverlayBd => {
            let mut lowers: Vec<PathBuf> = if !snap_lower_layers.is_empty() {
                snap_lower_layers.to_vec()
            } else if !spec.overlaybd_lower_layers.is_empty() {
                spec.overlaybd_lower_layers.clone()
            } else {
                vec![spec.source_path.clone()]
            };
            if lowers.is_empty() {
                lowers.push(spec.source_path.clone());
            }
            match spec.mode {
                DiskMountMode::ReadOnly => {
                    let b = OverlayBdBackend::open_read_only(&lowers, 512, None)?;
                    Ok(Arc::new(b))
                }
                DiskMountMode::Direct | DiskMountMode::Cow => {
                    let cap = OverlayBdBackend::probe_layer_virtual_size(&lowers[0])?;
                    let upper_dir = run_dir.join(format!("data-{}-upper", spec.id));
                    let b = OverlayBdBackend::create_and_open(
                        &upper_dir,
                        &lowers,
                        cap,
                        512,
                        "none",
                        None,
                    )?;
                    Ok(Arc::new(b))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::create_empty_obd_disk;

    #[test]
    fn open_data_disk_raw_cow_and_obd_cow() {
        let dir = tempfile::tempdir().unwrap();
        let raw_src = dir.path().join("data.raw");
        {
            let b = RawApfsBackend::create(&raw_src, 2 * 1024 * 1024).unwrap();
            b.write_at(0, b"ORIGINAL_DATA___").unwrap();
            b.flush().unwrap();
        }
        let spec = DiskMountSpec {
            id: "d1".into(),
            volume_name: None,
            source_path: raw_src.clone(),
            guest_path: Some(PathBuf::from("/mnt/d1")),
            backend: Some(DiskBackendKind::RawApfs),
            mode: DiskMountMode::Cow,
            snapshot: false,
            fs_type: None,
            overlaybd_lower_layers: Vec::new(),
            copy_up: false,
        };
        let run1 = dir.path().join("run1");
        std::fs::create_dir_all(&run1).unwrap();
        let disk = open_data_disk(&spec, &run1, &[]).unwrap();
        disk.write_at(0, b"MUTATED_BY_COW!!").unwrap();
        disk.flush().unwrap();

        let orig = RawApfsBackend::open(&raw_src, true).unwrap();
        let mut orig_buf = [0u8; 16];
        orig.read_at(0, &mut orig_buf).unwrap();
        assert_eq!(&orig_buf, b"ORIGINAL_DATA___");

        let obd_src = dir.path().join("base.obd");
        create_empty_obd_disk(&obd_src, 4 * 1024 * 1024).unwrap();
        let obd_spec = DiskMountSpec {
            id: "obd1".into(),
            volume_name: None,
            source_path: obd_src,
            guest_path: None,
            backend: None,
            mode: DiskMountMode::Cow,
            snapshot: false,
            fs_type: None,
            overlaybd_lower_layers: Vec::new(),
            copy_up: false,
        };
        let run2 = dir.path().join("run2");
        std::fs::create_dir_all(&run2).unwrap();
        let obd_disk = open_data_disk(&obd_spec, &run2, &[]).unwrap();
        assert_eq!(obd_disk.kind(), DiskBackendKind::OverlayBd);
        assert_eq!(obd_disk.capacity_bytes(), 4 * 1024 * 1024);
    }
}
