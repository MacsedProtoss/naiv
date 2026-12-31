use crate::{apfs_clonefile, BlockBackend, OverlayBdBackend, RawApfsBackend};
use anyhow::Result;
use nai_protocol::{is_remote_uri, DiskBackendKind, DiskMountMode, DiskMountSpec};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Optional node-level storage daemon and local chunk-cache configuration for opening remote
/// lazy OverlayBD data disks (`s3://`, `oss://`, `oci://`, `http://`, `https://`).
#[derive(Clone, Copy, Debug)]
pub struct DataDiskRemoteCtx<'a> {
    pub storaged_sock: Option<&'a Path>,
    pub cache_dir: &'a Path,
    pub device_key: Option<&'a str>,
}

/// Open an attached data `virtio-blk` disk according to `DiskMountSpec` (`Direct`, `ReadOnly`, or `Cow`).
///
/// `snap_lower_layers`, when non-empty, supplies ancestor snapshot layers (oldest -> newest) for
/// snapshotted OverlayBD data disks, or a single snapshot raw file path for snapshotted RawApfs disks.
pub fn open_data_disk(
    spec: &DiskMountSpec,
    run_dir: &Path,
    snap_lower_layers: &[PathBuf],
) -> Result<Arc<dyn BlockBackend>> {
    open_data_disk_with_remote(spec, run_dir, snap_lower_layers, None)
}

/// Open an attached data `virtio-blk` disk with support for remote lazy OverlayBD layers (`s3://`,
/// `oss://`, `oci://`, `http://`, `https://`), preferring node-level `nai-storaged` (`SplitDaemon`)
/// when available and falling back to in-process `OverlayBdBackend::open_remote`.
pub fn open_data_disk_with_remote(
    spec: &DiskMountSpec,
    run_dir: &Path,
    snap_lower_layers: &[PathBuf],
    remote_ctx: Option<DataDiskRemoteCtx<'_>>,
) -> Result<Arc<dyn BlockBackend>> {
    let backend_kind = spec.effective_backend();
    match backend_kind {
        DiskBackendKind::RawApfs => match spec.mode {
            DiskMountMode::Direct => {
                let b = RawApfsBackend::open_locked(&spec.source_path, false)?;
                Ok(Arc::new(b))
            }
            DiskMountMode::ReadOnly => {
                let path = snap_lower_layers.last().unwrap_or(&spec.source_path);
                let b = RawApfsBackend::open_locked(path, true)?;
                Ok(Arc::new(b))
            }
            DiskMountMode::Cow => {
                let src = snap_lower_layers.last().unwrap_or(&spec.source_path);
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
            // Stack base lower layer(s) first (bottom-to-top), then append any incremental
            // snapshot delta layers (`snap_lower_layers`) on top so unmodified base blocks
            // remain visible instead of reading back as zeroes.
            let mut lowers: Vec<PathBuf> = if !spec.overlaybd_lower_layers.is_empty() {
                spec.overlaybd_lower_layers.clone()
            } else if !spec.source_path.as_os_str().is_empty() {
                vec![spec.source_path.clone()]
            } else {
                Vec::new()
            };
            for snap in snap_lower_layers {
                if !lowers.contains(snap) {
                    lowers.push(snap.clone());
                }
            }
            if lowers.is_empty() {
                lowers.push(spec.source_path.clone());
            }

            let layer_specs: Vec<String> = lowers.iter().map(|p| p.display().to_string()).collect();
            let has_remote = layer_specs.iter().any(|s| is_remote_uri(s));

            if has_remote {
                let read_only = spec.mode == DiskMountMode::ReadOnly;
                let upper_dir =
                    (!read_only).then(|| run_dir.join(format!("data-{}-upper", spec.id)));
                let require_daemon = std::env::var("NAI_STORAGED_REQUIRED")
                    .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
                    .unwrap_or(false);

                if let Some(sock) = remote_ctx.and_then(|c| c.storaged_sock) {
                    if sock.exists() {
                        match OverlayBdBackend::open_remote_via_daemon_with_device(
                            sock,
                            &layer_specs,
                            upper_dir.as_deref(),
                            read_only,
                            512,
                            None,
                            remote_ctx.and_then(|c| c.device_key),
                        ) {
                            Ok(b) => return Ok(Arc::new(b)),
                            Err(e) if require_daemon => return Err(e),
                            Err(e) => {
                                tracing::warn!(
                                    disk_id = %spec.id,
                                    socket = %sock.display(),
                                    error = %e,
                                    "nai-storaged unavailable for remote data disk; falling back to in-process cache"
                                );
                            }
                        }
                    } else if require_daemon {
                        anyhow::bail!(
                            "NAI_STORAGED_REQUIRED=1 but storaged socket '{}' not found for data disk '{}'",
                            sock.display(),
                            spec.id
                        );
                    }
                } else if require_daemon {
                    anyhow::bail!(
                        "NAI_STORAGED_REQUIRED=1 but no storaged socket configured for data disk '{}'",
                        spec.id
                    );
                }

                let default_cache = run_dir.join("remote-cache");
                let cache_dir = remote_ctx
                    .map(|c| c.cache_dir)
                    .unwrap_or(default_cache.as_path());
                let b = OverlayBdBackend::open_remote(
                    &layer_specs,
                    cache_dir,
                    upper_dir.as_deref(),
                    read_only,
                    512,
                    None,
                )?;
                return Ok(Arc::new(b));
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
                        &upper_dir, &lowers, cap, 512, "none", None,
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
    fn open_data_disk_obd_stacks_snapshot_delta_above_base_layer() {
        let dir = tempfile::tempdir().unwrap();
        let base_upper = dir.path().join("base-upper");
        let base_obd = dir.path().join("base.zstd.obd");
        {
            let b = OverlayBdBackend::create_and_open(
                &base_upper,
                &[],
                4 * 1024 * 1024,
                512,
                "zstd",
                None,
            )
            .unwrap();
            b.write_at(0, b"BASE_BLOCK_0____").unwrap();
            b.write_at(8192, b"BASE_BLOCK_2____").unwrap();
            b.flush().unwrap();
            b.export_snapshot_layer(&base_obd).unwrap();
        }
        let spec = DiskMountSpec {
            id: "ws".into(),
            volume_name: None,
            source_path: base_obd.clone(),
            guest_path: Some(PathBuf::from("/private/var/workspace")),
            backend: Some(DiskBackendKind::OverlayBd),
            mode: DiskMountMode::Cow,
            snapshot: true,
            fs_type: None,
            overlaybd_lower_layers: Vec::new(),
            copy_up: false,
            uid: None,
            gid: None,
            no_owners: true,
        };
        let run1 = dir.path().join("run1");
        std::fs::create_dir_all(&run1).unwrap();
        let delta_obd = dir.path().join("data-disk-ws.obd");
        {
            let d1 = open_data_disk(&spec, &run1, &[]).unwrap();
            d1.write_at(8192, b"DELTA_BLOCK_2!!!").unwrap();
            d1.flush().unwrap();
            d1.export_snapshot_layer(&delta_obd).unwrap();
        }
        let run2 = dir.path().join("run2");
        std::fs::create_dir_all(&run2).unwrap();
        let d2 = open_data_disk(&spec, &run2, &[delta_obd]).unwrap();
        let mut b0 = [0u8; 16];
        let mut b2 = [0u8; 16];
        d2.read_at(0, &mut b0).unwrap();
        d2.read_at(8192, &mut b2).unwrap();
        assert_eq!(
            &b0, b"BASE_BLOCK_0____",
            "unmodified base block must survive snapshot delta stacking"
        );
        assert_eq!(
            &b2, b"DELTA_BLOCK_2!!!",
            "snapshot delta block must overlay base block"
        );
    }

    #[test]
    fn open_data_disk_raw_cow_and_obd_cow() {
        let dir = tempfile::tempdir().unwrap();
        let raw_src = dir.path().join("shared.raw");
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
            uid: None,
            gid: None,
            no_owners: false,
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
            uid: None,
            gid: None,
            no_owners: false,
        };
        let run2 = dir.path().join("run2");
        std::fs::create_dir_all(&run2).unwrap();
        let obd_disk = open_data_disk(&obd_spec, &run2, &[]).unwrap();
        assert_eq!(obd_disk.kind(), DiskBackendKind::OverlayBd);
        assert_eq!(obd_disk.capacity_bytes(), 4 * 1024 * 1024);
    }

    #[test]
    fn open_data_disk_remote_http_obd_lazy_cow_isolates_two_vms() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let dir = tempfile::tempdir().unwrap();
        let src_upper = dir.path().join("src-upper");
        let base_obd = dir.path().join("repo.zstd.obd");
        {
            let b = OverlayBdBackend::create_and_open(
                &src_upper,
                &[],
                4 * 1024 * 1024,
                512,
                "zstd",
                None,
            )
            .unwrap();
            b.write_at(0, &[0x5Au8; 8192]).unwrap();
            b.flush().unwrap();
            b.export_snapshot_layer(&base_obd).unwrap();
        }
        let obd_bytes = Arc::new(std::fs::read(&base_obd).unwrap());

        // Minimal HTTP Range server serving `repo.zstd.obd`
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let bytes_srv = Arc::clone(&obd_bytes);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let data = Arc::clone(&bytes_srv);
                std::thread::spawn(move || {
                    let mut s = stream;
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or("");
                    let method = first.split_whitespace().next().unwrap_or("GET");
                    let total = data.len();
                    if method == "HEAD" {
                        let _ = write!(
                            s,
                            "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                        );
                        return;
                    }
                    let range_hdr = req.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("range")
                            .then(|| v.trim().strip_prefix("bytes="))
                            .flatten()
                    });
                    if let Some(r) = range_hdr {
                        let (s_str, e_str) = r.split_once('-').unwrap_or(("0", ""));
                        let start: usize = s_str.parse().unwrap_or(0);
                        let end: usize = e_str
                            .parse::<usize>()
                            .unwrap_or(total.saturating_sub(1))
                            .min(total.saturating_sub(1));
                        let slice = &data[start..=end];
                        let _ = write!(
                            s,
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            slice.len()
                        );
                        let _ = s.write_all(slice);
                    } else {
                        let _ = write!(
                            s,
                            "HTTP/1.1 200 OK\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                        );
                        let _ = s.write_all(&data);
                    }
                });
            }
        });

        let remote_url = format!("http://{addr}/repo.zstd.obd");
        let spec = DiskMountSpec {
            id: "repo".into(),
            volume_name: Some("my-repo".into()),
            source_path: PathBuf::from(&remote_url),
            guest_path: Some(PathBuf::from("/Volumes/repo")),
            backend: Some(DiskBackendKind::OverlayBd),
            mode: DiskMountMode::Cow,
            snapshot: false,
            fs_type: None,
            overlaybd_lower_layers: vec![PathBuf::from(&remote_url)],
            copy_up: false,
            uid: None,
            gid: None,
            no_owners: false,
        };

        let cache_dir = dir.path().join("cache");
        let run_a = dir.path().join("vm-a");
        let run_b = dir.path().join("vm-b");
        std::fs::create_dir_all(&run_a).unwrap();
        std::fs::create_dir_all(&run_b).unwrap();

        let disk_a = open_data_disk_with_remote(
            &spec,
            &run_a,
            &[],
            Some(DataDiskRemoteCtx {
                storaged_sock: None,
                cache_dir: &cache_dir,
                device_key: Some("vm-a-repo"),
            }),
        )
        .unwrap();
        let disk_b = open_data_disk_with_remote(
            &spec,
            &run_b,
            &[],
            Some(DataDiskRemoteCtx {
                storaged_sock: None,
                cache_dir: &cache_dir,
                device_key: Some("vm-b-repo"),
            }),
        )
        .unwrap();

        // VM A mutates [0..4096); VM B must still see untouched remote 0x5A!
        disk_a.write_at(0, &[0xAAu8; 4096]).unwrap();
        disk_a.flush().unwrap();

        let mut buf_a = vec![0u8; 8192];
        disk_a.read_at(0, &mut buf_a).unwrap();
        assert!(buf_a[..4096].iter().all(|&b| b == 0xAA));
        assert!(buf_a[4096..].iter().all(|&b| b == 0x5A));

        let mut buf_b = vec![0u8; 8192];
        disk_b.read_at(0, &mut buf_b).unwrap();
        assert!(buf_b.iter().all(|&b| b == 0x5A));
    }
}
