//! Mount flag parsers, tag/ID sanitizers, and hardware budget validators.

use crate::mounts::{
    AgentMountDirective, AgentMountKind, BindMountSpec, DiskMountMode, DiskMountSpec, FsCacheMode,
    FsXattrMode, MountSpec, MAX_VIRTIO_BLK_SERIAL_LEN, MAX_VIRTIO_FS_TAG_LEN,
    RESERVED_FS_SLOT_PREFIX,
};
use crate::{DiskBackendKind, MachineProfile};
use std::path::PathBuf;

/// Return `true` if `s` is a remote lazy OverlayBD layer URI (`oci://`, `oci+http://`, `s3://`,
/// `oss://`, `http://`, `https://`).
pub fn is_remote_uri(s: &str) -> bool {
    let t = s.trim();
    t.starts_with("oci://")
        || t.starts_with("oci+http://")
        || t.starts_with("s3://")
        || t.starts_with("oss://")
        || t.starts_with("http://")
        || t.starts_with("https://")
}

/// Detect default block backend from file extension or remote URI (`.obd` or remote URI ->
/// `OverlayBd`, else `RawApfs`).
pub fn detect_disk_backend(path: &std::path::Path) -> DiskBackendKind {
    if path.to_str().is_some_and(is_remote_uri) {
        return DiskBackendKind::OverlayBd;
    }
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("obd") => DiskBackendKind::OverlayBd,
        _ => DiskBackendKind::RawApfs,
    }
}

fn is_disk_image_extension(path: &std::path::Path) -> bool {
    if path.to_str().is_some_and(is_remote_uri) {
        return true;
    }
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref(),
        Some("raw" | "img" | "obd" | "dmg" | "iso")
    )
}

/// Return `true` when `raw` matches Docker's named volume rule: no path separators (`/` or `\`),
/// not `.` or `..`, starts with an ASCII alphanumeric, and contains only `[A-Za-z0-9._-]`.
pub fn is_volume_name(raw: &str) -> bool {
    if raw.is_empty() || raw == "." || raw == ".." {
        return false;
    }
    if raw.contains('/') || raw.contains('\\') {
        return false;
    }
    let bytes = raw.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn fnv1a_32(input: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &b in input {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Sanitize an arbitrary string/path stem into a valid `1..=max_len` ASCII VirtIO tag or serial.
fn sanitize_ascii_id(raw: &str, max_len: usize, fallback_seed: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in raw.chars() {
        let valid = ch.is_ascii_alphanumeric() || ch == '.' || ch == '_' || ch == '-';
        if valid {
            out.push(ch.to_ascii_lowercase());
            last_dash = ch == '-';
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        out = format!("mnt-{:08x}", fnv1a_32(fallback_seed.as_bytes()));
    }
    if out.len() > max_len {
        let suffix = format!("-{:06x}", fnv1a_32(fallback_seed.as_bytes()) & 0x00ff_ffff);
        let prefix_len = max_len.saturating_sub(suffix.len());
        let mut prefix = out[..prefix_len].trim_end_matches('-').to_string();
        if prefix.is_empty() {
            prefix.push('m');
        }
        out = format!("{prefix}{suffix}");
    }
    out
}

/// Derive a safe `1..=36` byte ASCII VirtIO-FS tag from a guest/host path.
pub fn sanitize_virtiofs_tag(raw: &str, seed: &str) -> String {
    sanitize_ascii_id(raw, MAX_VIRTIO_FS_TAG_LEN, seed)
}

/// Derive a safe `1..=20` byte ASCII VirtIO-BLK serial from a path or label.
pub fn sanitize_disk_id(raw: &str, seed: &str) -> String {
    sanitize_ascii_id(raw, MAX_VIRTIO_BLK_SERIAL_LEN, seed)
}

/// Validate a VirtIO-FS tag (`1..=36` UTF-8 bytes, safe ASCII subset, no NUL/whitespace).
pub fn validate_virtiofs_tag(tag: &str) -> Result<(), String> {
    if tag.is_empty() || tag.len() > MAX_VIRTIO_FS_TAG_LEN {
        return Err(format!(
            "virtio-fs tag {:?} must be 1..={MAX_VIRTIO_FS_TAG_LEN} bytes",
            tag
        ));
    }
    if !tag
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "virtio-fs tag {:?} may only contain [A-Za-z0-9._-]",
            tag
        ));
    }
    Ok(())
}

/// Validate a VirtIO-BLK data disk serial (`1..=20` printable ASCII bytes).
pub fn validate_disk_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > MAX_VIRTIO_BLK_SERIAL_LEN {
        return Err(format!(
            "virtio-blk disk id {:?} must be 1..={MAX_VIRTIO_BLK_SERIAL_LEN} bytes",
            id
        ));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "virtio-blk disk id {:?} may only contain [A-Za-z0-9._-]",
            id
        ));
    }
    Ok(())
}

fn parse_cache_mode(s: &str) -> Result<FsCacheMode, String> {
    match s {
        "auto" => Ok(FsCacheMode::Auto),
        "always" => Ok(FsCacheMode::Always),
        "none" => Ok(FsCacheMode::None),
        _ => Err(format!(
            "invalid cache mode {:?} (expected auto|always|none)",
            s
        )),
    }
}

fn parse_xattr_mode(s: &str) -> Result<FsXattrMode, String> {
    match s {
        "on" | "true" => Ok(FsXattrMode::On),
        "no-quarantine" => Ok(FsXattrMode::NoQuarantine),
        "off" | "false" => Ok(FsXattrMode::Off),
        _ => Err(format!(
            "invalid xattr mode {:?} (expected on|no-quarantine|off)",
            s
        )),
    }
}

fn parse_disk_mode(s: &str) -> Result<DiskMountMode, String> {
    match s {
        "direct" | "rw" => Ok(DiskMountMode::Direct),
        "ro" | "readonly" | "read-only" => Ok(DiskMountMode::ReadOnly),
        "cow" => Ok(DiskMountMode::Cow),
        _ => Err(format!(
            "invalid disk mode {:?} (expected direct|ro|cow)",
            s
        )),
    }
}

fn parse_backend_kind(s: &str) -> Result<DiskBackendKind, String> {
    match s {
        "raw-apfs" | "raw" => Ok(DiskBackendKind::RawApfs),
        "overlaybd" | "obd" => Ok(DiskBackendKind::OverlayBd),
        _ => Err(format!(
            "invalid disk backend {:?} (expected raw-apfs|overlaybd)",
            s
        )),
    }
}

/// Parse Docker-style `-v [SRC:]DST[:OPT,OPT,...]` mount syntax.
///
/// - `-v /guest/path` -> anonymous managed volume (auto-created by `nai-manager`)
/// - `-v myvol:/guest/path[:ro|rw|cow|direct|snapshot|fs=...]` -> named managed volume (`myvol` has no `/` and is not a disk filename)
/// - `-v /host/dir:/guest/path[:ro|rw]` -> `virtio-fs` host bind mount (preserves spaces in `.app` paths)
/// - `-v /host/disk.raw:/guest/path[:direct|cow|ro]` -> `virtio-blk` host disk mount
///
/// Remote OCI/S3/HTTP image mounts are intentionally disallowed in `-v` (matching Docker 28 / Podman);
/// use `--mount type=image,src=<image>,dst=<path>` or `--image-mount <path>=<image>` instead.
pub fn parse_volume_flag(spec: &str) -> Result<MountSpec, String> {
    if is_remote_uri(spec) {
        return Err(format!(
            "remote OCI/S3/HTTP image mounts are not supported in `-v` ({:?}); use `--mount type=image,src=<image>,dst=<path>` or `--image-mount <path>=<image>` (or `--image-mount-ro <path>=<image>`)",
            spec
        ));
    }
    let parts: Vec<&str> = spec.splitn(3, ':').collect();
    if parts.len() == 1 {
        // Docker anonymous volume: `-v /Volumes/data`
        let dst_str = parts[0].trim();
        if !dst_str.starts_with('/') {
            return Err(format!(
                "invalid -v spec {:?}: expected SRC:DST[:OPTIONS] or absolute guest path for anonymous volume",
                spec
            ));
        }
        let dst = PathBuf::from(dst_str);
        let id = sanitize_disk_id(
            dst.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("anon"),
            dst_str,
        );
        validate_disk_id(&id)?;
        return Ok(MountSpec::Disk(DiskMountSpec {
            id,
            volume_name: Some(String::new()),
            source_path: PathBuf::new(),
            guest_path: Some(dst),
            backend: None,
            mode: DiskMountMode::Direct,
            snapshot: false,
            fs_type: None,
            overlaybd_lower_layers: Vec::new(),
            copy_up: true,
        }));
    }
    let src_str = parts[0].trim();
    let dst_str = parts[1].trim();
    let opts_str = parts.get(2).copied().unwrap_or("");
    if src_str.is_empty() || dst_str.is_empty() {
        return Err(format!(
            "invalid -v spec {:?}: source and destination paths must be non-empty",
            spec
        ));
    }
    if !dst_str.starts_with('/') {
        return Err(format!(
            "invalid -v spec {:?}: guest mount path must be absolute",
            spec
        ));
    }

    let src = PathBuf::from(src_str);
    let dst = PathBuf::from(dst_str);

    let mut read_only = false;
    let mut disk_mode: Option<DiskMountMode> = None;
    let mut snapshot = false;
    let mut explicit_tag: Option<String> = None;
    let mut explicit_id: Option<String> = None;
    let mut uid: Option<u32> = None;
    let mut gid: Option<u32> = None;
    let mut cache: Option<FsCacheMode> = None;
    let mut xattr = FsXattrMode::On;
    let mut backend: Option<DiskBackendKind> = None;
    let mut fs_type: Option<String> = None;
    let mut disk_only_opt_seen = false;

    if !opts_str.is_empty() {
        for tok in opts_str.split(',').filter(|t| !t.is_empty()) {
            match tok {
                "ro" | "readonly" => {
                    read_only = true;
                    disk_mode = Some(DiskMountMode::ReadOnly);
                }
                "rw" => {
                    read_only = false;
                    disk_mode = Some(DiskMountMode::Direct);
                }
                "cow" => {
                    disk_mode = Some(DiskMountMode::Cow);
                    disk_only_opt_seen = true;
                }
                "direct" => {
                    disk_mode = Some(DiskMountMode::Direct);
                    disk_only_opt_seen = true;
                }
                "snapshot" => {
                    snapshot = true;
                    disk_only_opt_seen = true;
                }
                "no-quarantine" => {
                    xattr = FsXattrMode::NoQuarantine;
                }
                kv => {
                    let Some((k, v)) = kv.split_once('=') else {
                        return Err(format!("unknown -v mount option {:?}", tok));
                    };
                    match k {
                        "tag" => explicit_tag = Some(v.to_string()),
                        "id" => {
                            explicit_id = Some(v.to_string());
                            disk_only_opt_seen = true;
                        }
                        "uid" => {
                            uid = Some(
                                v.parse::<u32>()
                                    .map_err(|_| format!("invalid uid {:?}", v))?,
                            );
                        }
                        "gid" => {
                            gid = Some(
                                v.parse::<u32>()
                                    .map_err(|_| format!("invalid gid {:?}", v))?,
                            );
                        }
                        "cache" => cache = Some(parse_cache_mode(v)?),
                        "xattr" => xattr = parse_xattr_mode(v)?,
                        "mode" => {
                            let m = parse_disk_mode(v)?;
                            disk_mode = Some(m);
                            if m == DiskMountMode::ReadOnly {
                                read_only = true;
                            }
                            disk_only_opt_seen = true;
                        }
                        "backend" => {
                            backend = Some(parse_backend_kind(v)?);
                            disk_only_opt_seen = true;
                        }
                        "fs" | "fstype" => {
                            fs_type = Some(v.to_string());
                            disk_only_opt_seen = true;
                        }
                        _ => return Err(format!("unknown -v option key {:?}", k)),
                    }
                }
            }
        }
    }

    // Named managed volume (Docker `-v myvol:/guest/path[:opts]`):
    // Recognized when `src_str` is a valid volume name (no `/`, not `.`/`..`, not a `.raw/.img/.obd`
    // filename) and does not point to an existing local directory on the host.
    let is_named_volume = is_volume_name(src_str)
        && !is_disk_image_extension(&src)
        && !std::fs::metadata(&src).map(|m| m.is_dir()).unwrap_or(false);

    if is_named_volume {
        let mode = disk_mode.unwrap_or(if read_only {
            DiskMountMode::ReadOnly
        } else {
            DiskMountMode::Direct
        });
        let id = explicit_id.unwrap_or_else(|| sanitize_disk_id(src_str, &format!("{src_str}:{dst_str}")));
        validate_disk_id(&id)?;
        return Ok(MountSpec::Disk(DiskMountSpec {
            id,
            volume_name: Some(src_str.to_string()),
            source_path: PathBuf::new(),
            guest_path: Some(dst),
            backend,
            mode,
            snapshot,
            fs_type,
            overlaybd_lower_layers: Vec::new(),
            copy_up: mode != DiskMountMode::ReadOnly,
        }));
    }

    // Decide Bind (virtio-fs) vs Disk (virtio-blk):
    let is_disk = match std::fs::metadata(&src) {
        Ok(meta) if meta.is_dir() => {
            if disk_only_opt_seen {
                return Err(format!(
                    "host path {} is a directory, cannot use disk-only options",
                    src.display()
                ));
            }
            false
        }
        Ok(meta) if meta.is_file() => {
            if is_disk_image_extension(&src) || disk_only_opt_seen {
                true
            } else {
                return Err(format!(
                    "host path {} is a regular file, not a directory or disk image (.raw/.img/.obd); virtio-fs mounts directories (including .app bundles), or use --mount type=disk for raw block images",
                    src.display()
                ));
            }
        }
        _ => is_disk_image_extension(&src) || disk_only_opt_seen,
    };

    if is_disk {
        let effective_backend = backend.unwrap_or_else(|| detect_disk_backend(&src));
        let mode = disk_mode.unwrap_or(match effective_backend {
            DiskBackendKind::OverlayBd => DiskMountMode::Cow,
            DiskBackendKind::RawApfs => {
                if read_only {
                    DiskMountMode::ReadOnly
                } else {
                    DiskMountMode::Direct
                }
            }
        });
        let id = explicit_id.unwrap_or_else(|| {
            let stem = src
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("data");
            sanitize_disk_id(stem, &format!("{src_str}:{dst_str}"))
        });
        validate_disk_id(&id)?;
        Ok(MountSpec::Disk(DiskMountSpec {
            id,
            volume_name: None,
            source_path: src,
            guest_path: Some(dst),
            backend,
            mode,
            snapshot,
            fs_type,
            overlaybd_lower_layers: Vec::new(),
            copy_up: false,
        }))
    } else {
        let tag = explicit_tag.unwrap_or_else(|| {
            let name = dst
                .file_name()
                .and_then(|s| s.to_str())
                .or_else(|| src.file_name().and_then(|s| s.to_str()))
                .unwrap_or("share");
            sanitize_virtiofs_tag(name, &format!("{src_str}:{dst_str}"))
        });
        validate_virtiofs_tag(&tag)?;
        Ok(MountSpec::Bind(BindMountSpec {
            tag,
            volume_name: None,
            host_path: src,
            guest_path: dst,
            read_only,
            uid,
            gid,
            cache,
            xattr,
            copy_up: false,
        }))
    }
}

/// Parse Docker-style structured `--mount key=val,...` syntax.
pub fn parse_mount_flag(spec: &str) -> Result<MountSpec, String> {
    let mut mount_type: Option<String> = None;
    let mut src: Option<PathBuf> = None;
    let mut dst: Option<PathBuf> = None;
    let mut read_only = false;
    let mut disk_mode: Option<DiskMountMode> = None;
    let mut snapshot = false;
    let mut tag: Option<String> = None;
    let mut id: Option<String> = None;
    let mut uid: Option<u32> = None;
    let mut gid: Option<u32> = None;
    let mut cache: Option<FsCacheMode> = None;
    let mut xattr = FsXattrMode::On;
    let mut backend: Option<DiskBackendKind> = None;
    let mut fs_type: Option<String> = None;

    for token in spec.split(',').filter(|t| !t.is_empty()) {
        match token {
            "ro" | "readonly" => {
                read_only = true;
                disk_mode = Some(DiskMountMode::ReadOnly);
            }
            "rw" => {
                read_only = false;
                disk_mode = Some(DiskMountMode::Direct);
            }
            "cow" => disk_mode = Some(DiskMountMode::Cow),
            "direct" => disk_mode = Some(DiskMountMode::Direct),
            "snapshot" => snapshot = true,
            "no-quarantine" => xattr = FsXattrMode::NoQuarantine,
            kv => {
                let Some((k, v)) = kv.split_once('=') else {
                    return Err(format!("invalid --mount token {:?}", token));
                };
                match k {
                    "type" => mount_type = Some(v.to_string()),
                    "src" | "source" => src = Some(PathBuf::from(v)),
                    "dst" | "destination" | "target" => dst = Some(PathBuf::from(v)),
                    "readonly" | "ro" => {
                        let b = matches!(v, "1" | "true" | "yes");
                        read_only = b;
                        if b {
                            disk_mode = Some(DiskMountMode::ReadOnly);
                        }
                    }
                    "rw" | "readwrite" => {
                        let b = matches!(v, "1" | "true" | "yes");
                        read_only = !b;
                        disk_mode = Some(if b {
                            DiskMountMode::Cow
                        } else {
                            DiskMountMode::ReadOnly
                        });
                    }
                    "mode" => {
                        let m = parse_disk_mode(v)?;
                        disk_mode = Some(m);
                        if m == DiskMountMode::ReadOnly {
                            read_only = true;
                        }
                    }
                    "snapshot" => snapshot = matches!(v, "1" | "true" | "yes"),
                    "tag" => tag = Some(v.to_string()),
                    "id" | "serial" => id = Some(v.to_string()),
                    "uid" => {
                        uid = Some(v.parse::<u32>().map_err(|_| format!("invalid uid {:?}", v))?);
                    }
                    "gid" => {
                        gid = Some(v.parse::<u32>().map_err(|_| format!("invalid gid {:?}", v))?);
                    }
                    "cache" => cache = Some(parse_cache_mode(v)?),
                    "xattr" => xattr = parse_xattr_mode(v)?,
                    "backend" => backend = Some(parse_backend_kind(v)?),
                    "fs" | "fstype" => fs_type = Some(v.to_string()),
                    _ => return Err(format!("unknown --mount key {:?}", k)),
                }
            }
        }
    }

    let kind = mount_type
        .as_deref()
        .ok_or_else(|| format!("--mount {:?} missing required type=bind|disk|volume|image", spec))?;
    if let Some(ref d) = dst {
        if !d.is_absolute() {
            return Err(format!(
                "--mount {:?}: dst {} must be an absolute path",
                spec,
                d.display()
            ));
        }
    }

    match kind {
        "image" => {
            let src = src.ok_or_else(|| {
                format!("--mount {:?} type=image requires src=<image-or-uri>", spec)
            })?;
            let dst = dst.ok_or_else(|| {
                format!("--mount {:?} type=image requires dst=/guest/path", spec)
            })?;
            // Aligned with Docker 28 & Podman: `type=image` defaults to ReadOnly unless `rw` /
            // `rw=true` / `cow` / `mode=cow` is requested; writable mode always uses ephemeral COW
            // (never Direct writes back to an immutable image!).
            let mode = match disk_mode {
                Some(DiskMountMode::Direct) | Some(DiskMountMode::Cow) => DiskMountMode::Cow,
                Some(DiskMountMode::ReadOnly) | None => DiskMountMode::ReadOnly,
            };
            let src_str = src.to_string_lossy();
            let id = id.unwrap_or_else(|| {
                let stem = dst
                    .file_name()
                    .and_then(|s| s.to_str())
                    .or_else(|| src.file_stem().and_then(|s| s.to_str()))
                    .unwrap_or("image");
                sanitize_disk_id(stem, &format!("image:{src_str}:{}", dst.display()))
            });
            validate_disk_id(&id)?;
            Ok(MountSpec::Disk(DiskMountSpec {
                id,
                volume_name: None,
                source_path: src,
                guest_path: Some(dst),
                backend: Some(DiskBackendKind::OverlayBd),
                mode,
                snapshot,
                fs_type: None,
                overlaybd_lower_layers: Vec::new(),
                copy_up: false,
            }))
        }
        "volume" | "vol" => {
            let dst = dst.ok_or_else(|| {
                format!("--mount {:?} type=volume requires target=/guest/path", spec)
            })?;
            let vol_name = match src {
                Some(ref p) => {
                    let s = p.to_string_lossy().into_owned();
                    if !is_volume_name(&s) {
                        return Err(format!(
                            "--mount {:?}: invalid volume name {:?} (use [A-Za-z0-9._-] without '/')",
                            spec, s
                        ));
                    }
                    s
                }
                None => String::new(), // Anonymous volume
            };
            let mode = disk_mode.unwrap_or(if read_only {
                DiskMountMode::ReadOnly
            } else {
                DiskMountMode::Direct
            });
            let id = id.unwrap_or_else(|| {
                let seed_name = if vol_name.is_empty() {
                    dst.file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("anon")
                } else {
                    vol_name.as_str()
                };
                sanitize_disk_id(seed_name, &format!("{vol_name}:{}", dst.display()))
            });
            validate_disk_id(&id)?;
            Ok(MountSpec::Disk(DiskMountSpec {
                id,
                volume_name: Some(vol_name),
                source_path: PathBuf::new(),
                guest_path: Some(dst),
                backend,
                mode,
                snapshot,
                fs_type,
                overlaybd_lower_layers: Vec::new(),
                copy_up: mode != DiskMountMode::ReadOnly,
            }))
        }
        "bind" | "virtio-fs" | "virtiofs" => {
            let src = src.ok_or_else(|| format!("--mount {:?} missing required src=...", spec))?;
            let dst = dst.ok_or_else(|| format!("--mount {:?} type=bind requires dst=...", spec))?;
            let tag = tag.unwrap_or_else(|| {
                let name = dst
                    .file_name()
                    .and_then(|s| s.to_str())
                    .or_else(|| src.file_name().and_then(|s| s.to_str()))
                    .unwrap_or("share");
                sanitize_virtiofs_tag(name, &format!("{}:{}", src.display(), dst.display()))
            });
            validate_virtiofs_tag(&tag)?;
            Ok(MountSpec::Bind(BindMountSpec {
                tag,
                volume_name: None,
                host_path: src,
                guest_path: dst,
                read_only,
                uid,
                gid,
                cache,
                xattr,
                copy_up: false,
            }))
        }
        "disk" | "virtio-blk" | "blk" => {
            let src = src.ok_or_else(|| format!("--mount {:?} missing required src=...", spec))?;
            let effective_backend = backend.unwrap_or_else(|| detect_disk_backend(&src));
            let mode = disk_mode.unwrap_or(match effective_backend {
                DiskBackendKind::OverlayBd => DiskMountMode::Cow,
                DiskBackendKind::RawApfs => {
                    if read_only {
                        DiskMountMode::ReadOnly
                    } else {
                        DiskMountMode::Direct
                    }
                }
            });
            let id = id.unwrap_or_else(|| {
                let stem = src
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("data");
                sanitize_disk_id(
                    stem,
                    &format!(
                        "{}:{}",
                        src.display(),
                        dst.as_ref().map(|p| p.display().to_string()).unwrap_or_default()
                    ),
                )
            });
            validate_disk_id(&id)?;
            Ok(MountSpec::Disk(DiskMountSpec {
                id,
                volume_name: None,
                source_path: src,
                guest_path: dst,
                backend,
                mode,
                snapshot,
                fs_type,
                overlaybd_lower_layers: Vec::new(),
                copy_up: false,
            }))
        }
        other => Err(format!(
            "unsupported --mount type {:?} (expected bind|disk|volume|image)",
            other
        )),
    }
}

/// Parse AgentENV-compatible `--image-mount <MOUNT_PATH>=<IMAGE>` (ephemeral COW) and
/// `--image-mount-ro <MOUNT_PATH>=<IMAGE>` (read-only) syntax.
///
/// Putting the absolute guest mount path on the left of `=` avoids all delimiter ambiguity with
/// colons inside OCI references (`registry:5000/org/repo:tag`, `@sha256:...`) and S3/HTTP URIs.
pub fn parse_image_mount_flag(spec: &str, read_only: bool) -> Result<MountSpec, String> {
    let Some((dst_raw, img_raw)) = spec.split_once('=') else {
        return Err(format!(
            "invalid image mount {:?}: expected MOUNT_PATH=IMAGE (e.g. /Volumes/repo=oci://...)",
            spec
        ));
    };
    let dst_str = dst_raw.trim();
    let img_str = img_raw.trim();
    if !dst_str.starts_with('/') {
        return Err(format!(
            "invalid image mount {:?}: MOUNT_PATH must be an absolute guest path",
            spec
        ));
    }
    if img_str.is_empty() {
        return Err(format!(
            "invalid image mount {:?}: IMAGE reference must be non-empty",
            spec
        ));
    }
    let dst = PathBuf::from(dst_str);
    let stem = dst
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("image");
    let id = sanitize_disk_id(stem, &format!("image:{img_str}:{dst_str}"));
    validate_disk_id(&id)?;
    Ok(MountSpec::Disk(DiskMountSpec {
        id,
        volume_name: None,
        source_path: PathBuf::from(img_str),
        guest_path: Some(dst),
        backend: Some(DiskBackendKind::OverlayBd),
        mode: if read_only {
            DiskMountMode::ReadOnly
        } else {
            DiskMountMode::Cow
        },
        snapshot: false,
        fs_type: None,
        overlaybd_lower_layers: Vec::new(),
        copy_up: false,
    }))
}

/// Convert `MountSpec` list into `nai-agent` mount directives.
pub fn mounts_to_agent_directives(mounts: &[MountSpec]) -> Vec<AgentMountDirective> {
    mounts
        .iter()
        .map(|m| match m {
            MountSpec::Bind(b) => AgentMountDirective {
                kind: AgentMountKind::VirtioFs {
                    tag: b.tag.clone(),
                    uid: b.uid,
                    gid: b.gid,
                },
                guest_path: Some(b.guest_path.clone()),
                read_only: b.read_only,
                copy_up: b.copy_up,
            },
            MountSpec::Disk(d) => AgentMountDirective {
                kind: AgentMountKind::VirtioBlk {
                    serial: d.id.clone(),
                    fs_type: d.fs_type.clone(),
                },
                guest_path: d.guest_path.clone(),
                read_only: d.mode == DiskMountMode::ReadOnly,
                copy_up: d.copy_up,
            },
        })
        .collect()
}

/// Maximum number of additional mount PCIe devices (`virtio-fs` + data `virtio-blk` + reserved slots)
/// that fit within the `vmapple` GICv2m 64-vector MSI-X budget and 31 PCIe Bus-0 slots.
///
/// Accounts for fixed base devices (`root`, `net`, optional `aux`, `virtio-balloon`) plus
/// GUI-only devices (`avp-hid`, `virtio-input`, `xhci`).
pub fn max_mount_slots_for_profile(profile: MachineProfile, has_aux: bool) -> usize {
    let base_devices: usize = 3 /* root + net + balloon */
        + usize::from(has_aux)
        + match profile {
            MachineProfile::MacosHeadless => 0,
            MachineProfile::MacosGui => 3, // avp-hid + virtio-input + xhci
        };
    // Each VirtIO/xHCI PCI device uses 4 MSI-X vectors.
    let max_by_msix = (64usize.saturating_sub(base_devices * 4)) / 4;
    let max_by_pcie = 31usize.saturating_sub(base_devices);
    max_by_msix.min(max_by_pcie)
}

/// Validate mount specs for uniqueness, valid tags/ids, and PCIe/MSI-X hardware budget.
pub fn validate_mount_specs(
    profile: MachineProfile,
    has_aux: bool,
    mounts: &[MountSpec],
    reserved_fs_slots: u8,
) -> Result<(), String> {
    use std::collections::BTreeSet;
    let mut tags = BTreeSet::new();
    let mut disk_ids = BTreeSet::new();
    let mut guest_paths = BTreeSet::new();

    for m in mounts {
        match m {
            MountSpec::Bind(b) => {
                validate_virtiofs_tag(&b.tag)?;
                if !tags.insert(b.tag.clone()) {
                    return Err(format!("duplicate virtio-fs tag {:?}", b.tag));
                }
                if !b.guest_path.is_absolute() {
                    return Err(format!(
                        "bind mount guest path {} must be absolute",
                        b.guest_path.display()
                    ));
                }
                if !guest_paths.insert(b.guest_path.clone()) {
                    return Err(format!(
                        "duplicate guest mount path {}",
                        b.guest_path.display()
                    ));
                }
            }
            MountSpec::Disk(d) => {
                validate_disk_id(&d.id)?;
                if !disk_ids.insert(d.id.clone()) {
                    return Err(format!("duplicate virtio-blk disk id {:?}", d.id));
                }
                if let Some(ref gp) = d.guest_path {
                    if !gp.is_absolute() {
                        return Err(format!(
                            "disk mount guest path {} must be absolute",
                            gp.display()
                        ));
                    }
                    if !guest_paths.insert(gp.clone()) {
                        return Err(format!("duplicate guest mount path {}", gp.display()));
                    }
                }
            }
        }
    }

    for i in 0..reserved_fs_slots {
        let slot_tag = format!("{RESERVED_FS_SLOT_PREFIX}{i}");
        if !tags.insert(slot_tag.clone()) {
            return Err(format!(
                "explicit bind mount tag {:?} collides with reserved slot tag",
                slot_tag
            ));
        }
    }

    let total_slots = mounts.len() + reserved_fs_slots as usize;
    let budget = max_mount_slots_for_profile(profile, has_aux);
    if total_slots > budget {
        return Err(format!(
            "requested {total_slots} mount slots ({} mounts + {reserved_fs_slots} reserved), exceeding vmapple MSI-X/PCIe budget of {budget} for profile {:?}",
            mounts.len(),
            profile
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::VmConfig;

    #[test]
    fn parse_volume_app_bundle_with_spaces_and_ro() {
        let m = parse_volume_flag(
            "/Applications/Visual Studio Code.app:/Applications/Visual Studio Code.app:ro,no-quarantine",
        )
        .unwrap();
        match m {
            MountSpec::Bind(b) => {
                assert_eq!(
                    b.host_path,
                    PathBuf::from("/Applications/Visual Studio Code.app")
                );
                assert_eq!(
                    b.guest_path,
                    PathBuf::from("/Applications/Visual Studio Code.app")
                );
                assert!(b.read_only);
                assert_eq!(b.effective_cache_mode(), FsCacheMode::Always);
                assert_eq!(b.xattr, FsXattrMode::NoQuarantine);
                assert_eq!(b.tag, "visual-studio-code.app");
                assert!(b.tag.len() <= MAX_VIRTIO_FS_TAG_LEN);
            }
            other => panic!("expected Bind, got {other:?}"),
        }
    }

    #[test]
    fn parse_volume_disk_raw_and_obd_defaults() {
        let raw = parse_volume_flag("/tmp/data.raw:/mnt/data").unwrap();
        match raw {
            MountSpec::Disk(d) => {
                assert_eq!(d.effective_backend(), DiskBackendKind::RawApfs);
                assert_eq!(d.mode, DiskMountMode::Direct);
                assert!(!d.snapshot);
                assert_eq!(d.id, "data");
            }
            other => panic!("expected Disk, got {other:?}"),
        }

        let obd = parse_volume_flag("/tmp/layer.obd:/mnt/obd:snapshot").unwrap();
        match obd {
            MountSpec::Disk(d) => {
                assert_eq!(d.effective_backend(), DiskBackendKind::OverlayBd);
                assert_eq!(d.mode, DiskMountMode::Cow);
                assert!(d.snapshot);
            }
            other => panic!("expected Disk, got {other:?}"),
        }
    }

    #[test]
    fn parse_structured_mount_flags() {
        let bind = parse_mount_flag(
            "type=bind,src=/host/repo,dst=/workspace,tag=work,cache=none,xattr=on,uid=501,gid=20",
        )
        .unwrap();
        match bind {
            MountSpec::Bind(b) => {
                assert_eq!(b.tag, "work");
                assert_eq!(b.uid, Some(501));
                assert_eq!(b.gid, Some(20));
                assert_eq!(b.effective_cache_mode(), FsCacheMode::None);
                assert!(!b.read_only);
            }
            other => panic!("expected Bind, got {other:?}"),
        }

        let disk =
            parse_mount_flag("type=disk,src=/tmp/vol.img,mode=cow,fs=apfs,id=scratch").unwrap();
        match disk {
            MountSpec::Disk(d) => {
                assert_eq!(d.id, "scratch");
                assert_eq!(d.guest_path, None);
                assert_eq!(d.mode, DiskMountMode::Cow);
                assert_eq!(d.fs_type.as_deref(), Some("apfs"));
            }
            other => panic!("expected Disk, got {other:?}"),
        }
    }

    #[test]
    fn validate_budget_and_tag_truncation() {
        let long_tag = sanitize_virtiofs_tag(
            "very-long-application-bundle-name-that-exceeds-thirty-six-bytes.app",
            "seed",
        );
        assert!(long_tag.len() <= MAX_VIRTIO_FS_TAG_LEN);
        validate_virtiofs_tag(&long_tag).unwrap();

        assert_eq!(max_mount_slots_for_profile(MachineProfile::MacosGui, true), 9);
        assert_eq!(
            max_mount_slots_for_profile(MachineProfile::MacosHeadless, true),
            12
        );
        assert!(validate_mount_specs(MachineProfile::MacosGui, true, &[], 9).is_ok());
        assert!(validate_mount_specs(MachineProfile::MacosGui, true, &[], 10).is_err());
    }

    #[test]
    fn backwards_compat_vm_config_deserialization() {
        let json = r#"{
            "vm_id": "vm-1",
            "name": "legacy",
            "boot_mode": {"kind": "ambrosia", "firmware_path": "/tmp/fw"},
            "cpus": 4,
            "memory_mib": 4096,
            "root_disk": "/tmp/root.raw",
            "control_sock": "/tmp/c.sock",
            "dial_sock": "/tmp/d.sock"
        }"#;
        let cfg: VmConfig = serde_json::from_str(json).unwrap();
        assert!(cfg.mounts.is_empty());
        assert_eq!(cfg.reserved_fs_slots, 0);
    }

    #[test]
    fn parse_named_and_anonymous_volumes_and_mount_type_volume() {
        // Named volume `-v mydata:/Volumes/data:ro`
        match parse_volume_flag("mydata:/Volumes/data:ro").unwrap() {
            MountSpec::Disk(d) => {
                assert_eq!(d.volume_name.as_deref(), Some("mydata"));
                assert_eq!(d.guest_path, Some(PathBuf::from("/Volumes/data")));
                assert_eq!(d.mode, DiskMountMode::ReadOnly);
            }
            other => panic!("expected Disk, got {other:?}"),
        }

        // Anonymous volume `-v /Volumes/scratch`
        match parse_volume_flag("/Volumes/scratch").unwrap() {
            MountSpec::Disk(d) => {
                assert_eq!(d.volume_name.as_deref(), Some(""));
                assert_eq!(d.guest_path, Some(PathBuf::from("/Volumes/scratch")));
                assert_eq!(d.mode, DiskMountMode::Direct);
            }
            other => panic!("expected Disk, got {other:?}"),
        }

        // Explicit relative path `./mydata:/Volumes/data` is a Bind mount, NOT a named volume!
        assert!(matches!(
            parse_volume_flag("./mydata:/Volumes/data").unwrap(),
            MountSpec::Bind(_)
        ));

        // Structured `--mount type=volume,source=pgdata,target=/var/lib/pg,mode=cow`
        match parse_mount_flag("type=volume,source=pgdata,target=/var/lib/pg,mode=cow").unwrap() {
            MountSpec::Disk(d) => {
                assert_eq!(d.volume_name.as_deref(), Some("pgdata"));
                assert_eq!(d.guest_path, Some(PathBuf::from("/var/lib/pg")));
                assert_eq!(d.mode, DiskMountMode::Cow);
            }
            other => panic!("expected Disk, got {other:?}"),
        }

        // Structured anonymous `--mount type=volume,target=/cache`
        match parse_mount_flag("type=volume,target=/cache").unwrap() {
            MountSpec::Disk(d) => {
                assert_eq!(d.volume_name.as_deref(), Some(""));
                assert_eq!(d.guest_path, Some(PathBuf::from("/cache")));
            }
            other => panic!("expected Disk, got {other:?}"),
        }

        // Remote OCI/S3 URIs are explicitly rejected in `-v` (must use `--mount type=image` or `--image-mount`).
        let bad_v = parse_volume_flag("s3://my-bucket/repos/base.zstd.obd:/Volumes/repo")
            .unwrap_err();
        assert!(bad_v.contains("type=image") && bad_v.contains("--image-mount"));

        // Docker 28 / Podman `--mount type=image` (defaults to ReadOnly; `rw` / `cow` -> Cow)
        match parse_mount_flag(
            "type=image,src=oci://hub.internal:5000/org/repo:2026-12-18,dst=/Volumes/repo",
        )
        .unwrap()
        {
            MountSpec::Disk(d) => {
                assert!(d.volume_name.is_none());
                assert_eq!(
                    d.source_path,
                    PathBuf::from("oci://hub.internal:5000/org/repo:2026-12-18")
                );
                assert_eq!(d.guest_path, Some(PathBuf::from("/Volumes/repo")));
                assert_eq!(d.effective_backend(), DiskBackendKind::OverlayBd);
                assert_eq!(d.mode, DiskMountMode::ReadOnly);
            }
            other => panic!("expected Disk, got {other:?}"),
        }

        match parse_mount_flag(
            "type=image,source=s3://my-bucket/repos/base.zstd.obd,destination=/Volumes/repo,rw=true",
        )
        .unwrap()
        {
            MountSpec::Disk(d) => {
                assert_eq!(
                    d.source_path,
                    PathBuf::from("s3://my-bucket/repos/base.zstd.obd")
                );
                assert_eq!(d.guest_path, Some(PathBuf::from("/Volumes/repo")));
                assert_eq!(d.mode, DiskMountMode::Cow);
            }
            other => panic!("expected Disk, got {other:?}"),
        }

        // AgentENV-style `--image-mount MOUNT_PATH=IMAGE` (Cow) and `--image-mount-ro` (ReadOnly)
        match parse_image_mount_flag(
            "/Volumes/repo=oci+http://10.0.0.1:15000/nai/some-repo:head",
            false,
        )
        .unwrap()
        {
            MountSpec::Disk(d) => {
                assert_eq!(
                    d.source_path,
                    PathBuf::from("oci+http://10.0.0.1:15000/nai/some-repo:head")
                );
                assert_eq!(d.guest_path, Some(PathBuf::from("/Volumes/repo")));
                assert_eq!(d.mode, DiskMountMode::Cow);
            }
            other => panic!("expected Disk, got {other:?}"),
        }

        match parse_image_mount_flag("/Volumes/models=hub.internal/nai/models:v1", true).unwrap() {
            MountSpec::Disk(d) => {
                assert_eq!(d.source_path, PathBuf::from("hub.internal/nai/models:v1"));
                assert_eq!(d.guest_path, Some(PathBuf::from("/Volumes/models")));
                assert_eq!(d.mode, DiskMountMode::ReadOnly);
            }
            other => panic!("expected Disk, got {other:?}"),
        }
    }
}
