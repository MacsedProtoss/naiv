//! Mount flag parsers, tag/ID sanitizers, and hardware budget validators.

use crate::mounts::{
    AgentMountDirective, AgentMountKind, BindMountSpec, DiskMountMode, DiskMountSpec, FsCacheMode,
    FsXattrMode, MountSpec, MAX_VIRTIO_BLK_SERIAL_LEN, MAX_VIRTIO_FS_TAG_LEN,
    NAI_TOOLS_GUEST_MOUNT_PATH, NAI_TOOLS_VIRTIOFS_TAG, RESERVED_FS_SLOT_PREFIX,
};
use crate::{Devices, DiskBackendKind};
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

/// Derive a collision-resistant `1..=20` byte ASCII VirtIO-BLK serial by always appending a
/// deterministic 6-hex FNV-1a suffix of `seed` (preventing collisions when two mounts share the
/// same leaf directory name, such as `/mnt/a/repo` and `/mnt/b/repo`).
fn sanitize_unique_disk_id(raw: &str, seed: &str) -> String {
    let base = sanitize_ascii_id(raw, MAX_VIRTIO_BLK_SERIAL_LEN, seed);
    let suffix = format!("-{:06x}", fnv1a_32(seed.as_bytes()) & 0x00ff_ffff);
    let max_prefix = MAX_VIRTIO_BLK_SERIAL_LEN.saturating_sub(suffix.len());
    let prefix = if base.len() > max_prefix {
        base[..max_prefix].trim_end_matches('-')
    } else {
        base.as_str()
    };
    let prefix = if prefix.is_empty() { "m" } else { prefix };
    format!("{prefix}{suffix}")
}

/// Parse a single RFC-4180 CSV record into fields (matching Docker CLI `opts/mount.go` and Podman).
/// Supports double-quoted fields containing commas (e.g. `"src=https://.../a,b.obd"`) and `""`
/// escaped quotes, trims unquoted whitespace around commas, and rejects unterminated quotes.
fn split_csv_fields(input: &str) -> Result<Vec<String>, String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut had_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(ch);
            }
        } else {
            match ch {
                ',' => {
                    let item = if had_quotes {
                        cur.clone()
                    } else {
                        cur.trim().to_string()
                    };
                    if !item.is_empty() {
                        fields.push(item);
                    }
                    cur.clear();
                    had_quotes = false;
                }
                '"' if cur.trim().is_empty() => {
                    cur.clear();
                    in_quotes = true;
                    had_quotes = true;
                }
                _ => cur.push(ch),
            }
        }
    }
    if in_quotes {
        return Err(format!("unterminated double quote in --mount {:?}", input));
    }
    let last = if had_quotes {
        cur
    } else {
        cur.trim().to_string()
    };
    if !last.is_empty() {
        fields.push(last);
    }
    Ok(fields)
}

fn parse_strict_bool(key: &str, val: &str) -> Result<bool, String> {
    match val.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Ok(true),
        "0" | "false" | "no" => Ok(false),
        other => Err(format!(
            "invalid boolean value {:?} for option {:?} (expected true|false|1|0)",
            other, key
        )),
    }
}

fn parse_posix_id(kind: &str, val: &str) -> Result<u32, String> {
    let parsed = val
        .parse::<u32>()
        .map_err(|_| format!("invalid {kind} {:?}", val))?;
    if parsed == u32::MAX {
        return Err(format!(
            "invalid {kind} {:?} (reserved sentinel u32::MAX)",
            val
        ));
    }
    Ok(parsed)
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
            dst.file_name().and_then(|s| s.to_str()).unwrap_or("anon"),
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
            uid: None,
            gid: None,
            no_owners: false,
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
        if src_str.contains('/') && opts_str.starts_with('/') {
            return Err(format!(
                "remote OCI image mounts are not supported in `-v` ({:?}); use `--mount type=image,src=<image>,dst=<path>` or `--image-mount <path>=<image>`",
                spec
            ));
        }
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
    let mut no_owners = false;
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
                "noowners" => {
                    no_owners = true;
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
                            uid = Some(parse_posix_id("uid", v)?);
                        }
                        "gid" => {
                            gid = Some(parse_posix_id("gid", v)?);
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
        let id = explicit_id
            .unwrap_or_else(|| sanitize_disk_id(src_str, &format!("{src_str}:{dst_str}")));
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
            uid,
            gid,
            no_owners,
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
            let stem = src.file_stem().and_then(|s| s.to_str()).unwrap_or("data");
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
            uid,
            gid,
            no_owners,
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

/// Neutral Stage-1 representation of `--mount` CSV tokens before per-type validation and semantic
/// mapping (modeled after Docker CLI `opts/mount.go` & Podman's two-phase mount parser).
#[derive(Default)]
struct RawMountFields {
    mount_type: Option<String>,
    src: Option<String>,
    dst: Option<String>,
    /// Neutral read-only preference (`ro`/`readonly`/`rw` flags); never pre-mapped to `Cow`/`Direct`.
    readonly: Option<bool>,
    /// Explicit disk mode (`cow`, `direct`, or `mode=...`).
    explicit_mode: Option<DiskMountMode>,
    snapshot: Option<bool>,
    tag: Option<String>,
    id: Option<String>,
    uid: Option<u32>,
    gid: Option<u32>,
    no_owners: Option<bool>,
    cache: Option<FsCacheMode>,
    xattr: Option<FsXattrMode>,
    backend: Option<DiskBackendKind>,
    fs_type: Option<String>,
}

impl RawMountFields {
    fn reject_bind_only(&self, kind: &str, spec: &str) -> Result<(), String> {
        for (present, name) in [
            (self.tag.is_some(), "tag"),
            (self.cache.is_some(), "cache"),
            (self.xattr.is_some(), "xattr"),
        ] {
            if present {
                return Err(format!(
                    "--mount {:?}: option {:?} is not supported for type={}",
                    spec, name, kind
                ));
            }
        }
        Ok(())
    }

    fn reject_disk_only(&self, kind: &str, spec: &str) -> Result<(), String> {
        for (present, name) in [
            (self.explicit_mode.is_some(), "mode"),
            (self.snapshot.is_some(), "snapshot"),
            (self.id.is_some(), "id"),
            (self.backend.is_some(), "backend"),
            (self.fs_type.is_some(), "fs"),
            (self.no_owners.is_some(), "noowners"),
        ] {
            if present {
                return Err(format!(
                    "--mount {:?}: option {:?} is not supported for type={}",
                    spec, name, kind
                ));
            }
        }
        Ok(())
    }

    fn check_ro_mode_conflict(&self, spec: &str) -> Result<(), String> {
        if let (Some(ro), Some(m)) = (self.readonly, self.explicit_mode) {
            if ro && m != DiskMountMode::ReadOnly {
                return Err(format!(
                    "--mount {:?}: conflicting options readonly=true and mode={:?}",
                    spec, m
                ));
            }
            if !ro && m == DiskMountMode::ReadOnly {
                return Err(format!(
                    "--mount {:?}: conflicting options rw/readonly=false and mode=ro",
                    spec
                ));
            }
        }
        Ok(())
    }
}

/// Parse Docker/Podman-style structured `--mount key=val,...` syntax in two phases:
/// 1. RFC-4180 CSV field splitting + neutral field collection with strict boolean/empty validation.
/// 2. Per-type whitelist validation (`image` | `volume` | `bind` | `disk`) and semantic mapping.
pub fn parse_mount_flag(spec: &str) -> Result<MountSpec, String> {
    let tokens = split_csv_fields(spec)?;
    let mut raw = RawMountFields::default();

    for token in tokens {
        let lower_bare = token.to_ascii_lowercase();
        match lower_bare.as_str() {
            "ro" | "readonly" => raw.readonly = Some(true),
            "rw" | "readwrite" => raw.readonly = Some(false),
            "cow" => raw.explicit_mode = Some(DiskMountMode::Cow),
            "direct" => raw.explicit_mode = Some(DiskMountMode::Direct),
            "snapshot" => raw.snapshot = Some(true),
            "noowners" => raw.no_owners = Some(true),
            "no-quarantine" => raw.xattr = Some(FsXattrMode::NoQuarantine),
            _ => {
                let Some((k_raw, v_raw)) = token.split_once('=') else {
                    return Err(format!("invalid --mount token {:?}", token));
                };
                let k = k_raw.trim().to_ascii_lowercase();
                let v = v_raw.trim();
                match k.as_str() {
                    "type" => {
                        if v.is_empty() {
                            return Err(format!("--mount {:?}: type must be non-empty", spec));
                        }
                        raw.mount_type = Some(v.to_ascii_lowercase());
                    }
                    "src" | "source" => {
                        if v.is_empty() {
                            return Err(format!("--mount {:?}: src must be non-empty", spec));
                        }
                        raw.src = Some(v.to_string());
                    }
                    "dst" | "destination" | "target" => {
                        if v.is_empty() {
                            return Err(format!("--mount {:?}: dst must be non-empty", spec));
                        }
                        raw.dst = Some(v.to_string());
                    }
                    "readonly" | "ro" => {
                        raw.readonly = Some(parse_strict_bool(&k, v)?);
                    }
                    "rw" | "readwrite" => {
                        raw.readonly = Some(!parse_strict_bool(&k, v)?);
                    }
                    "mode" => {
                        raw.explicit_mode = Some(parse_disk_mode(&v.to_ascii_lowercase())?);
                    }
                    "snapshot" => {
                        raw.snapshot = Some(parse_strict_bool(&k, v)?);
                    }
                    "tag" => {
                        if v.is_empty() {
                            return Err(format!("--mount {:?}: tag must be non-empty", spec));
                        }
                        raw.tag = Some(v.to_string());
                    }
                    "id" | "serial" => {
                        if v.is_empty() {
                            return Err(format!("--mount {:?}: id must be non-empty", spec));
                        }
                        raw.id = Some(v.to_string());
                    }
                    "uid" => {
                        raw.uid = Some(parse_posix_id("uid", v)?);
                    }
                    "gid" => {
                        raw.gid = Some(parse_posix_id("gid", v)?);
                    }
                    "noowners" => {
                        raw.no_owners = Some(parse_strict_bool(&k, v)?);
                    }
                    "cache" => raw.cache = Some(parse_cache_mode(&v.to_ascii_lowercase())?),
                    "xattr" => raw.xattr = Some(parse_xattr_mode(&v.to_ascii_lowercase())?),
                    "backend" => raw.backend = Some(parse_backend_kind(&v.to_ascii_lowercase())?),
                    "fs" | "fstype" => {
                        if v.is_empty() {
                            return Err(format!("--mount {:?}: fs must be non-empty", spec));
                        }
                        raw.fs_type = Some(v.to_string());
                    }
                    _ => return Err(format!("unknown --mount key {:?}", k_raw.trim())),
                }
            }
        }
    }

    let kind = raw.mount_type.as_deref().ok_or_else(|| {
        format!(
            "--mount {:?} missing required type=bind|disk|volume|image",
            spec
        )
    })?;
    let dst_path = raw.dst.as_deref().map(PathBuf::from);
    if let Some(ref d) = dst_path {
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
            raw.reject_bind_only("image", spec)?;
            raw.check_ro_mode_conflict(spec)?;
            if raw.backend.is_some() {
                return Err(format!(
                    "--mount {:?}: option \"backend\" is not supported for type=image (always OverlayBD)",
                    spec
                ));
            }
            if raw.fs_type.is_some() {
                return Err(format!(
                    "--mount {:?}: option \"fs\" is not supported for type=image",
                    spec
                ));
            }
            if raw.explicit_mode == Some(DiskMountMode::Direct) {
                return Err(format!(
                    "--mount {:?}: type=image cannot use mode=direct; use readonly/ro (default) or rw=true/cow for ephemeral COW",
                    spec
                ));
            }
            let src_str = raw.src.ok_or_else(|| {
                format!("--mount {:?} type=image requires src=<image-or-uri>", spec)
            })?;
            let dst = dst_path
                .ok_or_else(|| format!("--mount {:?} type=image requires dst=/guest/path", spec))?;
            // Aligned with Docker 28 & Podman: `type=image` defaults to ReadOnly unless
            // `readonly=false` / `rw=true` / `cow` / `mode=cow` is requested.
            let mode = match (raw.explicit_mode, raw.readonly) {
                (Some(DiskMountMode::Cow), _) | (_, Some(false)) => DiskMountMode::Cow,
                _ => DiskMountMode::ReadOnly,
            };
            let src = PathBuf::from(&src_str);
            let id = raw.id.unwrap_or_else(|| {
                let stem = dst
                    .file_name()
                    .and_then(|s| s.to_str())
                    .or_else(|| src.file_stem().and_then(|s| s.to_str()))
                    .unwrap_or("image");
                sanitize_unique_disk_id(stem, &format!("image:{src_str}:{}", dst.display()))
            });
            validate_disk_id(&id)?;
            Ok(MountSpec::Disk(DiskMountSpec {
                id,
                volume_name: None,
                source_path: src,
                guest_path: Some(dst),
                backend: Some(DiskBackendKind::OverlayBd),
                mode,
                snapshot: raw.snapshot.unwrap_or(false),
                fs_type: None,
                overlaybd_lower_layers: Vec::new(),
                copy_up: false,
                uid: raw.uid,
                gid: raw.gid,
                no_owners: raw.no_owners.unwrap_or(false),
            }))
        }
        "volume" | "vol" => {
            raw.reject_bind_only("volume", spec)?;
            raw.check_ro_mode_conflict(spec)?;
            let dst = dst_path.ok_or_else(|| {
                format!("--mount {:?} type=volume requires target=/guest/path", spec)
            })?;
            let vol_name = match raw.src {
                Some(ref s) => {
                    if !is_volume_name(s) {
                        return Err(format!(
                            "--mount {:?}: invalid volume name {:?} (use [A-Za-z0-9._-] without '/')",
                            spec, s
                        ));
                    }
                    s.clone()
                }
                None => String::new(), // Anonymous volume
            };
            let mode = match (raw.explicit_mode, raw.readonly) {
                (Some(m), _) => m,
                (None, Some(true)) => DiskMountMode::ReadOnly,
                (None, Some(false)) | (None, None) => DiskMountMode::Direct,
            };
            let id = raw.id.unwrap_or_else(|| {
                let seed_name = if vol_name.is_empty() {
                    dst.file_name().and_then(|s| s.to_str()).unwrap_or("anon")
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
                backend: raw.backend,
                mode,
                snapshot: raw.snapshot.unwrap_or(false),
                fs_type: raw.fs_type,
                overlaybd_lower_layers: Vec::new(),
                copy_up: mode != DiskMountMode::ReadOnly,
                uid: raw.uid,
                gid: raw.gid,
                no_owners: raw.no_owners.unwrap_or(false),
            }))
        }
        "bind" | "virtio-fs" | "virtiofs" => {
            raw.reject_disk_only("bind", spec)?;
            let src = raw
                .src
                .map(PathBuf::from)
                .ok_or_else(|| format!("--mount {:?} missing required src=...", spec))?;
            let dst =
                dst_path.ok_or_else(|| format!("--mount {:?} type=bind requires dst=...", spec))?;
            let tag = raw.tag.unwrap_or_else(|| {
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
                read_only: raw.readonly.unwrap_or(false),
                uid: raw.uid,
                gid: raw.gid,
                cache: raw.cache,
                xattr: raw.xattr.unwrap_or(FsXattrMode::On),
                copy_up: false,
            }))
        }
        "disk" | "virtio-blk" | "blk" => {
            raw.reject_bind_only("disk", spec)?;
            raw.check_ro_mode_conflict(spec)?;
            let src = raw
                .src
                .map(PathBuf::from)
                .ok_or_else(|| format!("--mount {:?} missing required src=...", spec))?;
            let effective_backend = raw.backend.unwrap_or_else(|| detect_disk_backend(&src));
            let mode = match (raw.explicit_mode, raw.readonly) {
                (Some(m), _) => m,
                (None, Some(true)) => DiskMountMode::ReadOnly,
                (None, Some(false)) => DiskMountMode::Direct,
                (None, None) => match effective_backend {
                    DiskBackendKind::OverlayBd => DiskMountMode::Cow,
                    DiskBackendKind::RawApfs => DiskMountMode::Direct,
                },
            };
            let id = raw.id.unwrap_or_else(|| {
                let stem = src.file_stem().and_then(|s| s.to_str()).unwrap_or("data");
                sanitize_disk_id(
                    stem,
                    &format!(
                        "{}:{}",
                        src.display(),
                        dst_path
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default()
                    ),
                )
            });
            validate_disk_id(&id)?;
            Ok(MountSpec::Disk(DiskMountSpec {
                id,
                volume_name: None,
                source_path: src,
                guest_path: dst_path,
                backend: raw.backend,
                mode,
                snapshot: raw.snapshot.unwrap_or(false),
                fs_type: raw.fs_type,
                overlaybd_lower_layers: Vec::new(),
                copy_up: false,
                uid: raw.uid,
                gid: raw.gid,
                no_owners: raw.no_owners.unwrap_or(false),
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
/// colons inside OCI references (`registry:5000/org/repo:tag`, `@sha256:...`), S3 URIs, and HTTP
/// Range presigned URLs (`https://...?X-Amz-Algorithm=...&X-Amz-Signature=...`).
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
    let stem = dst.file_name().and_then(|s| s.to_str()).unwrap_or("image");
    let id = sanitize_unique_disk_id(stem, &format!("image:{img_str}:{dst_str}"));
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
        uid: None,
        gid: None,
        no_owners: false,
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
                    uid: d.uid,
                    gid: d.gid,
                    no_owners: d.no_owners,
                },
                guest_path: d.guest_path.clone(),
                read_only: d.mode == DiskMountMode::ReadOnly,
                copy_up: d.copy_up,
            },
        })
        .collect()
}

/// Default planning allowance for builder and warm VMs with NIC, balloon and tools.
pub fn max_mount_slots_for_devices(devices: &Devices, has_aux: bool) -> usize {
    mount_budget(devices, 4 + usize::from(has_aux))
}

impl crate::LaunchConfig {
    /// Cold boot only. Restore uses the frozen slots instead.
    pub fn mount_budget(&self) -> usize {
        let fixed = 1
            + self.vm.network_interfaces.len()
            + usize::from(self.vm.machine.aux_disk().is_some())
            + usize::from(
                self.runtime
                    .memory_reclaim
                    .mode
                    .attaches_balloon_on_cold_boot(),
            )
            + usize::from(self.runtime.tools_dir.is_some());
        mount_budget(&self.vm.devices, fixed)
    }
}

fn mount_budget(devices: &Devices, fixed: usize) -> usize {
    let base_devices = fixed
        + 2 * usize::from(devices.display())
        + usize::from(devices.virtio_gpu_2d())
        + usize::from(devices.has(crate::Device::Camera))
        + usize::from(devices.has(crate::Device::Audio));
    // Each VirtIO/xHCI PCI device uses up to 4 MSI-X vectors; 128 vectors cover all 31 Bus-0 slots.
    let max_by_msix = (128usize.saturating_sub(base_devices * 4)) / 4;
    let max_by_pcie = 31usize.saturating_sub(base_devices);
    max_by_msix.min(max_by_pcie)
}

fn is_reserved_tools_path(path: &std::path::Path) -> bool {
    let reserved = std::path::Path::new(NAI_TOOLS_GUEST_MOUNT_PATH);
    path == reserved || path.starts_with(reserved)
}

/// Validate mount specs for uniqueness, valid tags/ids, reserved paths/tags, and PCIe/MSI-X hardware budget.
pub fn validate_mount_specs(
    budget: usize,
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
                if b.tag == NAI_TOOLS_VIRTIOFS_TAG {
                    return Err(format!(
                        "virtio-fs tag {:?} is reserved for host-injected runtime tools",
                        b.tag
                    ));
                }
                if !tags.insert(b.tag.clone()) {
                    return Err(format!("duplicate virtio-fs tag {:?}", b.tag));
                }
                if !b.guest_path.is_absolute() {
                    return Err(format!(
                        "bind mount guest path {} must be absolute",
                        b.guest_path.display()
                    ));
                }
                if is_reserved_tools_path(&b.guest_path) {
                    return Err(format!(
                        "guest mount path {} is reserved for host-injected runtime tools ({NAI_TOOLS_GUEST_MOUNT_PATH})",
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
                    if is_reserved_tools_path(gp) {
                        return Err(format!(
                            "guest mount path {} is reserved for host-injected runtime tools ({NAI_TOOLS_GUEST_MOUNT_PATH})",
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
    if total_slots > budget {
        return Err(format!(
            "requested {total_slots} mount slots ({} mounts + {reserved_fs_slots} reserved), exceeding MSI-X/PCIe budget of {budget}",
            mounts.len()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LaunchConfig;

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

        assert_eq!(max_mount_slots_for_devices(&Devices::desktop(), true), 22);
        assert_eq!(max_mount_slots_for_devices(&Devices::default(), true), 26);
        assert!(validate_mount_specs(22, &[], 22).is_ok());
        assert!(validate_mount_specs(22, &[], 23).is_err());

        // Reserved nai-tools tag and /opt/nai path must be rejected for user mounts
        let bad_tag = parse_mount_flag("type=bind,src=/tmp,dst=/mnt/x,tag=nai-tools").unwrap();
        assert!(validate_mount_specs(22, &[bad_tag], 0).is_err());
        let bad_path = parse_mount_flag("type=bind,src=/tmp,dst=/opt/nai").unwrap();
        assert!(validate_mount_specs(22, &[bad_path], 0).is_err());
        let bad_subpath = parse_mount_flag("type=disk,src=/tmp/a.raw,dst=/opt/nai/bin").unwrap();
        assert!(validate_mount_specs(22, &[bad_subpath], 0).is_err());
    }

    #[test]
    fn backwards_compat_vm_config_deserialization() {
        let json = r#"{
            "vm_id": "vm-1",
            "name": "legacy",
            "machine": {"kind": "vmapple-v1", "firmware_path": "/tmp/fw"},
            "cpus": 4,
            "memory_mib": 4096,
            "root_disk": "/tmp/root.raw",
            "control_sock": "/tmp/c.sock",
            "dial_sock": "/tmp/d.sock"
        }"#;
        let mut cfg: LaunchConfig = serde_json::from_str(json).unwrap();
        let budget = cfg.mount_budget();
        cfg.vm.network_interfaces.clear();
        assert_eq!(cfg.mount_budget(), budget + 1);
        cfg.runtime.tools_dir = Some("/tools".into());
        assert_eq!(cfg.mount_budget(), budget);
        assert!(cfg.vm.storage.mounts().is_empty());
        assert_eq!(cfg.vm.reserved_fs_slots, 0);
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
        let bad_v =
            parse_volume_flag("s3://my-bucket/repos/base.zstd.obd:/Volumes/repo").unwrap_err();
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

    #[test]
    fn two_phase_mount_parser_handles_csv_quotes_presigned_http_and_strict_validation() {
        // 1. Cross-type regression: `rw=true` on `type=disk` and `type=volume` MUST be `Direct`, NOT `Cow`!
        match parse_mount_flag("type=disk,src=/tmp/a.raw,dst=/Volumes/a,rw=true").unwrap() {
            MountSpec::Disk(d) => assert_eq!(d.mode, DiskMountMode::Direct),
            other => panic!("expected Disk, got {other:?}"),
        }
        match parse_mount_flag("type=volume,src=myvol,dst=/Volumes/v,rw=true").unwrap() {
            MountSpec::Disk(d) => assert_eq!(d.mode, DiskMountMode::Direct),
            other => panic!("expected Disk, got {other:?}"),
        }

        // 2. `readonly=false` on `type=image` MUST switch from default ReadOnly -> Cow!
        match parse_mount_flag(
            "type=image,src=https://cdn.internal/repo.zstd.obd?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=deadbeef,dst=/Volumes/repo,readonly=false",
        )
        .unwrap()
        {
            MountSpec::Disk(d) => {
                assert_eq!(d.mode, DiskMountMode::Cow);
                assert!(d
                    .source_path
                    .to_string_lossy()
                    .contains("X-Amz-Signature=deadbeef"));
            }
            other => panic!("expected Disk, got {other:?}"),
        }

        // 3. RFC-4180 CSV double-quoted field containing commas + spaces around commas
        match parse_mount_flag(
            r#"type=image, "src=https://cdn.internal/a,b.zstd.obd?sig=1", dst=/Volumes/quoted, rw=true"#,
        )
        .unwrap()
        {
            MountSpec::Disk(d) => {
                assert_eq!(
                    d.source_path,
                    PathBuf::from("https://cdn.internal/a,b.zstd.obd?sig=1")
                );
                assert_eq!(d.guest_path, Some(PathBuf::from("/Volumes/quoted")));
                assert_eq!(d.mode, DiskMountMode::Cow);
            }
            other => panic!("expected Disk, got {other:?}"),
        }

        // 4. Presigned HTTP Range URL in `--image-mount` preserves `=`, `&`, and `,`
        let presigned =
            "https://bucket.s3.amazonaws.com/a,b.zstd.obd?X-Amz-Algorithm=AWS4&X-Amz-Sig=xyz";
        match parse_image_mount_flag(&format!("/Volumes/http={presigned}"), false).unwrap() {
            MountSpec::Disk(d) => {
                assert_eq!(d.source_path, PathBuf::from(presigned));
                assert_eq!(d.mode, DiskMountMode::Cow);
            }
            other => panic!("expected Disk, got {other:?}"),
        }

        // 5. Same leaf directory name in two `--image-mount`s MUST produce distinct disk IDs!
        let m1 = parse_image_mount_flag("/mnt/a/repo=oci://hub/org/repo-a:v1", false).unwrap();
        let m2 = parse_image_mount_flag("/mnt/b/repo=oci://hub/org/repo-b:v1", false).unwrap();
        validate_mount_specs(22, &[m1, m2], 0).unwrap();

        // 6. Strict negative checks:
        assert!(parse_mount_flag("type=image,src=oci://h/r:1,dst=/data,readonly=typo").is_err());
        assert!(parse_mount_flag("type=image,src=oci://h/r:1,dst=/data,mode=direct").is_err());
        assert!(parse_mount_flag("type=image,src=oci://h/r:1,dst=/data,ro,mode=cow").is_err());
        assert!(parse_mount_flag("type=image,src=,dst=/data").is_err());
        assert!(parse_mount_flag("type=image,src=oci://h/r:1,dst=/data,tag=foo").is_err());
        assert!(parse_mount_flag("type=bind,src=/tmp,dst=/data,fs=apfs").is_err());
        assert!(parse_mount_flag("type=bind,src=/tmp,dst=/data,noowners").is_err());
        assert!(parse_mount_flag("type=volume,src=v1,dst=/data,cache=none").is_err());
        assert!(parse_mount_flag(r#"type=image,"src=unterminated,dst=/data"#).is_err());
        assert!(
            parse_volume_flag("hub.example.com/org/repo:head:/Volumes/repo")
                .unwrap_err()
                .contains("type=image")
        );
    }

    #[test]
    fn disk_mount_owner_options_and_directive_forwarding() {
        // type=image with uid/gid + rw=true -> Cow
        let img_uid = parse_mount_flag(
            "type=image,src=oci://hub/org/repo:v1,dst=/Volumes/repo,rw=true,uid=501,gid=20",
        )
        .unwrap();
        match &img_uid {
            MountSpec::Disk(d) => {
                assert_eq!(d.mode, DiskMountMode::Cow);
                assert_eq!(d.uid, Some(501));
                assert_eq!(d.gid, Some(20));
                assert!(!d.no_owners);
            }
            other => panic!("expected Disk, got {other:?}"),
        }

        // type=image with bare `noowners` + default ReadOnly
        let img_noowners =
            parse_mount_flag("type=image,src=oci://hub/org/repo:v1,dst=/Volumes/ro,noowners")
                .unwrap();
        match &img_noowners {
            MountSpec::Disk(d) => {
                assert_eq!(d.mode, DiskMountMode::ReadOnly);
                assert_eq!(d.uid, None);
                assert_eq!(d.gid, None);
                assert!(d.no_owners);
            }
            other => panic!("expected Disk, got {other:?}"),
        }

        // type=disk with combined noowners=true + uid + gid (allowed, not mutually exclusive)
        let disk_both = parse_mount_flag(
            "type=disk,src=/tmp/a.raw,dst=/Volumes/a,noowners=true,uid=501,gid=20",
        )
        .unwrap();
        match &disk_both {
            MountSpec::Disk(d) => {
                assert_eq!(d.uid, Some(501));
                assert_eq!(d.gid, Some(20));
                assert!(d.no_owners);
            }
            other => panic!("expected Disk, got {other:?}"),
        }

        // type=volume with noowners=false and uid
        let vol = parse_mount_flag("type=volume,src=myvol,dst=/Volumes/v,noowners=false,uid=502")
            .unwrap();
        match &vol {
            MountSpec::Disk(d) => {
                assert_eq!(d.uid, Some(502));
                assert_eq!(d.gid, None);
                assert!(!d.no_owners);
            }
            other => panic!("expected Disk, got {other:?}"),
        }

        // -v with disk/volume forwards uid/gid/noowners
        match parse_volume_flag("myvol:/Volumes/v:uid=501,gid=20,noowners").unwrap() {
            MountSpec::Disk(d) => {
                assert_eq!(d.uid, Some(501));
                assert_eq!(d.gid, Some(20));
                assert!(d.no_owners);
            }
            other => panic!("expected Disk, got {other:?}"),
        }

        // --image-mount / --image-mount-ro stay default (uid=None, gid=None, no_owners=false)
        match parse_image_mount_flag("/Volumes/repo=oci://hub/org/repo:v1", false).unwrap() {
            MountSpec::Disk(d) => {
                assert_eq!(d.mode, DiskMountMode::Cow);
                assert_eq!(d.uid, None);
                assert_eq!(d.gid, None);
                assert!(!d.no_owners);
            }
            other => panic!("expected Disk, got {other:?}"),
        }

        // mounts_to_agent_directives forwards uid/gid/no_owners to VirtioBlk
        let directives = mounts_to_agent_directives(&[img_uid, img_noowners, disk_both]);
        assert_eq!(directives.len(), 3);
        match &directives[0].kind {
            AgentMountKind::VirtioBlk {
                uid,
                gid,
                no_owners,
                ..
            } => {
                assert_eq!(*uid, Some(501));
                assert_eq!(*gid, Some(20));
                assert!(!*no_owners);
            }
            other => panic!("expected VirtioBlk, got {other:?}"),
        }
        match &directives[1].kind {
            AgentMountKind::VirtioBlk {
                uid,
                gid,
                no_owners,
                ..
            } => {
                assert_eq!(*uid, None);
                assert_eq!(*gid, None);
                assert!(*no_owners);
                assert!(directives[1].read_only);
            }
            other => panic!("expected VirtioBlk, got {other:?}"),
        }
        match &directives[2].kind {
            AgentMountKind::VirtioBlk {
                uid,
                gid,
                no_owners,
                ..
            } => {
                assert_eq!(*uid, Some(501));
                assert_eq!(*gid, Some(20));
                assert!(*no_owners);
            }
            other => panic!("expected VirtioBlk, got {other:?}"),
        }

        // Negative validation checks
        assert!(parse_mount_flag("type=image,src=oci://h/r:1,dst=/d,uid=-1").is_err());
        assert!(parse_mount_flag("type=image,src=oci://h/r:1,dst=/d,uid=4294967295").is_err());
        assert!(parse_mount_flag("type=image,src=oci://h/r:1,dst=/d,gid=abc").is_err());
        assert!(parse_mount_flag("type=image,src=oci://h/r:1,dst=/d,noowners=maybe").is_err());
        assert!(parse_mount_flag("type=image,src=oci://h/r:1,dst=/d,unknown=1").is_err());
        assert!(parse_mount_flag("type=bind,src=/tmp,dst=/d,noowners=true").is_err());

        // Serde backwards compatibility for legacy DiskMountSpec & AgentMountKind::VirtioBlk
        let legacy_disk: DiskMountSpec = serde_json::from_str(
            r#"{"id":"d1","source_path":"/tmp/d.raw","guest_path":"/Volumes/d"}"#,
        )
        .unwrap();
        assert_eq!(legacy_disk.uid, None);
        assert_eq!(legacy_disk.gid, None);
        assert!(!legacy_disk.no_owners);

        let legacy_dir: AgentMountDirective = serde_json::from_str(
            r#"{"kind":"virtio-blk","serial":"d1","guest_path":"/Volumes/d"}"#,
        )
        .unwrap();
        match legacy_dir.kind {
            AgentMountKind::VirtioBlk {
                uid,
                gid,
                no_owners,
                ..
            } => {
                assert_eq!(uid, None);
                assert_eq!(gid, None);
                assert!(!no_owners);
            }
            other => panic!("expected VirtioBlk, got {other:?}"),
        }
    }
}
