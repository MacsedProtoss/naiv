use anyhow::{bail, Context, Result};
use nai_protocol::{
    parse_image_mount_flag, parse_mount_flag, parse_volume_flag, DiskBackendKind, MachineProfile,
    MountSpec, PortMapping,
};
use std::path::{Path, PathBuf};

pub fn parse_cli_ports(ports: &[String]) -> Result<Vec<PortMapping>> {
    let mut out = Vec::with_capacity(ports.len());
    for p in ports {
        let mapping = PortMapping::parse_docker_spec(p)
            .map_err(|e| anyhow::anyhow!("invalid -p '{p}': {e}"))?;
        out.push(mapping);
    }
    Ok(out)
}

pub fn parse_cli_mounts_all(
    volumes: &[String],
    mounts: &[String],
    image_mounts: &[String],
    image_mounts_ro: &[String],
) -> Result<Vec<MountSpec>> {
    let mut out = Vec::with_capacity(
        volumes.len() + mounts.len() + image_mounts.len() + image_mounts_ro.len(),
    );
    for v in volumes {
        let spec = parse_volume_flag(v).map_err(|e| anyhow::anyhow!("invalid -v '{v}': {e}"))?;
        out.push(spec);
    }
    for m in mounts {
        let spec =
            parse_mount_flag(m).map_err(|e| anyhow::anyhow!("invalid --mount '{m}': {e}"))?;
        out.push(spec);
    }
    for im in image_mounts {
        let spec = parse_image_mount_flag(im, false)
            .map_err(|e| anyhow::anyhow!("invalid --image-mount '{im}': {e}"))?;
        out.push(spec);
    }
    for im in image_mounts_ro {
        let spec = parse_image_mount_flag(im, true)
            .map_err(|e| anyhow::anyhow!("invalid --image-mount-ro '{im}': {e}"))?;
        out.push(spec);
    }
    Ok(out)
}

/// Parse byte sizes like `"10G"`, `"512M"`, `"2048K"`, `"1TB"`, or exact byte count `"4096"`.
pub fn parse_byte_size(s: &str) -> Result<u64> {
    let s = s.trim();
    if s.is_empty() {
        bail!("empty size");
    }
    let upper = s.to_ascii_uppercase();
    let (num_str, mult): (&str, u64) = if let Some(n) = upper
        .strip_suffix("TIB")
        .or_else(|| upper.strip_suffix("TB"))
        .or_else(|| upper.strip_suffix('T'))
    {
        (n, 1024u64 * 1024 * 1024 * 1024)
    } else if let Some(n) = upper
        .strip_suffix("GIB")
        .or_else(|| upper.strip_suffix("GB"))
        .or_else(|| upper.strip_suffix('G'))
    {
        (n, 1024u64 * 1024 * 1024)
    } else if let Some(n) = upper
        .strip_suffix("MIB")
        .or_else(|| upper.strip_suffix("MB"))
        .or_else(|| upper.strip_suffix('M'))
    {
        (n, 1024u64 * 1024)
    } else if let Some(n) = upper
        .strip_suffix("KIB")
        .or_else(|| upper.strip_suffix("KB"))
        .or_else(|| upper.strip_suffix('K'))
    {
        (n, 1024u64)
    } else if let Some(n) = upper.strip_suffix('B') {
        (n, 1u64)
    } else {
        (upper.as_str(), 1u64)
    };
    let num: u64 = num_str
        .trim()
        .parse()
        .with_context(|| format!("invalid byte size '{s}'"))?;
    num.checked_mul(mult)
        .with_context(|| format!("byte size overflow for '{s}'"))
}

/// Parse memory specs into MiB:
/// - `"4G"` / `"4GB"` / `"4GiB"` -> `4096`
/// - `"4096M"` / `"4096MB"` / `"4096MiB"` -> `4096`
/// - Plain integer `"4096"` -> `4096` (MiB, compatible with legacy `--ram-mb`)
pub fn parse_memory_mib(s: &str) -> Result<u64> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        bail!("empty memory size");
    }
    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        let mib: u64 = trimmed
            .parse()
            .with_context(|| format!("invalid memory size '{s}'"))?;
        if mib == 0 {
            bail!("memory size must be > 0");
        }
        return Ok(mib);
    }
    let bytes = parse_byte_size(trimmed)?;
    let mib = bytes / (1024 * 1024);
    if mib == 0 {
        bail!("memory size '{s}' must be at least 1M");
    }
    Ok(mib)
}

/// Parse logical display dimensions `"WxH"` (e.g. `"1280x800"` or `"1920X1080"`).
pub fn parse_display(s: &str) -> Result<(u32, u32)> {
    let lower = s.trim().to_ascii_lowercase();
    let Some((w, h)) = lower.split_once('x') else {
        bail!("invalid --display '{s}' (expected WxH, e.g. 1280x800)");
    };
    let width: u32 = w
        .trim()
        .parse()
        .with_context(|| format!("invalid display width in '{s}'"))?;
    let height: u32 = h
        .trim()
        .parse()
        .with_context(|| format!("invalid display height in '{s}'"))?;
    if width == 0 || height == 0 {
        bail!("display width and height must be > 0 in '{s}'");
    }
    Ok((width, height))
}

pub fn parse_profile(s: &str) -> Result<MachineProfile> {
    match s.trim().to_ascii_lowercase().as_str() {
        "macos-gui" | "gui" => Ok(MachineProfile::MacosGui),
        "macos-headless" | "headless" => Ok(MachineProfile::MacosHeadless),
        other => bail!("unknown --profile '{other}' (expected headless or gui)"),
    }
}

pub fn parse_disk_backend(s: &str) -> Result<DiskBackendKind> {
    match s.trim().to_ascii_lowercase().as_str() {
        "overlaybd" | "obd" => Ok(DiskBackendKind::OverlayBd),
        "raw" | "raw-apfs" => Ok(DiskBackendKind::RawApfs),
        other => bail!("unknown --disk-backend '{other}' (expected overlaybd or raw)"),
    }
}

/// Generate a readable short ID like `nai-a1b2c3d4` or `snap-a1b2c3d4`.
pub fn generate_id(prefix: &str) -> String {
    let id = uuid::Uuid::new_v4().simple().to_string();
    format!("{prefix}-{}", &id[..8])
}

/// Heuristic check for whether a `<TARGET>` looks like a remote OCI reference
/// (contains a registry slash, `@sha256:` digest, or `repo:tag` syntax).
pub fn looks_like_oci_ref(s: &str) -> bool {
    let s = s.trim();
    if s.is_empty() || s.contains(' ') {
        return false;
    }
    s.contains('/') || s.contains('@')
}

pub fn absolutize_path(p: &Path) -> Result<PathBuf> {
    if p.is_absolute() {
        Ok(p.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(p))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_byte_size_supports_units() {
        assert_eq!(parse_byte_size("512").unwrap(), 512);
        assert_eq!(parse_byte_size("10K").unwrap(), 10 * 1024);
        assert_eq!(parse_byte_size("256M").unwrap(), 256 * 1024 * 1024);
        assert_eq!(parse_byte_size("20G").unwrap(), 20 * 1024 * 1024 * 1024);
        assert_eq!(
            parse_byte_size("1TB").unwrap(),
            1024u64 * 1024 * 1024 * 1024
        );
        assert_eq!(parse_byte_size("4GiB").unwrap(), 4 * 1024 * 1024 * 1024);
        assert!(parse_byte_size("abc").is_err());
        assert!(parse_byte_size("").is_err());
    }

    #[test]
    fn parse_memory_mib_handles_units_and_plain_mib() {
        assert_eq!(parse_memory_mib("4096").unwrap(), 4096);
        assert_eq!(parse_memory_mib("4G").unwrap(), 4096);
        assert_eq!(parse_memory_mib("4GB").unwrap(), 4096);
        assert_eq!(parse_memory_mib("4GiB").unwrap(), 4096);
        assert_eq!(parse_memory_mib("2048M").unwrap(), 2048);
        assert_eq!(parse_memory_mib("2048MB").unwrap(), 2048);
        assert!(parse_memory_mib("0").is_err());
        assert!(parse_memory_mib("512K").is_err());
        assert!(parse_memory_mib("nope").is_err());
    }

    #[test]
    fn parse_display_and_profile_work() {
        assert_eq!(parse_display("1280x800").unwrap(), (1280, 800));
        assert_eq!(parse_display("1920X1080").unwrap(), (1920, 1080));
        assert!(parse_display("1280").is_err());
        assert!(parse_display("0x800").is_err());

        assert_eq!(
            parse_profile("headless").unwrap(),
            MachineProfile::MacosHeadless
        );
        assert_eq!(
            parse_profile("macos-headless").unwrap(),
            MachineProfile::MacosHeadless
        );
        assert_eq!(parse_profile("gui").unwrap(), MachineProfile::MacosGui);
        assert_eq!(
            parse_profile("macos-gui").unwrap(),
            MachineProfile::MacosGui
        );
        assert!(parse_profile("linux").is_err());
    }

    #[test]
    fn parse_cli_ports_parses_docker_specs() {
        let ports = parse_cli_ports(&[
            "9222".to_string(),
            "19222:9222".to_string(),
            "0.0.0.0:18080:8080".to_string(),
        ])
        .unwrap();
        assert_eq!(ports.len(), 3);
        assert_eq!(ports[0].host_ip, "127.0.0.1");
        assert_eq!(ports[0].host_port, 0);
        assert_eq!(ports[0].guest_port, 9222);
        assert_eq!(ports[1].host_port, 19222);
        assert_eq!(ports[1].guest_port, 9222);
        assert_eq!(ports[2].host_ip, "0.0.0.0");
        assert_eq!(ports[2].host_port, 18080);
        assert_eq!(ports[2].guest_port, 8080);
        assert!(parse_cli_ports(&["not-a-port".to_string()]).is_err());
    }

    #[test]
    fn looks_like_oci_ref_detects_remote_refs() {
        assert!(looks_like_oci_ref(
            "registry.example.com/nai/naios:26.5-core"
        ));
        assert!(looks_like_oci_ref("ghcr.io/org/img@sha256:abcd"));
        assert!(!looks_like_oci_ref("my-local-snap"));
        assert!(!looks_like_oci_ref("naios:26.5-core"));
    }
}
