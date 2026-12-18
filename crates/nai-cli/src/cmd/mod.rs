pub mod disk;
pub mod image;
pub mod net;
pub mod oci;
pub mod vm;

use anyhow::{bail, Context, Result};
use nai_protocol::{parse_mount_flag, parse_volume_flag, MountSpec, PortMapping};

pub fn parse_cli_ports(ports: &[String]) -> Result<Vec<PortMapping>> {
    let mut out = Vec::with_capacity(ports.len());
    for p in ports {
        let mapping = PortMapping::parse_docker_spec(p)
            .map_err(|e| anyhow::anyhow!("invalid -p '{p}': {e}"))?;
        out.push(mapping);
    }
    Ok(out)
}

pub fn parse_cli_mounts(volumes: &[String], mounts: &[String]) -> Result<Vec<MountSpec>> {
    let mut out = Vec::with_capacity(volumes.len() + mounts.len());
    for v in volumes {
        let spec = parse_volume_flag(v).map_err(|e| anyhow::anyhow!("invalid -v '{v}': {e}"))?;
        out.push(spec);
    }
    for m in mounts {
        let spec = parse_mount_flag(m).map_err(|e| anyhow::anyhow!("invalid --mount '{m}': {e}"))?;
        out.push(spec);
    }
    Ok(out)
}

pub fn parse_byte_size(s: &str) -> Result<u64> {
    let s = s.trim();
    if s.is_empty() {
        bail!("empty size");
    }
    let upper = s.to_ascii_uppercase();
    let (num_str, mult): (&str, u64) =
        if let Some(n) = upper.strip_suffix("TB").or_else(|| upper.strip_suffix('T')) {
            (n, 1024u64 * 1024 * 1024 * 1024)
        } else if let Some(n) = upper.strip_suffix("GB").or_else(|| upper.strip_suffix('G')) {
            (n, 1024u64 * 1024 * 1024)
        } else if let Some(n) = upper.strip_suffix("MB").or_else(|| upper.strip_suffix('M')) {
            (n, 1024u64 * 1024)
        } else if let Some(n) = upper.strip_suffix("KB").or_else(|| upper.strip_suffix('K')) {
            (n, 1024u64)
        } else if let Some(n) = upper.strip_suffix('B') {
            (n, 1u64)
        } else {
            (upper.as_str(), 1u64)
        };
    let num: u64 = num_str
        .trim()
        .parse()
        .with_context(|| format!("invalid disk size '{s}'"))?;
    num.checked_mul(mult)
        .with_context(|| format!("disk size overflow for '{s}'"))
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
        assert_eq!(parse_byte_size("1TB").unwrap(), 1024u64 * 1024 * 1024 * 1024);
        assert!(parse_byte_size("abc").is_err());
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
}
