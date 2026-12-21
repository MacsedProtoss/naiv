//! Shared networking, egress policy, and virtual network protocol types for `nai`.
//!
//! Aligns with both Docker networking (`--network`, `--add-host`, named networks) and
//! AgentENV / E2B sandbox security policies (`allowInternetAccess`, `allowOut`, `denyOut`,
//! `allowPublicTraffic`, `PUT /v1/vms/{id}/network`).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const DEFAULT_NETWORK_NAME: &str = "default";
pub const NONE_NETWORK_NAME: &str = "none";
pub const DEFAULT_IPAM_POOL: &str = "10.89.0.0/16";
pub const DEFAULT_SUBNET_PREFIX: u8 = 24;

/// Default host-gateway aliases resolved to `10.0.2.2` when host access is explicitly enabled.
pub const HOST_GATEWAY_KEYWORD: &str = "host-gateway";
pub const HOST_NAI_INTERNAL: &str = "host.nai.internal";
pub const HOST_DOCKER_INTERNAL: &str = "host.docker.internal";

/// HTTP headers used for private Mode A ingress authentication (`allowPublicTraffic: false`).
pub const TRAFFIC_ACCESS_TOKEN_HEADER: &str = "e2b-traffic-access-token";
pub const NAI_TRAFFIC_TOKEN_HEADER: &str = "x-nai-traffic-token";

fn default_true() -> bool {
    true
}

/// Virtual network driver kind (Milestone 1 uses `Nat` and `None`; `Utun` reserved for M3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkDriver {
    #[default]
    Nat,
    None,
    Utun,
}

/// Attachment specification passed when creating, forking, or connecting a VM to a network.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkAttachmentSpec {
    pub network: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<String>,
}

/// Docker `--add-host` style custom DNS override (`hostname:ipv4` or `hostname:host-gateway`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtraHostEntry {
    pub hostname: String,
    pub target: String,
}

impl ExtraHostEntry {
    /// Parse `"host.nai.internal:host-gateway"` or `"db.local:10.89.1.5"`.
    pub fn parse_docker_spec(spec: &str) -> Result<Self, String> {
        let Some((host, target)) = spec.split_once(':') else {
            return Err(format!(
                "invalid --add-host '{spec}' (expected <hostname>:<ipv4|host-gateway>)"
            ));
        };
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let target = target.trim();
        if host.is_empty() {
            return Err(format!("empty hostname in --add-host '{spec}'"));
        }
        if target.is_empty() {
            return Err(format!("empty target in --add-host '{spec}'"));
        }
        if target != HOST_GATEWAY_KEYWORD && target.parse::<std::net::IpAddr>().is_err() {
            return Err(format!(
                "invalid target '{target}' in --add-host '{spec}' (expected IPv4/IPv6 address or 'host-gateway')"
            ));
        }
        Ok(Self {
            hostname: host,
            target: target.to_string(),
        })
    }
}

/// Per-VM network security policy aligned with AgentENV / E2B `SandboxNetworkConfig`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmNetworkPolicy {
    /// Base outbound internet access policy (default `true`).
    /// When `false`, outbound connections not explicitly matched by `allow_out` are denied.
    #[serde(default = "default_true", alias = "allowInternetAccess")]
    pub allow_internet_access: bool,
    /// Outbound allowlist: IPv4 addresses, CIDRs, or domain patterns (`"example.com"`, `"*.github.com"`, `"*"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "allowOut")]
    pub allow_out: Vec<String>,
    /// Outbound denylist: IPv4 addresses or CIDRs only (domains are rejected on validation).
    #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "denyOut")]
    pub deny_out: Vec<String>,
    /// Whether Mode A reverse-proxy ingress is public (`true` by default).
    /// When `false`, requests require `e2b-traffic-access-token` (or `x-nai-traffic-token`).
    #[serde(default = "default_true", alias = "allowPublicTraffic")]
    pub allow_public_traffic: bool,
    /// Allow guest traffic to gateway `10.0.2.2` / `host.nai.internal` forwarded to host `127.0.0.1`
    /// (default `false` to prevent host loopback SSRF).
    #[serde(default, alias = "allowHostAccess")]
    pub allow_host_access: bool,
    /// Optional TCP/UDP port allowlist when `allow_host_access` is `true` (empty means all ports).
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        alias = "allowedHostPorts"
    )]
    pub allowed_host_ports: Vec<u16>,
    /// Custom static DNS entries (`--add-host`). An entry targeting `"host-gateway"` also grants
    /// host gateway access for that hostname.
    #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "extraHosts")]
    pub extra_hosts: Vec<ExtraHostEntry>,
    /// When `true` and `allow_out` contains domain rules, embedded DNS returns `REFUSED` for
    /// external queries that do not match any allowed domain pattern (mitigates DNS tunneling).
    #[serde(default, alias = "strictDnsFiltering")]
    pub strict_dns_filtering: bool,
}

impl Default for VmNetworkPolicy {
    fn default() -> Self {
        Self {
            allow_internet_access: true,
            allow_out: Vec::new(),
            deny_out: Vec::new(),
            allow_public_traffic: true,
            allow_host_access: false,
            allowed_host_ports: Vec::new(),
            extra_hosts: Vec::new(),
            strict_dns_filtering: false,
        }
    }
}

impl VmNetworkPolicy {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Returns `true` if host loopback access via `10.0.2.2` is opted in either directly or via
    /// an `--add-host ...:host-gateway` entry.
    pub fn effective_allow_host_access(&self) -> bool {
        self.allow_host_access
            || self
                .extra_hosts
                .iter()
                .any(|e| e.target == HOST_GATEWAY_KEYWORD)
    }
}

/// Request payload for `PUT /v1/vms/{id}/network` & `PUT /sandboxes/{id}/network`.
///
/// Mirrors AgentENV's `SandboxNetworkUpdateConfig`: omitting `allow_out` / `deny_out` clears the
/// respective lists; omitting `allow_internet_access` restores the default (`true`); omitting
/// `allow_public_traffic` preserves the VM's existing ingress setting.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmNetworkPolicyUpdate {
    #[serde(default, alias = "allowInternetAccess")]
    pub allow_internet_access: Option<bool>,
    #[serde(default, alias = "allowOut")]
    pub allow_out: Option<Vec<String>>,
    #[serde(default, alias = "denyOut")]
    pub deny_out: Option<Vec<String>>,
    #[serde(default, alias = "allowPublicTraffic")]
    pub allow_public_traffic: Option<bool>,
    #[serde(default, alias = "allowHostAccess")]
    pub allow_host_access: Option<bool>,
    #[serde(default, alias = "allowedHostPorts")]
    pub allowed_host_ports: Option<Vec<u16>>,
    #[serde(default, alias = "extraHosts")]
    pub extra_hosts: Option<Vec<ExtraHostEntry>>,
    #[serde(default, alias = "strictDnsFiltering")]
    pub strict_dns_filtering: Option<bool>,
    /// Optional explicit airgapped (`--network none`) toggle (used by `nai build` per-RUN isolation).
    #[serde(default)]
    pub airgapped: Option<bool>,
    /// If `true`, drop existing outbound TCP flows immediately on policy replacement (default `false`).
    #[serde(default)]
    pub terminate_existing: bool,
}

impl VmNetworkPolicyUpdate {
    /// Produce a replaced `VmNetworkPolicy` preserving existing `allow_public_traffic`,
    /// `allow_host_access`, `allowed_host_ports`, `extra_hosts`, and `strict_dns_filtering`
    /// unless explicitly provided, while replacing `allow_out`, `deny_out`, and
    /// `allow_internet_access` with AgentENV replacement semantics.
    pub fn apply_to(&self, current: &VmNetworkPolicy) -> VmNetworkPolicy {
        let extra_hosts = match &self.extra_hosts {
            Some(explicit) => explicit.clone(),
            None if self.allow_host_access == Some(false) => current
                .extra_hosts
                .iter()
                .filter(|e| !e.target.eq_ignore_ascii_case("host-gateway"))
                .cloned()
                .collect(),
            None => current.extra_hosts.clone(),
        };
        VmNetworkPolicy {
            allow_internet_access: self.allow_internet_access.unwrap_or(true),
            allow_out: self.allow_out.clone().unwrap_or_default(),
            deny_out: self.deny_out.clone().unwrap_or_default(),
            allow_public_traffic: self
                .allow_public_traffic
                .unwrap_or(current.allow_public_traffic),
            allow_host_access: self
                .allow_host_access
                .unwrap_or(current.allow_host_access),
            allowed_host_ports: self
                .allowed_host_ports
                .clone()
                .unwrap_or_else(|| current.allowed_host_ports.clone()),
            extra_hosts,
            strict_dns_filtering: self
                .strict_dns_filtering
                .unwrap_or(current.strict_dns_filtering),
        }
    }
}

/// Active membership of a VM inside a managed virtual network (Milestone 2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmNetworkMembership {
    pub network_id: String,
    pub network_name: String,
    pub net_tag: u32,
    pub subnet: String,
    pub self_ip: String,
}

/// Active reachable peer on a shared virtual network (Milestone 2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmPeerRoute {
    pub network_id: String,
    pub net_tag: u32,
    pub peer_vm_id: String,
    pub peer_ip: String,
}

/// Atomic network runtime snapshot pushed from `nai-manager` to `nai-vmm` via `control_sock`
/// (`network_sync`) and also derived from `VmConfig` at VM boot.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmNetworkRoutingSnapshot {
    #[serde(default)]
    pub generation: u64,
    #[serde(default)]
    pub airgapped: bool,
    #[serde(default)]
    pub all_internal: bool,
    #[serde(default)]
    pub always_denied_cidrs: Vec<String>,
    #[serde(default)]
    pub memberships: Vec<VmNetworkMembership>,
    #[serde(default)]
    pub peers: Vec<VmPeerRoute>,
    #[serde(default)]
    pub dns_records: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub policy: VmNetworkPolicy,
}

/// Normalize and validate Milestone 1 `--network` attachments into a single authoritative
/// `(networks, airgapped)` representation:
/// - Rejects unsupported custom network names (only `"default"` and `"none"` are available before
///   Milestone 2).
/// - Rejects combining `"none"` with `"default"`.
/// - Normalizes `"none"` strictly into `*airgapped = true` and strips `"none"` from `networks` so
///   there is never a split dual-source-of-truth between `network_airgapped` and `networks`.
pub fn normalize_and_validate_networks(
    networks: &mut Vec<NetworkAttachmentSpec>,
    airgapped: &mut bool,
) -> Result<(), String> {
    let mut saw_none = false;
    let mut saw_default = false;
    let mut cleaned = Vec::with_capacity(networks.len());

    for spec in networks.drain(..) {
        let name = spec.network.trim();
        if name.is_empty() {
            continue;
        }
        if name.eq_ignore_ascii_case(NONE_NETWORK_NAME) {
            saw_none = true;
            continue;
        }
        if name.eq_ignore_ascii_case(DEFAULT_NETWORK_NAME) {
            if !saw_default {
                saw_default = true;
                cleaned.push(NetworkAttachmentSpec {
                    network: DEFAULT_NETWORK_NAME.to_string(),
                    aliases: spec.aliases,
                    ipv4: spec.ipv4,
                });
            }
            continue;
        }
        return Err(format!(
            "custom network '{name}' is not supported yet (only '{DEFAULT_NETWORK_NAME}' and '{NONE_NETWORK_NAME}' are supported in Milestone 1)"
        ));
    }

    if saw_none && saw_default {
        return Err(format!(
            "network '{NONE_NETWORK_NAME}' cannot be combined with '{DEFAULT_NETWORK_NAME}'"
        ));
    }
    if saw_none {
        *airgapped = true;
        cleaned.clear();
    }
    *networks = cleaned;
    Ok(())
}

/// Live per-VM network telemetry returned by `nai-vmm` `control_sock` RPC `network_stats`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmNetworkStats {
    pub tx_frames: u64,
    pub rx_frames: u64,
    pub tcp_active_inbound: u64,
    pub tcp_active_outbound: u64,
    pub udp_active_flows: u64,
    pub dns_queries: u64,
    pub egress_denied_tcp: u64,
    pub egress_denied_udp: u64,
    pub egress_denied_icmp: u64,
    pub egress_denied_dns: u64,
    pub udp_dropped_queue_full: u64,
    pub udp_dropped_fragment: u64,
    pub udp_icmp_ptb_sent: u64,
    pub negotiated_mtu: u16,
    /// Effective IP MTU actually configured inside the TCP engine (`smoltcp` `Interface::inner.caps`).
    #[serde(default)]
    pub engine_mtu: u16,
    pub csum_offload: bool,
    pub guest_tso4: bool,
    /// Total TCP super-frames emitted by `smoltcp` with `segmentation_offload_size = Some(...)`.
    #[serde(default)]
    pub tso4_super_frames: u64,
    /// Total bytes carried in emitted TSO4 super-frames.
    #[serde(default)]
    pub tso4_tx_bytes: u64,
    /// Total guest TX frames completed via VirtIO partial checksum (`VIRTIO_NET_HDR_F_NEEDS_CSUM`).
    #[serde(default)]
    pub tx_csum_completed: u64,
    /// Total outbound (host->guest) TCP frames emitted by the TCP engine.
    #[serde(default)]
    pub engine_tx_frames: u64,
    /// Total outbound (host->guest) bytes emitted by the TCP engine.
    #[serde(default)]
    pub engine_tx_bytes: u64,
    /// Monotonic policy generation currently applied in the live data plane.
    #[serde(default)]
    pub applied_generation: u64,
}

/// Response body for `GET /v1/vms/{id}/network` and `PUT /v1/vms/{id}/network`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmNetworkInfo {
    pub vm_id: String,
    pub airgapped: bool,
    #[serde(default)]
    pub applied_generation: u64,
    #[serde(default)]
    pub networks: Vec<NetworkAttachmentSpec>,
    pub policy: VmNetworkPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_access_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stats: Option<VmNetworkStats>,
}

/// Node-level network guardrail configuration passed from `nai-manager` CLI/env.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeNetworkConfig {
    #[serde(default = "default_ipam_pool")]
    pub default_pool: String,
    #[serde(default = "default_subnet_prefix")]
    pub subnet_prefix: u8,
    #[serde(default)]
    pub always_denied_cidrs: Vec<String>,
    #[serde(default = "default_proxy_domains")]
    pub proxy_domains: Vec<String>,
}

fn default_ipam_pool() -> String {
    DEFAULT_IPAM_POOL.to_string()
}

fn default_subnet_prefix() -> u8 {
    DEFAULT_SUBNET_PREFIX
}

fn default_proxy_domains() -> Vec<String> {
    vec![
        "localhost".to_string(),
        "127.0.0.1.nip.io".to_string(),
    ]
}

impl Default for NodeNetworkConfig {
    fn default() -> Self {
        Self {
            default_pool: default_ipam_pool(),
            subnet_prefix: default_subnet_prefix(),
            always_denied_cidrs: Vec::new(),
            proxy_domains: default_proxy_domains(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_docker_extra_host_specs() {
        let gw = ExtraHostEntry::parse_docker_spec("host.nai.internal:host-gateway").unwrap();
        assert_eq!(gw.hostname, "host.nai.internal");
        assert_eq!(gw.target, "host-gateway");

        let ip = ExtraHostEntry::parse_docker_spec("DB.Internal.:10.89.1.5").unwrap();
        assert_eq!(ip.hostname, "db.internal");
        assert_eq!(ip.target, "10.89.1.5");

        assert!(ExtraHostEntry::parse_docker_spec("bad-no-colon").is_err());
        assert!(ExtraHostEntry::parse_docker_spec("host:not-an-ip").is_err());
    }

    #[test]
    fn policy_update_follows_aenv_replacement_semantics() {
        let cur = VmNetworkPolicy {
            allow_internet_access: false,
            allow_out: vec!["*.github.com".to_string()],
            deny_out: vec!["0.0.0.0/0".to_string()],
            allow_public_traffic: false,
            allow_host_access: true,
            ..Default::default()
        };
        // Empty update clears allow_out/deny_out and restores allow_internet_access=true,
        // while preserving allow_public_traffic and allow_host_access.
        let upd: VmNetworkPolicyUpdate = serde_json::from_str("{}").unwrap();
        let next = upd.apply_to(&cur);
        assert!(next.allow_internet_access);
        assert!(next.allow_out.is_empty());
        assert!(next.deny_out.is_empty());
        assert!(!next.allow_public_traffic);
        assert!(next.allow_host_access);
    }

    #[test]
    fn policy_accepts_aenv_camel_case_aliases() {
        let raw = r#"{
            "allowInternetAccess": false,
            "allowOut": ["*.example.com", "8.8.8.8/32"],
            "denyOut": ["0.0.0.0/0"],
            "allowPublicTraffic": false
        }"#;
        let pol: VmNetworkPolicy = serde_json::from_str(raw).unwrap();
        assert!(!pol.allow_internet_access);
        assert_eq!(pol.allow_out, vec!["*.example.com", "8.8.8.8/32"]);
        assert_eq!(pol.deny_out, vec!["0.0.0.0/0"]);
        assert!(!pol.allow_public_traffic);
    }

    #[test]
    fn normalizes_none_network_and_rejects_unsupported_custom_networks() {
        let mut nets = vec![NetworkAttachmentSpec {
            network: "none".to_string(),
            aliases: vec![],
            ipv4: None,
        }];
        let mut airgapped = false;
        normalize_and_validate_networks(&mut nets, &mut airgapped).unwrap();
        assert!(airgapped);
        assert!(nets.is_empty());

        let mut combo = vec![
            NetworkAttachmentSpec {
                network: "none".to_string(),
                aliases: vec![],
                ipv4: None,
            },
            NetworkAttachmentSpec {
                network: "default".to_string(),
                aliases: vec![],
                ipv4: None,
            },
        ];
        assert!(normalize_and_validate_networks(&mut combo, &mut false).is_err());

        let mut custom = vec![NetworkAttachmentSpec {
            network: "app-net".to_string(),
            aliases: vec![],
            ipv4: None,
        }];
        assert!(normalize_and_validate_networks(&mut custom, &mut false).is_err());
    }
}
