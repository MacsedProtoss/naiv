//! AgentENV / E2B-compatible per-VM egress policy compiler & evaluator.
//!
//! Evaluation order (aligned with `agentenv/src/sandbox/network/policy.rs` + `nai-network-design.md`):
//! 1. Host control-plane (`dial.sock -> 10.0.2.15:9900`) is handled separately and always allowed.
//! 2. Embedded DNS (`10.0.2.3:53`) is handled separately (respecting `airgapped` / `strict_dns_filtering`).
//! 3. Gateway host-loopback (`10.0.2.2`): allowed ONLY if `allow_host_access` (or `host-gateway`) is enabled
//!    and port matches `allowed_host_ports` (if non-empty).
//! 4. Node-level `always_denied_cidrs` (hardcoded reserved/loopback/metadata/IPAM + node config) — NEVER overridable.
//! 5. `airgapped` (`--network none`) or `all_internal` (`--internal`) -> Deny.
//! 6. Explicit `allow_out` CIDRs -> AllowDirect (checked before domain inspection so CIDR+domain coexistence works).
//! 7. Explicit `allow_out` domain rules on TCP 80/443 -> InspectDomain (fail-closed in `egress_proxy`).
//! 8. Explicit `deny_out` CIDRs -> Deny.
//! 9. Base policy `allow_internet_access` -> AllowDirect if true, Deny if false.

use anyhow::{bail, Context, Result};
use ipnetwork::Ipv4Network;
use nai_protocol::{
    VmNetworkPolicy, VmNetworkRoutingSnapshot, DEFAULT_IPAM_POOL, HOST_DOCKER_INTERNAL,
    HOST_GATEWAY_KEYWORD, HOST_NAI_INTERNAL,
};
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;

pub const GUEST_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
pub const GUEST_GATEWAY_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
pub const GUEST_DNS_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 3);

/// Reserved IPv4 CIDRs that a sandbox's `allow_out` may NEVER override.
const HARDCODED_DENIED_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
    DEFAULT_IPAM_POOL,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenyReason {
    HostAccessDenied,
    AlwaysDeniedCidr,
    Airgapped,
    InternalOnly,
    ExplicitDenyCidr,
    DomainAllowlistFailClosed,
    DefaultDeny,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EgressDecision {
    AllowDirect,
    AllowHostLoopback,
    InspectDomain { port: u16 },
    Deny(DenyReason),
}

#[derive(Clone, Debug)]
pub struct CompiledNetworkPolicy {
    pub generation: u64,
    pub airgapped: bool,
    pub all_internal: bool,
    pub allow_internet_access: bool,
    pub allow_public_traffic: bool,
    pub allow_host_access: bool,
    pub allowed_host_ports: HashSet<u16>,
    pub strict_dns_filtering: bool,
    pub always_denied_cidrs: Vec<Ipv4Network>,
    pub allowed_cidrs: Vec<Ipv4Network>,
    pub allowed_domains: Vec<String>,
    pub denied_cidrs: Vec<Ipv4Network>,
    /// Local DNS overrides (`lowercase hostname -> Vec<Ipv4Addr>`), including `extra_hosts`,
    /// `host.nai.internal` (when host access enabled), and Milestone 2 peer `dns_records`.
    pub local_dns: HashMap<String, Vec<Ipv4Addr>>,
    pub raw_policy: VmNetworkPolicy,
}

impl Default for CompiledNetworkPolicy {
    fn default() -> Self {
        Self::compile(&VmNetworkRoutingSnapshot::default())
            .expect("default network snapshot must compile")
    }
}

impl CompiledNetworkPolicy {
    /// Validate a user-supplied `VmNetworkPolicy` without compiling full routing tables.
    pub fn validate_policy(policy: &VmNetworkPolicy) -> Result<()> {
        let snap = VmNetworkRoutingSnapshot {
            policy: policy.clone(),
            ..Default::default()
        };
        let _ = Self::compile(&snap)?;
        Ok(())
    }

    pub fn compile(snap: &VmNetworkRoutingSnapshot) -> Result<Self> {
        let mut always_denied = Vec::new();
        let mut seen_always = HashSet::new();
        for raw in HARDCODED_DENIED_CIDRS
            .iter()
            .copied()
            .chain(snap.always_denied_cidrs.iter().map(String::as_str))
        {
            let net = parse_ipv4_or_cidr(raw)
                .with_context(|| format!("invalid always_denied_cidrs entry {raw:?}"))?;
            if seen_always.insert(net) {
                always_denied.push(net);
            }
        }

        let mut allowed_cidrs = Vec::new();
        let mut allowed_domains = Vec::new();
        let mut seen_allow_cidr = HashSet::new();
        let mut seen_allow_dom = HashSet::new();

        for entry in &snap.policy.allow_out {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                bail!("allow_out entry must not be empty");
            }
            if let Some(net) = try_parse_ipv4_or_cidr(trimmed)? {
                if seen_allow_cidr.insert(net) {
                    allowed_cidrs.push(net);
                }
            } else {
                let dom = normalize_domain_pattern(trimmed)
                    .with_context(|| format!("invalid allow_out domain pattern {entry:?}"))?;
                if seen_allow_dom.insert(dom.clone()) {
                    allowed_domains.push(dom);
                }
            }
        }

        let mut denied_cidrs = Vec::new();
        let mut seen_deny_cidr = HashSet::new();
        for entry in &snap.policy.deny_out {
            let trimmed = entry.trim();
            let Some(net) = try_parse_ipv4_or_cidr(trimmed)? else {
                bail!("deny_out entry {entry:?} must be an IPv4 address or CIDR block (domains are not supported)");
            };
            if seen_deny_cidr.insert(net) {
                denied_cidrs.push(net);
            }
        }

        let allow_host_access = snap.policy.effective_allow_host_access();
        let allowed_host_ports: HashSet<u16> =
            snap.policy.allowed_host_ports.iter().copied().collect();

        let mut local_dns: HashMap<String, Vec<Ipv4Addr>> = HashMap::new();
        for (name, ips) in &snap.dns_records {
            let key = normalize_lookup_name(name);
            if key.is_empty() {
                continue;
            }
            let parsed: Vec<Ipv4Addr> = ips
                .iter()
                .filter_map(|s| s.parse::<Ipv4Addr>().ok())
                .collect();
            if !parsed.is_empty() {
                local_dns.insert(key, parsed);
            }
        }
        if allow_host_access {
            local_dns
                .entry(HOST_NAI_INTERNAL.to_string())
                .or_insert_with(|| vec![GUEST_GATEWAY_IP]);
            local_dns
                .entry(HOST_DOCKER_INTERNAL.to_string())
                .or_insert_with(|| vec![GUEST_GATEWAY_IP]);
        }
        for entry in &snap.policy.extra_hosts {
            let host = normalize_lookup_name(&entry.hostname);
            if host.is_empty() {
                bail!("empty hostname in extra_hosts");
            }
            let ip = if entry.target == HOST_GATEWAY_KEYWORD {
                GUEST_GATEWAY_IP
            } else {
                entry.target.parse::<Ipv4Addr>().with_context(|| {
                    format!(
                        "invalid extra_hosts IPv4 {:?} for {:?}",
                        entry.target, entry.hostname
                    )
                })?
            };
            local_dns.insert(host, vec![ip]);
        }

        Ok(Self {
            generation: snap.generation,
            airgapped: snap.airgapped,
            all_internal: snap.all_internal,
            allow_internet_access: snap.policy.allow_internet_access,
            allow_public_traffic: snap.policy.allow_public_traffic,
            allow_host_access,
            allowed_host_ports,
            strict_dns_filtering: snap.policy.strict_dns_filtering,
            always_denied_cidrs: always_denied,
            allowed_cidrs,
            allowed_domains,
            denied_cidrs,
            local_dns,
            raw_policy: snap.policy.clone(),
        })
    }

    pub fn has_domain_allow_rules(&self) -> bool {
        !self.allowed_domains.is_empty()
    }

    pub fn is_absolutely_denied(&self, ip: Ipv4Addr) -> bool {
        self.always_denied_cidrs.iter().any(|net| net.contains(ip))
    }

    fn check_host_gateway(&self, dst_port: u16) -> EgressDecision {
        if self.airgapped {
            return EgressDecision::Deny(DenyReason::Airgapped);
        }
        if !self.allow_host_access {
            return EgressDecision::Deny(DenyReason::HostAccessDenied);
        }
        if !self.allowed_host_ports.is_empty() && !self.allowed_host_ports.contains(&dst_port) {
            return EgressDecision::Deny(DenyReason::HostAccessDenied);
        }
        EgressDecision::AllowHostLoopback
    }

    /// Evaluate outbound TCP connection from guest `(dst_ip, dst_port)`.
    pub fn decide_tcp(&self, dst_ip: Ipv4Addr, dst_port: u16) -> EgressDecision {
        if dst_ip == GUEST_GATEWAY_IP {
            return self.check_host_gateway(dst_port);
        }
        if self.is_absolutely_denied(dst_ip) {
            return EgressDecision::Deny(DenyReason::AlwaysDeniedCidr);
        }
        if self.airgapped {
            return EgressDecision::Deny(DenyReason::Airgapped);
        }
        if self.all_internal {
            return EgressDecision::Deny(DenyReason::InternalOnly);
        }
        // Step 6: explicit CIDR allowlist takes precedence over domain inspection & denyOut.
        if self.allowed_cidrs.iter().any(|net| net.contains(dst_ip)) {
            return EgressDecision::AllowDirect;
        }
        // Step 7: transparent HTTP Host / TLS SNI domain inspection on TCP 80 / 443.
        if self.has_domain_allow_rules() && matches!(dst_port, 80 | 443) {
            return EgressDecision::InspectDomain { port: dst_port };
        }
        // Step 8: explicit CIDR denylist.
        if self.denied_cidrs.iter().any(|net| net.contains(dst_ip)) {
            return EgressDecision::Deny(DenyReason::ExplicitDenyCidr);
        }
        // Fail-closed when domain allowlist is present on non-80/443 if deny_out didn't catch it?
        // Aligned with agentenv: explicit denyOut ["0.0.0.0/0"] or allow_internet_access=false blocks other ports.
        if self.allow_internet_access {
            EgressDecision::AllowDirect
        } else {
            EgressDecision::Deny(DenyReason::DefaultDeny)
        }
    }

    /// Evaluate outbound non-DNS UDP datagram from guest `(dst_ip, dst_port)`.
    pub fn decide_udp(&self, dst_ip: Ipv4Addr, dst_port: u16) -> EgressDecision {
        if dst_ip == GUEST_GATEWAY_IP {
            return self.check_host_gateway(dst_port);
        }
        if self.is_absolutely_denied(dst_ip) {
            return EgressDecision::Deny(DenyReason::AlwaysDeniedCidr);
        }
        if self.airgapped {
            return EgressDecision::Deny(DenyReason::Airgapped);
        }
        if self.all_internal {
            return EgressDecision::Deny(DenyReason::InternalOnly);
        }
        if self.allowed_cidrs.iter().any(|net| net.contains(dst_ip)) {
            return EgressDecision::AllowDirect;
        }
        // Under domain allowlists, UDP/443 (QUIC) cannot be safely inspected via TCP SNI:
        // reject so browsers/curl fall back cleanly to TCP/443.
        if self.has_domain_allow_rules() && dst_port == 443 {
            return EgressDecision::Deny(DenyReason::DomainAllowlistFailClosed);
        }
        if self.denied_cidrs.iter().any(|net| net.contains(dst_ip)) {
            return EgressDecision::Deny(DenyReason::ExplicitDenyCidr);
        }
        if self.allow_internet_access {
            EgressDecision::AllowDirect
        } else {
            EgressDecision::Deny(DenyReason::DefaultDeny)
        }
    }

    /// Evaluate outbound external ICMP Echo Request from guest to `dst_ip`.
    pub fn decide_icmp(&self, dst_ip: Ipv4Addr) -> Result<(), DenyReason> {
        if self.is_absolutely_denied(dst_ip) {
            return Err(DenyReason::AlwaysDeniedCidr);
        }
        if self.airgapped {
            return Err(DenyReason::Airgapped);
        }
        if self.all_internal {
            return Err(DenyReason::InternalOnly);
        }
        if self.allowed_cidrs.iter().any(|net| net.contains(dst_ip)) {
            return Ok(());
        }
        if self.denied_cidrs.iter().any(|net| net.contains(dst_ip)) {
            return Err(DenyReason::ExplicitDenyCidr);
        }
        if self.allow_internet_access {
            Ok(())
        } else {
            Err(DenyReason::DefaultDeny)
        }
    }

    /// Validate an extracted HTTP Host or TLS SNI hostname (and optionally a host-resolved IPv4)
    /// against `allowed_domains` and non-overridable `always_denied_cidrs`.
    pub fn is_domain_allowed(&self, hostname: &str, resolved_ip: Option<Ipv4Addr>) -> bool {
        let host = hostname.trim().trim_end_matches('.');
        if host.is_empty() || !is_valid_dns_name(host) {
            return false;
        }
        if !self
            .allowed_domains
            .iter()
            .any(|pattern| domain_matches(host, pattern))
        {
            return false;
        }
        resolved_ip.is_none_or(|ip| !self.is_absolutely_denied(ip))
    }

    /// Whether an external DNS query for `qname` is permitted to reach upstream host resolvers.
    pub fn is_external_dns_allowed(&self, qname: &str) -> bool {
        if self.airgapped || self.all_internal {
            return false;
        }
        if !self.strict_dns_filtering {
            return true;
        }
        if self.has_domain_allow_rules() {
            return self.is_domain_allowed(qname, None);
        }
        self.allow_internet_access
    }

    /// Look up a local static/virtual-network DNS record.
    pub fn lookup_local_dns(&self, qname: &str) -> Option<&[Ipv4Addr]> {
        let key = normalize_lookup_name(qname);
        self.local_dns.get(&key).map(Vec::as_slice)
    }
}

pub fn normalize_lookup_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn parse_ipv4_or_cidr(raw: &str) -> Result<Ipv4Network> {
    let trimmed = raw.trim();
    if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        return Ok(Ipv4Network::new(ip, 32)?);
    }
    trimmed
        .parse::<Ipv4Network>()
        .with_context(|| format!("expected IPv4 address or CIDR, got {raw:?}"))
}

fn try_parse_ipv4_or_cidr(raw: &str) -> Result<Option<Ipv4Network>> {
    if raw.contains('/') {
        let net = raw
            .parse::<Ipv4Network>()
            .with_context(|| format!("invalid IPv4 CIDR {raw:?}"))?;
        return Ok(Some(net));
    }
    if let Ok(ip) = raw.parse::<Ipv4Addr>() {
        return Ok(Some(Ipv4Network::new(ip, 32)?));
    }
    // Reject IPv6 literals clearly rather than treating them as domains.
    if raw.contains(':') {
        bail!("IPv6 address/CIDR {raw:?} is not supported in v1 IPv4 dataplane");
    }
    Ok(None)
}

pub fn normalize_domain_pattern(raw: &str) -> Result<String> {
    let s = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if s.is_empty() {
        bail!("domain pattern is empty");
    }
    if s == "*" {
        return Ok(s);
    }
    if let Some(rest) = s.strip_prefix("*.") {
        if rest.is_empty() || !is_valid_dns_name(rest) || rest.contains('*') {
            bail!("invalid wildcard domain pattern {raw:?}");
        }
        return Ok(format!("*.{rest}"));
    }
    if s.contains('*') || !is_valid_dns_name(&s) {
        bail!("invalid domain name {raw:?}");
    }
    Ok(s)
}

pub fn is_valid_dns_name(domain: &str) -> bool {
    let trimmed = domain.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return false;
    }
    hickory_proto::rr::Name::from_ascii(trimmed).is_ok()
        && trimmed
            .split('.')
            .all(|lbl| !lbl.is_empty() && !lbl.starts_with('-') && !lbl.ends_with('-'))
}

pub fn domain_matches(hostname: &str, pattern: &str) -> bool {
    let hostname = hostname.trim_end_matches('.');
    let pattern = pattern.trim_end_matches('.');
    if pattern == "*" {
        return !hostname.is_empty();
    }
    if pattern.eq_ignore_ascii_case(hostname) {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        let Some(suffix_start) = hostname.len().checked_sub(suffix.len()) else {
            return false;
        };
        let (prefix, host_suffix) = hostname.split_at(suffix_start);
        return !prefix.is_empty()
            && prefix.ends_with('.')
            && host_suffix.eq_ignore_ascii_case(suffix);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use nai_protocol::ExtraHostEntry;

    #[test]
    fn default_denies_host_gateway_and_metadata_and_loopback() {
        let pol = CompiledNetworkPolicy::default();
        assert_eq!(
            pol.decide_tcp(GUEST_GATEWAY_IP, 8080),
            EgressDecision::Deny(DenyReason::HostAccessDenied)
        );
        assert_eq!(
            pol.decide_tcp(Ipv4Addr::new(127, 0, 0, 1), 80),
            EgressDecision::Deny(DenyReason::AlwaysDeniedCidr)
        );
        assert_eq!(
            pol.decide_tcp(Ipv4Addr::new(169, 254, 169, 254), 80),
            EgressDecision::Deny(DenyReason::AlwaysDeniedCidr)
        );
        assert_eq!(
            pol.decide_tcp(Ipv4Addr::new(10, 89, 1, 5), 5432),
            EgressDecision::Deny(DenyReason::AlwaysDeniedCidr)
        );
        assert_eq!(
            pol.decide_tcp(Ipv4Addr::new(1, 1, 1, 1), 443),
            EgressDecision::AllowDirect
        );
    }

    #[test]
    fn allow_out_cannot_override_always_denied_cidrs() {
        let snap = VmNetworkRoutingSnapshot {
            always_denied_cidrs: vec!["192.168.0.0/16".to_string()],
            policy: VmNetworkPolicy {
                allow_internet_access: false,
                allow_out: vec![
                    "127.0.0.1/32".to_string(),
                    "169.254.169.254/32".to_string(),
                    "192.168.1.10/32".to_string(),
                    "1.1.1.1/32".to_string(),
                ],
                ..Default::default()
            },
            ..Default::default()
        };
        let pol = CompiledNetworkPolicy::compile(&snap).unwrap();
        assert_eq!(
            pol.decide_tcp(Ipv4Addr::new(127, 0, 0, 1), 443),
            EgressDecision::Deny(DenyReason::AlwaysDeniedCidr)
        );
        assert_eq!(
            pol.decide_tcp(Ipv4Addr::new(169, 254, 169, 254), 80),
            EgressDecision::Deny(DenyReason::AlwaysDeniedCidr)
        );
        assert_eq!(
            pol.decide_tcp(Ipv4Addr::new(192, 168, 1, 10), 443),
            EgressDecision::Deny(DenyReason::AlwaysDeniedCidr)
        );
        assert_eq!(
            pol.decide_tcp(Ipv4Addr::new(1, 1, 1, 1), 443),
            EgressDecision::AllowDirect
        );
    }

    #[test]
    fn domain_allowlist_and_cidr_coexistence_and_dns_rebinding_guard() {
        let snap = VmNetworkRoutingSnapshot {
            policy: VmNetworkPolicy {
                allow_internet_access: true,
                allow_out: vec!["*.github.com".to_string(), "1.2.3.4/32".to_string()],
                deny_out: vec!["0.0.0.0/0".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };
        let pol = CompiledNetworkPolicy::compile(&snap).unwrap();
        // Direct CIDR allow beats domain inspection (supports non-SNI IP TLS!)
        assert_eq!(
            pol.decide_tcp(Ipv4Addr::new(1, 2, 3, 4), 443),
            EgressDecision::AllowDirect
        );
        // Other TCP 443/80 goes to transparent domain inspection
        assert_eq!(
            pol.decide_tcp(Ipv4Addr::new(140, 82, 121, 6), 443),
            EgressDecision::InspectDomain { port: 443 }
        );
        // Other TCP ports denied by deny_out 0.0.0.0/0
        assert_eq!(
            pol.decide_tcp(Ipv4Addr::new(140, 82, 121, 6), 22),
            EgressDecision::Deny(DenyReason::ExplicitDenyCidr)
        );
        // UDP/443 (QUIC) denied so clients fall back to TCP/443 SNI inspection
        assert_eq!(
            pol.decide_udp(Ipv4Addr::new(140, 82, 121, 6), 443),
            EgressDecision::Deny(DenyReason::DomainAllowlistFailClosed)
        );
        // Domain matching & DNS rebinding protection
        assert!(pol.is_domain_allowed("api.github.com", Some(Ipv4Addr::new(140, 82, 121, 6))));
        assert!(!pol.is_domain_allowed("github.com", Some(Ipv4Addr::new(140, 82, 121, 6))));
        assert!(!pol.is_domain_allowed("evilgithub.com", Some(Ipv4Addr::new(140, 82, 121, 6))));
        // DNS rebinding to metadata / loopback blocked!
        assert!(!pol.is_domain_allowed("api.github.com", Some(Ipv4Addr::new(169, 254, 169, 254))));
        assert!(!pol.is_domain_allowed("api.github.com", Some(Ipv4Addr::new(127, 0, 0, 1))));
    }

    #[test]
    fn explicit_host_gateway_and_port_allowlist() {
        let snap = VmNetworkRoutingSnapshot {
            policy: VmNetworkPolicy {
                extra_hosts: vec![ExtraHostEntry::parse_docker_spec(
                    "host.nai.internal:host-gateway",
                )
                .unwrap()],
                allowed_host_ports: vec![5432],
                ..Default::default()
            },
            ..Default::default()
        };
        let pol = CompiledNetworkPolicy::compile(&snap).unwrap();
        assert_eq!(
            pol.lookup_local_dns("host.nai.internal"),
            Some(&[GUEST_GATEWAY_IP][..])
        );
        assert_eq!(
            pol.decide_tcp(GUEST_GATEWAY_IP, 5432),
            EgressDecision::AllowHostLoopback
        );
        assert_eq!(
            pol.decide_tcp(GUEST_GATEWAY_IP, 22),
            EgressDecision::Deny(DenyReason::HostAccessDenied)
        );
    }

    #[test]
    fn deny_out_rejects_domain_entries() {
        let pol = VmNetworkPolicy {
            deny_out: vec!["example.com".to_string()],
            ..Default::default()
        };
        assert!(CompiledNetworkPolicy::validate_policy(&pol).is_err());
    }
}
