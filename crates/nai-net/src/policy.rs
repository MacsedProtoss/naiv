//! AgentENV / E2B-compatible dual-stack (IPv4 + IPv6) per-VM egress policy compiler & evaluator.
//!
//! Evaluation order (aligned with `agentenv/src/sandbox/network/policy.rs` + `nai-network-design.md`):
//! 1. Host control-plane (`dial.sock -> 10.0.2.15:9900`) is handled separately and always allowed.
//! 2. Embedded DNS (`10.0.2.3:53` / `fd00:10:0:2::3:53`) is handled separately.
//! 3. Gateway host-loopback (`10.0.2.2`, `fd00:10:0:2::2`, `fe80::2`): allowed ONLY if
//!    `allow_host_access` (or `host-gateway`) is enabled and port matches `allowed_host_ports`.
//! 4. Node-level `always_denied_cidrs` (hardcoded IPv4+IPv6 reserved/loopback/IPv4-mapped/NAT64/
//!    metadata/IPAM/guest-link + node config) — NEVER overridable.
//! 5. `airgapped` (`--network none`) or `all_internal` (`--internal`) -> Deny.
//! 6. Explicit `allow_out` CIDRs (V4/V6) -> AllowDirect (checked before domain inspection).
//! 7. Explicit `allow_out` domain rules:
//!    - TCP 80/443 -> InspectDomain (fail-closed in `egress_proxy`).
//!    - UDP 443 (QUIC) -> Deny(DomainAllowlistFailClosed) so HTTP/3 falls back to TCP/443 SNI.
//! 8. Explicit `deny_out` CIDRs (with `0.0.0.0/0` dual-stack deny-all guard covering IPv6) -> Deny.
//! 9. Base policy `allow_internet_access` -> AllowDirect if true, Deny if false.

use anyhow::{bail, Context, Result};
use ipnetwork::{IpNetwork, Ipv4Network, Ipv6Network};
use nai_protocol::{
    VmNetworkPolicy, VmNetworkRoutingSnapshot, DEFAULT_IPAM_POOL, HOST_DOCKER_INTERNAL,
    HOST_GATEWAY_KEYWORD, HOST_NAI_INTERNAL,
};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

pub const GUEST_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
pub const GUEST_GATEWAY_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
pub const GUEST_DNS_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 3);

/// Fixed COW-fork-safe guest IPv6 ULA topology (`fd00:10:0:2::/64`).
pub const GUEST_IPV6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0010, 0x0000, 0x0002, 0, 0, 0, 0x0015);
pub const GUEST_GATEWAY_IPV6: Ipv6Addr =
    Ipv6Addr::new(0xfd00, 0x0010, 0x0000, 0x0002, 0, 0, 0, 0x0002);
pub const GUEST_GATEWAY_LL_IPV6: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
pub const GUEST_DNS_IPV6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0010, 0x0000, 0x0002, 0, 0, 0, 0x0003);
pub const GUEST_LINK_IPV6_CIDR: &str = "fd00:10:0:2::/64";

/// Reserved IPv4 & IPv6 CIDRs that a sandbox's `allow_out` may NEVER override.
///
/// Note: General ULA (`fc00::/7`) is intentionally NOT hardcoded here so corporate IPv6-only
/// internal services (such as `fd12::/16`) remain reachable by default, matching RFC 1918 IPv4.
/// Virtual gateway (`fd00:10:0:2::2`) and DNS (`fd00:10:0:2::3:53`) are handled prior to this
/// check, while `fd00:10:0:2::/64` prevents arbitrary guest-link addresses from leaking to host.
const HARDCODED_DENIED_CIDRS: &[&str] = &[
    // IPv4 reserved / loopback / metadata / IPAM
    "0.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
    DEFAULT_IPAM_POOL,
    // IPv6 unspecified / loopback / IPv4-mapped / NAT64 / link-local / multicast / AWS IMDSv2 / guest link
    "::/128",
    "::1/128",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "fe80::/10",
    "ff00::/8",
    "fd00:ec2::254/128",
    GUEST_LINK_IPV6_CIDR,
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
    pub always_denied_cidrs: Vec<IpNetwork>,
    pub allowed_cidrs: Vec<IpNetwork>,
    pub allowed_domains: Vec<String>,
    pub denied_cidrs: Vec<IpNetwork>,
    /// True whenever `deny_out` includes `0.0.0.0/0` (AgentENV deny-all shorthand): applies equally
    /// to IPv6 after explicit `allowed_cidrs` are evaluated, preventing IPv6 allowlist leaks!
    deny_all_v4_guards_v6: bool,
    /// Local static IPv4 DNS overrides (`extra_hosts`, `host.nai.internal`, peer `dns_records`).
    pub local_dns: HashMap<String, Vec<Ipv4Addr>>,
    /// Local static IPv6 DNS overrides (`extra_hosts` with IPv6 targets).
    pub local_dns_v6: HashMap<String, Vec<Ipv6Addr>>,
    pub raw_policy: VmNetworkPolicy,
    rr_counter: Arc<AtomicUsize>,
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
            let net = parse_ip_or_cidr(raw)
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
            if let Some(net) = try_parse_ip_or_cidr(trimmed)? {
                if seen_allow_cidr.insert(net) {
                    allowed_cidrs.push(net);
                }
            } else {
                let dom = normalize_domain_pattern(trimmed)
                    .with_context(|| format!("invalid allow_out entry {trimmed:?}"))?;
                if seen_allow_dom.insert(dom.clone()) {
                    allowed_domains.push(dom);
                }
            }
        }

        let mut denied_cidrs = Vec::new();
        let mut seen_deny_cidr = HashSet::new();
        for entry in &snap.policy.deny_out {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                bail!("deny_out entry must not be empty");
            }
            let net = parse_ip_or_cidr(trimmed).with_context(|| {
                format!("deny_out only supports IP/CIDR entries, got {trimmed:?}")
            })?;
            if seen_deny_cidr.insert(net) {
                denied_cidrs.push(net);
            }
        }

        // Legacy AgentENV deny-all (`0.0.0.0/0`) ALWAYS guards IPv6 at Level 5 as well; explicit
        // IPv6 entries in `allow_out` still win at Level 3 without weakening the rest of IPv6.
        let deny_all_v4_guards_v6 = denied_cidrs.iter().any(|n| match n {
            IpNetwork::V4(v4) => v4.prefix() == 0,
            IpNetwork::V6(_) => false,
        });

        let allow_host_access = snap.policy.effective_allow_host_access();
        let allowed_host_ports: HashSet<u16> =
            snap.policy.allowed_host_ports.iter().copied().collect();

        // Build unified local DNS tables (IPv4 + IPv6): peer records -> host.nai.internal -> extra_hosts
        let mut local_dns: HashMap<String, Vec<Ipv4Addr>> = HashMap::new();
        let mut local_dns_v6: HashMap<String, Vec<Ipv6Addr>> = HashMap::new();
        for (name, ip_strs) in &snap.dns_records {
            let key = normalize_lookup_name(name);
            let mut ips4 = Vec::new();
            let mut ips6 = Vec::new();
            for s in ip_strs {
                if let Ok(ip) = s.parse::<IpAddr>() {
                    match ip {
                        IpAddr::V4(v4) if !ips4.contains(&v4) => ips4.push(v4),
                        IpAddr::V6(v6) if !ips6.contains(&v6) => ips6.push(v6),
                        _ => {}
                    }
                }
            }
            if !ips4.is_empty() {
                local_dns.insert(key.clone(), ips4);
            }
            if !ips6.is_empty() {
                local_dns_v6.insert(key, ips6);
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

        for extra in &snap.policy.extra_hosts {
            let host = normalize_lookup_name(&extra.hostname);
            if !is_valid_dns_name(&host) {
                bail!("invalid extra_hosts hostname {:?}", extra.hostname);
            }
            if extra.target.eq_ignore_ascii_case(HOST_GATEWAY_KEYWORD) {
                local_dns.insert(host, vec![GUEST_GATEWAY_IP]);
            } else {
                let target_ip: IpAddr = extra.target.parse().with_context(|| {
                    format!(
                        "invalid extra_hosts target {:?} (expected IPv4, IPv6, or '{HOST_GATEWAY_KEYWORD}')",
                        extra.target
                    )
                })?;
                match target_ip {
                    IpAddr::V4(v4) => {
                        local_dns.insert(host, vec![v4]);
                    }
                    IpAddr::V6(v6) => {
                        local_dns_v6.insert(host, vec![v6]);
                    }
                }
            }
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
            deny_all_v4_guards_v6,
            local_dns,
            local_dns_v6,
            raw_policy: snap.policy.clone(),
            rr_counter: Arc::new(AtomicUsize::new(0)),
        })
    }

    pub fn next_rr_index(&self, len: usize) -> usize {
        if len <= 1 {
            0
        } else {
            self.rr_counter.fetch_add(1, Ordering::Relaxed) % len
        }
    }

    pub fn has_domain_allow_rules(&self) -> bool {
        !self.allowed_domains.is_empty()
    }

    pub fn is_always_denied(&self, ip: impl Into<IpAddr>) -> bool {
        let ip = ip.into();
        if let IpAddr::V6(v6) = ip {
            if let Some(v4) = v6.to_ipv4_mapped() {
                if self
                    .always_denied_cidrs
                    .iter()
                    .any(|n| n.contains(IpAddr::V4(v4)))
                {
                    return true;
                }
            }
        }
        self.always_denied_cidrs.iter().any(|net| net.contains(ip))
    }

    pub fn is_gateway_ip(ip: IpAddr) -> bool {
        matches!(ip, IpAddr::V4(v4) if v4 == GUEST_GATEWAY_IP)
            || matches!(
                ip,
                IpAddr::V6(v6) if v6 == GUEST_GATEWAY_IPV6 || v6 == GUEST_GATEWAY_LL_IPV6
            )
    }

    pub fn is_dns_ip(ip: IpAddr) -> bool {
        matches!(ip, IpAddr::V4(v4) if v4 == GUEST_DNS_IP)
            || matches!(ip, IpAddr::V6(v6) if v6 == GUEST_DNS_IPV6)
    }

    fn is_explicitly_denied(&self, ip: IpAddr) -> bool {
        if self.denied_cidrs.iter().any(|net| net.contains(ip)) {
            return true;
        }
        ip.is_ipv6() && self.deny_all_v4_guards_v6
    }

    fn check_gateway_access(&self, dst_port: u16) -> EgressDecision {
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

    /// Evaluate an outbound TCP SYN `(dst_ip, dst_port)` from the guest (IPv4 or IPv6).
    pub fn decide_tcp(&self, dst_ip: impl Into<IpAddr>, dst_port: u16) -> EgressDecision {
        let dst_ip = dst_ip.into();
        if Self::is_gateway_ip(dst_ip) {
            return self.check_gateway_access(dst_port);
        }
        if self.is_always_denied(dst_ip) {
            return EgressDecision::Deny(DenyReason::AlwaysDeniedCidr);
        }
        if self.airgapped {
            return EgressDecision::Deny(DenyReason::Airgapped);
        }
        if self.all_internal {
            return EgressDecision::Deny(DenyReason::InternalOnly);
        }
        // Level 3: explicit allow_out CIDRs take precedence over domain inspection
        if self.allowed_cidrs.iter().any(|net| net.contains(dst_ip)) {
            return EgressDecision::AllowDirect;
        }
        // Level 4: domain allowlist on TCP 80/443 (fail-closed in egress_proxy)
        if self.has_domain_allow_rules() && matches!(dst_port, 80 | 443) {
            return EgressDecision::InspectDomain { port: dst_port };
        }
        // Level 5: explicit deny_out CIDRs (with 0.0.0.0/0 dual-stack safety)
        if self.is_explicitly_denied(dst_ip) {
            return EgressDecision::Deny(DenyReason::ExplicitDenyCidr);
        }
        // Level 6: base policy
        if self.allow_internet_access {
            EgressDecision::AllowDirect
        } else {
            EgressDecision::Deny(DenyReason::DefaultDeny)
        }
    }

    /// Evaluate an outbound UDP datagram `(dst_ip, dst_port)` from the guest (IPv4 or IPv6).
    pub fn decide_udp(&self, dst_ip: impl Into<IpAddr>, dst_port: u16) -> EgressDecision {
        let dst_ip = dst_ip.into();
        if Self::is_gateway_ip(dst_ip) {
            return self.check_gateway_access(dst_port);
        }
        if self.is_always_denied(dst_ip) {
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
        if self.is_explicitly_denied(dst_ip) {
            return EgressDecision::Deny(DenyReason::ExplicitDenyCidr);
        }
        if self.allow_internet_access {
            EgressDecision::AllowDirect
        } else {
            EgressDecision::Deny(DenyReason::DefaultDeny)
        }
    }

    /// Evaluate an outbound ICMPv4 or ICMPv6 Echo Request to an external destination.
    pub fn decide_icmp(&self, dst_ip: impl Into<IpAddr>) -> std::result::Result<(), DenyReason> {
        let dst_ip = dst_ip.into();
        if self.is_always_denied(dst_ip) {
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
        if self.is_explicitly_denied(dst_ip) {
            return Err(DenyReason::ExplicitDenyCidr);
        }
        if self.allow_internet_access {
            Ok(())
        } else {
            Err(DenyReason::DefaultDeny)
        }
    }

    /// Validate an extracted HTTP `Host` or TLS `SNI` hostname (plus optional host-resolved target IP
    /// for anti-DNS-rebinding) against `allowed_domains` and `always_denied_cidrs`.
    pub fn is_domain_allowed(&self, hostname: &str, resolved_ip: Option<IpAddr>) -> bool {
        if self.airgapped || self.all_internal {
            return false;
        }
        let host = normalize_lookup_name(hostname);
        if !is_valid_dns_name(&host) {
            return false;
        }
        if let Some(ip) = resolved_ip {
            if self.is_always_denied(ip) || Self::is_gateway_ip(ip) {
                return false;
            }
        }
        self.allowed_domains
            .iter()
            .any(|pat| domain_matches_pattern(&host, pat))
    }

    /// Check whether an external DNS query for `qname` should be forwarded upstream (or REFUSED).
    pub fn is_external_dns_allowed(&self, qname: &str) -> bool {
        if self.airgapped || self.all_internal {
            return false;
        }
        if !self.strict_dns_filtering {
            return true;
        }
        if self.has_domain_allow_rules() {
            let host = normalize_lookup_name(qname);
            return self
                .allowed_domains
                .iter()
                .any(|pat| domain_matches_pattern(&host, pat));
        }
        self.allow_internet_access && self.denied_cidrs.is_empty()
    }

    pub fn lookup_local_dns(&self, qname: &str) -> Option<&[Ipv4Addr]> {
        let key = normalize_lookup_name(qname);
        self.local_dns.get(&key).map(Vec::as_slice)
    }

    pub fn lookup_local_dns_v6(&self, qname: &str) -> Option<&[Ipv6Addr]> {
        let key = normalize_lookup_name(qname);
        self.local_dns_v6.get(&key).map(Vec::as_slice)
    }

    pub fn has_local_dns_entry(&self, qname: &str) -> bool {
        let key = normalize_lookup_name(qname);
        self.local_dns.contains_key(&key) || self.local_dns_v6.contains_key(&key)
    }
}

pub fn normalize_lookup_name(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub fn domain_matches_pattern(hostname: &str, pattern: &str) -> bool {
    if pattern == "*" {
        return !hostname.is_empty();
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        hostname.len() > suffix.len() + 1
            && hostname.ends_with(suffix)
            && hostname.as_bytes()[hostname.len() - suffix.len() - 1] == b'.'
    } else {
        hostname == pattern
    }
}

fn parse_ip_or_cidr(raw: &str) -> Result<IpNetwork> {
    if let Ok(ip) = raw.parse::<Ipv4Addr>() {
        return Ok(IpNetwork::V4(Ipv4Network::new(ip, 32)?));
    }
    if let Ok(ip) = raw.parse::<Ipv6Addr>() {
        return Ok(IpNetwork::V6(Ipv6Network::new(ip, 128)?));
    }
    raw.parse::<IpNetwork>()
        .with_context(|| format!("invalid IP or CIDR: {raw:?}"))
}

fn try_parse_ip_or_cidr(raw: &str) -> Result<Option<IpNetwork>> {
    if raw.contains('/') {
        let net = raw
            .parse::<IpNetwork>()
            .with_context(|| format!("invalid CIDR {raw:?}"))?;
        return Ok(Some(net));
    }
    if let Ok(ip) = raw.parse::<Ipv4Addr>() {
        return Ok(Some(IpNetwork::V4(Ipv4Network::new(ip, 32)?)));
    }
    if let Ok(ip) = raw.parse::<Ipv6Addr>() {
        return Ok(Some(IpNetwork::V6(Ipv6Network::new(ip, 128)?)));
    }
    Ok(None)
}

fn normalize_domain_pattern(raw: &str) -> Result<String> {
    let lower = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if lower == "*" {
        return Ok(lower);
    }
    if lower.is_empty() || lower.contains(':') || lower.contains('/') || lower.contains(' ') {
        bail!("invalid domain pattern {raw:?}");
    }
    if let Some(rest) = lower.strip_prefix("*.") {
        if rest.is_empty() || rest.contains('*') || !is_valid_dns_name(rest) {
            bail!(
                "invalid wildcard domain pattern {raw:?} (only leading '*.' prefix is supported)"
            );
        }
        return Ok(format!("*.{rest}"));
    }
    if lower.contains('*') || !is_valid_dns_name(&lower) {
        bail!("invalid domain pattern {raw:?}");
    }
    Ok(lower)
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

#[cfg(test)]
mod tests {
    use super::*;
    use nai_protocol::ExtraHostEntry;

    fn compile(policy: VmNetworkPolicy, always_denied: Vec<&str>) -> CompiledNetworkPolicy {
        let snap = VmNetworkRoutingSnapshot {
            always_denied_cidrs: always_denied.into_iter().map(String::from).collect(),
            policy,
            ..Default::default()
        };
        CompiledNetworkPolicy::compile(&snap).unwrap()
    }

    #[test]
    fn default_denies_host_gateway_and_metadata_and_loopback_v4_and_v6() {
        let pol = compile(VmNetworkPolicy::default(), vec![]);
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
            pol.decide_tcp(Ipv4Addr::new(1, 1, 1, 1), 443),
            EgressDecision::AllowDirect
        );

        assert_eq!(
            pol.decide_tcp(GUEST_GATEWAY_IPV6, 8080),
            EgressDecision::Deny(DenyReason::HostAccessDenied)
        );
        assert_eq!(
            pol.decide_tcp(Ipv6Addr::LOCALHOST, 80),
            EgressDecision::Deny(DenyReason::AlwaysDeniedCidr)
        );
        assert_eq!(
            pol.decide_tcp("::ffff:127.0.0.1".parse::<Ipv6Addr>().unwrap(), 80),
            EgressDecision::Deny(DenyReason::AlwaysDeniedCidr)
        );
        assert_eq!(
            pol.decide_tcp("fd00:ec2::254".parse::<Ipv6Addr>().unwrap(), 80),
            EgressDecision::Deny(DenyReason::AlwaysDeniedCidr)
        );
        // Arbitrary guest-link ULA address must be denied (cannot leak to host)
        assert_eq!(
            pol.decide_tcp("fd00:10:0:2::99".parse::<Ipv6Addr>().unwrap(), 80),
            EgressDecision::Deny(DenyReason::AlwaysDeniedCidr)
        );
        // Corporate IPv6-only ULA (pypi.example.com) -> ALLOWED by default
        assert_eq!(
            pol.decide_tcp("fd12:3456:789a::42".parse::<Ipv6Addr>().unwrap(), 443),
            EgressDecision::AllowDirect
        );
    }

    #[test]
    fn legacy_deny_all_with_single_ipv6_allow_cidr_still_denies_other_ipv6() {
        let allowed_v6: Ipv6Addr = "fd12:3456:789a::42".parse().unwrap();
        let other_v6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let pol = compile(
            VmNetworkPolicy {
                allow_internet_access: true,
                allow_out: vec![format!("{allowed_v6}/128")],
                deny_out: vec!["0.0.0.0/0".to_string()],
                ..Default::default()
            },
            vec![],
        );
        assert_eq!(pol.decide_tcp(allowed_v6, 443), EgressDecision::AllowDirect);
        assert_eq!(pol.decide_udp(allowed_v6, 443), EgressDecision::AllowDirect);
        assert!(pol.decide_icmp(allowed_v6).is_ok());

        // Unlisted IPv6 MUST remain denied across TCP, UDP, and ICMPv6!
        assert_eq!(
            pol.decide_tcp(other_v6, 443),
            EgressDecision::Deny(DenyReason::ExplicitDenyCidr)
        );
        assert_eq!(
            pol.decide_udp(other_v6, 443),
            EgressDecision::Deny(DenyReason::ExplicitDenyCidr)
        );
        assert_eq!(pol.decide_icmp(other_v6), Err(DenyReason::ExplicitDenyCidr));
    }

    #[test]
    fn domain_allowlist_blocks_quic_udp_443_supports_star_and_strict_dns() {
        let pol = compile(
            VmNetworkPolicy {
                allow_internet_access: true,
                allow_out: vec!["*.github.com".to_string(), "8.8.8.8/32".to_string()],
                deny_out: vec![],
                strict_dns_filtering: true,
                ..Default::default()
            },
            vec![],
        );
        assert_eq!(
            pol.decide_tcp(Ipv4Addr::new(8, 8, 8, 8), 443),
            EgressDecision::AllowDirect
        );
        assert_eq!(
            pol.decide_tcp(Ipv4Addr::new(140, 82, 121, 4), 443),
            EgressDecision::InspectDomain { port: 443 }
        );
        // QUIC UDP/443 MUST be blocked under domain allowlist even when deny_out is empty!
        assert_eq!(
            pol.decide_udp(Ipv4Addr::new(140, 82, 121, 4), 443),
            EgressDecision::Deny(DenyReason::DomainAllowlistFailClosed)
        );
        assert_eq!(
            pol.decide_udp("2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap(), 443),
            EgressDecision::Deny(DenyReason::DomainAllowlistFailClosed)
        );
        // strict_dns_filtering enforces allowed_domains even when deny_out is empty!
        assert!(pol.is_external_dns_allowed("api.github.com"));
        assert!(!pol.is_external_dns_allowed("evil.example.com"));

        // Match-all "*" domain wildcard remains supported
        let star = compile(
            VmNetworkPolicy {
                allow_internet_access: false,
                allow_out: vec!["*".to_string()],
                ..Default::default()
            },
            vec![],
        );
        assert!(star.is_domain_allowed(
            "anything.example.org",
            Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))
        ));
        assert!(!star.is_domain_allowed(
            "anything.example.org",
            Some(IpAddr::V6(Ipv6Addr::LOCALHOST))
        ));
    }

    #[test]
    fn allow_out_cannot_override_always_denied_cidrs_v4_or_v6() {
        let pol = compile(
            VmNetworkPolicy {
                allow_internet_access: false,
                allow_out: vec![
                    "169.254.169.254/32".to_string(),
                    "::1/128".to_string(),
                    "::ffff:127.0.0.1/128".to_string(),
                    "10.0.0.0/8".to_string(),
                    "1.1.1.1/32".to_string(),
                    "fd12:3456::/32".to_string(),
                ],
                ..Default::default()
            },
            vec!["10.0.0.0/8"],
        );
        assert_eq!(
            pol.decide_tcp(Ipv4Addr::new(169, 254, 169, 254), 80),
            EgressDecision::Deny(DenyReason::AlwaysDeniedCidr)
        );
        assert_eq!(
            pol.decide_tcp(Ipv6Addr::LOCALHOST, 80),
            EgressDecision::Deny(DenyReason::AlwaysDeniedCidr)
        );
        assert_eq!(
            pol.decide_tcp("::ffff:127.0.0.1".parse::<Ipv6Addr>().unwrap(), 80),
            EgressDecision::Deny(DenyReason::AlwaysDeniedCidr)
        );
        assert_eq!(
            pol.decide_tcp(Ipv4Addr::new(10, 1, 2, 3), 443),
            EgressDecision::Deny(DenyReason::AlwaysDeniedCidr)
        );
        assert_eq!(
            pol.decide_tcp(Ipv4Addr::new(1, 1, 1, 1), 443),
            EgressDecision::AllowDirect
        );
        assert_eq!(
            pol.decide_tcp("fd12:3456:789a::42".parse::<Ipv6Addr>().unwrap(), 443),
            EgressDecision::AllowDirect
        );
    }

    #[test]
    fn explicit_host_gateway_and_ipv6_extra_hosts() {
        let pol = compile(
            VmNetworkPolicy {
                extra_hosts: vec![
                    ExtraHostEntry::parse_docker_spec("host.nai.internal:host-gateway").unwrap(),
                    ExtraHostEntry::parse_docker_spec("internal6.local:fd12:3456::1").unwrap(),
                ],
                allowed_host_ports: vec![8080],
                ..Default::default()
            },
            vec![],
        );
        assert_eq!(
            pol.decide_tcp(GUEST_GATEWAY_IP, 8080),
            EgressDecision::AllowHostLoopback
        );
        assert_eq!(
            pol.decide_tcp(GUEST_GATEWAY_IPV6, 8080),
            EgressDecision::AllowHostLoopback
        );
        assert_eq!(
            pol.decide_tcp(GUEST_GATEWAY_IPV6, 22),
            EgressDecision::Deny(DenyReason::HostAccessDenied)
        );
        assert_eq!(
            pol.lookup_local_dns_v6("internal6.local"),
            Some(&["fd12:3456::1".parse::<Ipv6Addr>().unwrap()][..])
        );
    }

    #[test]
    fn deny_out_rejects_domain_entries() {
        let res = CompiledNetworkPolicy::validate_policy(&VmNetworkPolicy {
            deny_out: vec!["evil.com".to_string()],
            ..Default::default()
        });
        assert!(res.is_err());
    }
}
