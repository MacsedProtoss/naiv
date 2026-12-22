//! Embedded UDP + TCP DNS responder at `10.0.2.3:53` & `fd00:10:0:2::3:53`, 100% unified on
//! `hickory-proto` & `hickory-resolver`.
//!
//! Resolution order:
//! 1. Local `dns_records` (peer names/aliases, round-robin A/AAAA), `extra_hosts` (IPv4 & IPv6),
//!    and `host.nai.internal` / `host.docker.internal` (when `allow_host_access` is enabled):
//!    - Returns matching `A` or `AAAA` records (TTL 5s), or `NOERROR` + NODATA for unpopulated family
//! 2. External queries:
//!    - `airgapped` / `all_internal` / rejected by `strict_dns_filtering` -> `REFUSED`
//!    - `AAAA` when host has no IPv6 (`!ipv6_enabled`) -> `NOERROR` + NODATA (prevents Happy Eyeballs stalls)
//!    - ALL other QTYPEs (`A`, `AAAA` when IPv6 enabled, `TXT`, `MX`, `SRV`, `CNAME`, `PTR`, ...) ->
//!      resolved uniformly via `hickory_resolver::TokioResolver::lookup(name, qtype)`.

use crate::egress_proxy::{host_has_ipv6, host_resolver};
use crate::policy::{normalize_lookup_name, CompiledNetworkPolicy};
use hickory_proto::op::{Edns, Message, MessageType, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, Record, RecordType};
use std::time::Duration;

/// Result of handling a single raw DNS wire query.
pub struct DnsReply {
    pub wire: Vec<u8>,
    pub denied: bool,
    /// Client's advertised UDP payload limit per RFC 1035 / RFC 6891 (`512` without EDNS0, or
    /// `edns.max_payload().max(512)` when EDNS0 OPT is present).
    pub client_udp_limit: usize,
}

/// Process a raw DNS query message using live `host_has_ipv6()` detection.
pub async fn handle_dns_query(
    query_bytes: &[u8],
    policy: &CompiledNetworkPolicy,
) -> Option<DnsReply> {
    handle_dns_query_with_ipv6(query_bytes, policy, host_has_ipv6()).await
}

/// Process a raw DNS query message with explicit `ipv6_enabled` flag (also used for deterministic tests).
pub async fn handle_dns_query_with_ipv6(
    query_bytes: &[u8],
    policy: &CompiledNetworkPolicy,
    ipv6_enabled: bool,
) -> Option<DnsReply> {
    let req = Message::from_vec(query_bytes).ok()?;
    let client_udp_limit = (req.max_payload() as usize).max(512);
    let mut resp = Message::response(req.id, req.op_code);
    resp.metadata.message_type = MessageType::Response;
    resp.metadata.recursion_desired = req.recursion_desired;
    resp.metadata.recursion_available = true;
    // RFC 6891 §6.1.1: echo an OPT pseudo-RR on responses to EDNS0 queries.
    if req.edns.is_some() {
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        resp.set_edns(edns);
    }

    let Some(query) = req.queries.first().cloned() else {
        resp.metadata.response_code = ResponseCode::FormErr;
        return resp.to_vec().ok().map(|wire| DnsReply {
            wire,
            denied: false,
            client_udp_limit,
        });
    };
    resp.add_query(query.clone());

    let qname_raw = query.name().to_utf8();
    let qname = normalize_lookup_name(&qname_raw);
    let qtype = query.query_type();

    // 1. Local static / virtual-network DNS records (always checked first, even under internal mode).
    if policy.has_local_dns_entry(&qname) {
        resp.metadata.authoritative = true;
        resp.metadata.response_code = ResponseCode::NoError;
        if qtype == RecordType::A || qtype == RecordType::ANY {
            if let Some(ips) = policy.lookup_local_dns(&qname) {
                let rot = policy.next_rr_index(ips.len());
                for i in 0..ips.len() {
                    let ip = ips[(rot + i) % ips.len()];
                    resp.add_answer(Record::from_rdata(query.name().clone(), 5, RData::A(A(ip))));
                }
            }
        }
        if ipv6_enabled && (qtype == RecordType::AAAA || qtype == RecordType::ANY) {
            if let Some(ips6) = policy.lookup_local_dns_v6(&qname) {
                let rot = policy.next_rr_index(ips6.len());
                for i in 0..ips6.len() {
                    let ip6 = ips6[(rot + i) % ips6.len()];
                    resp.add_answer(Record::from_rdata(
                        query.name().clone(),
                        5,
                        RData::AAAA(AAAA(ip6)),
                    ));
                }
            }
        }
        return resp.to_vec().ok().map(|wire| DnsReply {
            wire,
            denied: false,
            client_udp_limit,
        });
    }

    // 2. Policy check for external DNS queries.
    if !policy.is_external_dns_allowed(&qname) {
        resp.metadata.response_code = ResponseCode::Refused;
        return resp.to_vec().ok().map(|wire| DnsReply {
            wire,
            denied: true,
            client_udp_limit,
        });
    }

    // 3. External AAAA when host IPv6 is disabled -> instant NOERROR + NODATA (zero network I/O).
    if qtype == RecordType::AAAA && !ipv6_enabled {
        resp.metadata.response_code = ResponseCode::NoError;
        return resp.to_vec().ok().map(|wire| DnsReply {
            wire,
            denied: false,
            client_udp_limit,
        });
    }

    // 4. Unified Hickory lookup for ALL external record types (A, AAAA, TXT, MX, SRV, CNAME, PTR, ...).
    let resolver = host_resolver();
    match tokio::time::timeout(
        Duration::from_secs(5),
        resolver.lookup(query.name().clone(), qtype),
    )
    .await
    {
        Ok(Ok(lookup)) => {
            resp.metadata.response_code = ResponseCode::NoError;
            for rec in lookup.answers() {
                if !ipv6_enabled && rec.record_type() == RecordType::AAAA {
                    continue;
                }
                resp.add_answer(rec.clone());
            }
        }
        Ok(Err(err)) => {
            if err.is_nx_domain() {
                resp.metadata.response_code = ResponseCode::NXDomain;
            } else if err.is_no_records_found() {
                resp.metadata.response_code = ResponseCode::NoError;
            } else {
                resp.metadata.response_code = ResponseCode::ServFail;
            }
        }
        Err(_) => {
            resp.metadata.response_code = ResponseCode::ServFail;
        }
    }

    resp.to_vec().ok().map(|wire| DnsReply {
        wire,
        denied: false,
        client_udp_limit,
    })
}

/// Truncate an oversized DNS UDP wire reply per RFC 1035 / RFC 6891 (`TC = 1`, answers cleared)
/// respecting `min(client_udp_limit, mtu_payload_limit)` so clients cleanly retry over TCP-53.
pub fn truncate_dns_wire_if_needed(
    wire: Vec<u8>,
    client_udp_limit: usize,
    mtu_payload_limit: usize,
) -> Vec<u8> {
    let limit = client_udp_limit.max(512).min(mtu_payload_limit);
    if wire.len() <= limit {
        return wire;
    }
    if let Ok(mut msg) = Message::from_vec(&wire) {
        msg.metadata.truncation = true;
        msg.answers.clear();
        msg.authorities.clear();
        msg.additionals.clear();
        if let Ok(truncated) = msg.to_vec() {
            if truncated.len() <= limit {
                return truncated;
            }
        }
    }
    wire[..wire.len().min(limit)].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::Query;
    use hickory_proto::rr::Name;
    use nai_protocol::{ExtraHostEntry, VmNetworkPolicy, VmNetworkRoutingSnapshot};
    use std::collections::BTreeMap;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn make_query(name: &str, rtype: RecordType) -> Vec<u8> {
        let mut msg = Message::query();
        msg.metadata.id = 0x1234;
        msg.metadata.recursion_desired = true;
        msg.add_query(Query::query(Name::from_ascii(name).unwrap(), rtype));
        msg.to_vec().unwrap()
    }

    #[tokio::test]
    async fn local_dns_answers_v4_round_robin_v6_extra_hosts_and_nodata() {
        let mut dns_records = BTreeMap::new();
        dns_records.insert(
            "api".to_string(),
            vec!["10.89.1.2".to_string(), "10.89.1.3".to_string()],
        );
        let snap = VmNetworkRoutingSnapshot {
            dns_records,
            policy: VmNetworkPolicy {
                extra_hosts: vec![
                    ExtraHostEntry::parse_docker_spec("host.nai.internal:host-gateway").unwrap(),
                    ExtraHostEntry::parse_docker_spec("myv6.internal:fd12:3456::42").unwrap(),
                ],
                ..Default::default()
            },
            ..Default::default()
        };
        let pol = CompiledNetworkPolicy::compile(&snap).unwrap();

        let q_a = make_query("host.nai.internal.", RecordType::A);
        let rep_a = handle_dns_query_with_ipv6(&q_a, &pol, true).await.unwrap();
        assert!(!rep_a.denied);
        let parsed = Message::from_vec(&rep_a.wire).unwrap();
        assert_eq!(parsed.response_code, ResponseCode::NoError);
        assert_eq!(parsed.answers.len(), 1);
        assert_eq!(
            parsed.answers[0].data,
            RData::A(A(Ipv4Addr::new(10, 0, 2, 2)))
        );

        // Local IPv6 extra_host returns AAAA when ipv6_enabled == true, NODATA when false
        let q_v6 = make_query("myv6.internal.", RecordType::AAAA);
        let rep_v6 = handle_dns_query_with_ipv6(&q_v6, &pol, true).await.unwrap();
        let parsed_v6 = Message::from_vec(&rep_v6.wire).unwrap();
        assert_eq!(parsed_v6.response_code, ResponseCode::NoError);
        assert_eq!(
            parsed_v6.answers[0].data,
            RData::AAAA(AAAA("fd12:3456::42".parse::<Ipv6Addr>().unwrap()))
        );
        let rep_v6_off = handle_dns_query_with_ipv6(&q_v6, &pol, false)
            .await
            .unwrap();
        let parsed_v6_off = Message::from_vec(&rep_v6_off.wire).unwrap();
        assert_eq!(parsed_v6_off.response_code, ResponseCode::NoError);
        assert!(parsed_v6_off.answers.is_empty());

        let q_api = make_query("api.", RecordType::A);
        let r1 = Message::from_vec(
            &handle_dns_query_with_ipv6(&q_api, &pol, true)
                .await
                .unwrap()
                .wire,
        )
        .unwrap();
        let r2 = Message::from_vec(
            &handle_dns_query_with_ipv6(&q_api, &pol, true)
                .await
                .unwrap()
                .wire,
        )
        .unwrap();
        assert_eq!(r1.answers.len(), 2);
        assert_ne!(r1.answers[0].data, r2.answers[0].data);
    }

    #[tokio::test]
    async fn airgapped_strict_dns_and_deterministic_ipv4_only_aaaa_nodata() {
        let snap = VmNetworkRoutingSnapshot {
            airgapped: true,
            ..Default::default()
        };
        let pol = CompiledNetworkPolicy::compile(&snap).unwrap();
        for rtype in [
            RecordType::A,
            RecordType::AAAA,
            RecordType::TXT,
            RecordType::SRV,
        ] {
            let q = make_query("example.com.", rtype);
            let rep = handle_dns_query_with_ipv6(&q, &pol, true).await.unwrap();
            assert!(rep.denied);
            assert_eq!(
                Message::from_vec(&rep.wire).unwrap().response_code,
                ResponseCode::Refused
            );
        }

        // Deterministic offline test: when ipv6_enabled == false, external AAAA ALWAYS returns
        // instant NOERROR + NODATA with zero network I/O!
        let default_pol = CompiledNetworkPolicy::default();
        let q6 = make_query("example.com.", RecordType::AAAA);
        let rep6 = handle_dns_query_with_ipv6(&q6, &default_pol, false)
            .await
            .unwrap();
        assert!(!rep6.denied);
        let parsed6 = Message::from_vec(&rep6.wire).unwrap();
        assert_eq!(parsed6.response_code, ResponseCode::NoError);
        assert!(parsed6.answers.is_empty());

        let strict_snap = VmNetworkRoutingSnapshot {
            policy: VmNetworkPolicy {
                allow_out: vec!["*.github.com".to_string()],
                deny_out: vec!["0.0.0.0/0".to_string()],
                strict_dns_filtering: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let strict_pol = CompiledNetworkPolicy::compile(&strict_snap).unwrap();
        let q_txt = make_query("evil.example.com.", RecordType::TXT);
        let rep2 = handle_dns_query_with_ipv6(&q_txt, &strict_pol, true)
            .await
            .unwrap();
        assert!(rep2.denied);
        assert_eq!(
            Message::from_vec(&rep2.wire).unwrap().response_code,
            ResponseCode::Refused
        );
    }

    #[tokio::test]
    async fn udp_dns_truncation_enforces_512b_without_edns_and_respects_edns_payload_size() {
        use hickory_proto::op::Edns;
        let mut dns_records = BTreeMap::new();
        let ips: Vec<String> = (1..=24).map(|i| format!("fd12:3456::{i:x}")).collect();
        dns_records.insert("many6.internal".to_string(), ips);
        let snap = VmNetworkRoutingSnapshot {
            dns_records,
            ..Default::default()
        };
        let pol = CompiledNetworkPolicy::compile(&snap).unwrap();

        // 1. Legacy client without EDNS0 -> client_udp_limit == 512 -> 24 AAAA (>512B) sets TC=1!
        let q_no_edns = make_query("many6.internal.", RecordType::AAAA);
        let rep1 = handle_dns_query_with_ipv6(&q_no_edns, &pol, true)
            .await
            .unwrap();
        assert_eq!(rep1.client_udp_limit, 512);
        assert!(rep1.wire.len() > 512);
        let udp1 = truncate_dns_wire_if_needed(rep1.wire, rep1.client_udp_limit, 1452);
        assert!(udp1.len() <= 512);
        assert!(Message::from_vec(&udp1).unwrap().metadata.truncation);

        // 2. Client advertising EDNS0 max_payload = 4096 -> fits cleanly within 1452B MTU, TC=false, OPT echoed!
        let mut msg_edns = Message::query();
        msg_edns.metadata.id = 0x5678;
        msg_edns.metadata.recursion_desired = true;
        msg_edns.add_query(Query::query(
            Name::from_ascii("many6.internal.").unwrap(),
            RecordType::AAAA,
        ));
        let mut edns = Edns::new();
        edns.set_max_payload(4096);
        msg_edns.set_edns(edns);
        let rep2 = handle_dns_query_with_ipv6(&msg_edns.to_vec().unwrap(), &pol, true)
            .await
            .unwrap();
        assert_eq!(rep2.client_udp_limit, 4096);
        let udp2 = truncate_dns_wire_if_needed(rep2.wire, rep2.client_udp_limit, 1452);
        let parsed2 = Message::from_vec(&udp2).unwrap();
        assert!(!parsed2.metadata.truncation);
        assert!(
            parsed2.edns.is_some(),
            "EDNS0 response must include OPT record"
        );
        assert_eq!(parsed2.answers.len(), 24);
    }
}
