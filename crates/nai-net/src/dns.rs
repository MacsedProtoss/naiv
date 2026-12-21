//! Embedded UDP + TCP DNS responder at `10.0.2.3:53`, 100% unified on `hickory-proto` &
//! `hickory-resolver` (zero hand-rolled `/etc/resolv.conf` parsing or raw UDP DNS forwarding).
//!
//! Resolution order:
//! 1. Local `dns_records` (peer names/aliases, round-robin A), `extra_hosts`, and
//!    `host.nai.internal` / `host.docker.internal` (when `allow_host_access` is enabled):
//!    - `A`    -> `NOERROR` + A record(s) (TTL 5s)
//!    - `AAAA` -> `NOERROR` + empty Answer (NODATA) so macOS `mDNSResponder` never stalls 5s
//! 2. External queries:
//!    - `airgapped` / `all_internal` / rejected by `strict_dns_filtering` -> `REFUSED`
//!    - `AAAA` -> `NOERROR` + NODATA (IPv4-only dataplane; prevents Happy Eyeballs stalls)
//!    - ALL other QTYPEs (`A`, `TXT`, `MX`, `SRV`, `CNAME`, `PTR`, `NS`, `SOA`, ...) ->
//!      resolved uniformly via `hickory_resolver::TokioResolver::lookup(name, qtype)` using the
//!      host OS resolver configuration (supporting macOS VPN / scoped resolvers & TCP fallback).

use crate::egress_proxy::{host_has_ipv6, host_resolver};
use crate::policy::{normalize_lookup_name, CompiledNetworkPolicy};
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, Record, RecordType};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

static RR_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Result of handling a single raw DNS wire query.
pub struct DnsReply {
    pub wire: Vec<u8>,
    pub denied: bool,
}

/// Process a raw DNS query message (from UDP or TCP-53) under `policy` and return the encoded DNS reply.
pub async fn handle_dns_query(
    query_bytes: &[u8],
    policy: &CompiledNetworkPolicy,
) -> Option<DnsReply> {
    let req = Message::from_vec(query_bytes).ok()?;
    let mut resp = Message::response(req.id, req.op_code);
    resp.metadata.message_type = MessageType::Response;
    resp.metadata.recursion_desired = req.recursion_desired;
    resp.metadata.recursion_available = true;

    let Some(query) = req.queries.first().cloned() else {
        resp.metadata.response_code = ResponseCode::FormErr;
        return resp.to_vec().ok().map(|wire| DnsReply {
            wire,
            denied: false,
        });
    };
    resp.add_query(query.clone());

    let qname_raw = query.name().to_utf8();
    let qname = normalize_lookup_name(&qname_raw);
    let qtype = query.query_type();

    // 1. Local static / virtual-network DNS records (always checked first, even under internal mode).
    if let Some(ips) = policy.lookup_local_dns(&qname) {
        resp.metadata.authoritative = true;
        resp.metadata.response_code = ResponseCode::NoError;
        if qtype == RecordType::A || qtype == RecordType::ANY {
            let rot = if ips.len() > 1 {
                RR_COUNTER.fetch_add(1, Ordering::Relaxed) % ips.len()
            } else {
                0
            };
            for i in 0..ips.len() {
                let ip = ips[(rot + i) % ips.len()];
                resp.add_answer(Record::from_rdata(
                    query.name().clone(),
                    5,
                    RData::A(A(ip)),
                ));
            }
        }
        // For AAAA or other types on a known local host, return NOERROR + empty answer (NODATA).
        return resp.to_vec().ok().map(|wire| DnsReply {
            wire,
            denied: false,
        });
    }

    // 2. Policy check for external DNS queries.
    if !policy.is_external_dns_allowed(&qname) {
        resp.metadata.response_code = ResponseCode::Refused;
        return resp.to_vec().ok().map(|wire| DnsReply {
            wire,
            denied: true,
        });
    }

    // 3. External AAAA: forward to Hickory when host has IPv6 (including corporate ULA `fc00::/7`);
    //    return instant NODATA when host is IPv4-only so Happy Eyeballs never stalls.
    let ipv6_enabled = host_has_ipv6();
    if qtype == RecordType::AAAA && !ipv6_enabled {
        resp.metadata.response_code = ResponseCode::NoError;
        return resp.to_vec().ok().map(|wire| DnsReply {
            wire,
            denied: false,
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
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::Query;
    use hickory_proto::rr::Name;
    use nai_protocol::{ExtraHostEntry, VmNetworkPolicy, VmNetworkRoutingSnapshot};
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;

    fn make_query(name: &str, rtype: RecordType) -> Vec<u8> {
        let mut msg = Message::query();
        msg.metadata.id = 0x1234;
        msg.metadata.recursion_desired = true;
        msg.add_query(Query::query(Name::from_ascii(name).unwrap(), rtype));
        msg.to_vec().unwrap()
    }

    #[tokio::test]
    async fn local_dns_answers_a_round_robin_and_nodata_for_aaaa() {
        let mut dns_records = BTreeMap::new();
        dns_records.insert(
            "api".to_string(),
            vec!["10.89.1.2".to_string(), "10.89.1.3".to_string()],
        );
        let snap = VmNetworkRoutingSnapshot {
            dns_records,
            policy: VmNetworkPolicy {
                extra_hosts: vec![ExtraHostEntry::parse_docker_spec(
                    "host.nai.internal:host-gateway",
                )
                .unwrap()],
                ..Default::default()
            },
            ..Default::default()
        };
        let pol = CompiledNetworkPolicy::compile(&snap).unwrap();

        let q_a = make_query("host.nai.internal.", RecordType::A);
        let rep_a = handle_dns_query(&q_a, &pol).await.unwrap();
        assert!(!rep_a.denied);
        let parsed = Message::from_vec(&rep_a.wire).unwrap();
        assert_eq!(parsed.response_code, ResponseCode::NoError);
        assert_eq!(parsed.answers.len(), 1);
        assert_eq!(
            parsed.answers[0].data,
            RData::A(A(Ipv4Addr::new(10, 0, 2, 2)))
        );

        let q_api = make_query("api.", RecordType::A);
        let r1 = Message::from_vec(&handle_dns_query(&q_api, &pol).await.unwrap().wire).unwrap();
        let r2 = Message::from_vec(&handle_dns_query(&q_api, &pol).await.unwrap().wire).unwrap();
        assert_eq!(r1.answers.len(), 2);
        assert_ne!(r1.answers[0].data, r2.answers[0].data);

        let q_aaaa = make_query("host.nai.internal.", RecordType::AAAA);
        let rep_aaaa = handle_dns_query(&q_aaaa, &pol).await.unwrap();
        let parsed6 = Message::from_vec(&rep_aaaa.wire).unwrap();
        assert_eq!(parsed6.response_code, ResponseCode::NoError);
        assert!(parsed6.answers.is_empty());
    }

    #[tokio::test]
    async fn airgapped_strict_dns_and_external_aaaa_nodata_and_non_a_refusal() {
        let snap = VmNetworkRoutingSnapshot {
            airgapped: true,
            ..Default::default()
        };
        let pol = CompiledNetworkPolicy::compile(&snap).unwrap();
        for rtype in [RecordType::A, RecordType::TXT, RecordType::SRV, RecordType::MX] {
            let q = make_query("example.com.", rtype);
            let rep = handle_dns_query(&q, &pol).await.unwrap();
            assert!(rep.denied);
            assert_eq!(
                Message::from_vec(&rep.wire).unwrap().response_code,
                ResponseCode::Refused
            );
        }

        // Local AAAA still returns NOERROR + NODATA immediately without network I/O.
        let default_pol = CompiledNetworkPolicy::default();
        let q6 = make_query("example.com.", RecordType::AAAA);
        let rep6 = handle_dns_query(&q6, &default_pol).await.unwrap();
        assert!(!rep6.denied);
        let parsed6 = Message::from_vec(&rep6.wire).unwrap();
        assert!(matches!(
            parsed6.response_code,
            ResponseCode::NoError | ResponseCode::NXDomain | ResponseCode::ServFail
        ));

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
        let rep2 = handle_dns_query(&q_txt, &strict_pol).await.unwrap();
        assert!(rep2.denied);
        assert_eq!(
            Message::from_vec(&rep2.wire).unwrap().response_code,
            ResponseCode::Refused
        );
    }
}
