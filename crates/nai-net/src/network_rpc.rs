use crate::VmUserspaceNat;
use nai_protocol::{RpcRequest, RpcResponse, VmNetworkPolicy, VmNetworkRoutingSnapshot};

pub async fn network_rpc(nat: &VmUserspaceNat, req: RpcRequest) -> RpcResponse {
    match req.method.as_str() {
        "network_sync" => match serde_json::from_value::<VmNetworkRoutingSnapshot>(req.params) {
            Ok(snapshot) => match nat.sync_routing(snapshot) {
                Ok(()) => RpcResponse::ok(req.id, serde_json::json!({ "ok": true })),
                Err(e) => RpcResponse::err(
                    req.id,
                    -32602,
                    format!("invalid network_sync snapshot: {e:#}"),
                ),
            },
            Err(e) => RpcResponse::err(req.id, -32602, format!("parse network_sync params: {e}")),
        },
        "network_update_policy" => {
            let policy: VmNetworkPolicy = match req.params.get("policy") {
                Some(v) => match serde_json::from_value(v.clone()) {
                    Ok(p) => p,
                    Err(e) => {
                        return RpcResponse::err(
                            req.id,
                            -32602,
                            format!("parse network_update_policy `policy`: {e}"),
                        );
                    }
                },
                None => nat.current_policy().raw_policy.clone(),
            };
            let airgapped = req.params.get("airgapped").and_then(|v| v.as_bool());
            let terminate_existing = req
                .params
                .get("terminate_existing")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            match nat
                .update_policy_applied(policy, airgapped, terminate_existing)
                .await
            {
                Ok(snap) => RpcResponse::ok(
                    req.id,
                    serde_json::json!({
                        "ok": true,
                        "generation": snap.generation,
                        "airgapped": snap.airgapped,
                        "policy": snap.policy,
                    }),
                ),
                Err(e) => {
                    RpcResponse::err(req.id, -32602, format!("invalid network policy: {e:#}"))
                }
            }
        }
        "network_stats" => {
            let stats = nat.stats();
            RpcResponse::ok(req.id, serde_json::to_value(stats).unwrap_or_default())
        }
        _ => RpcResponse::err(req.id, -32601, "unknown network method"),
    }
}
