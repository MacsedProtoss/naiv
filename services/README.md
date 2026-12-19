# nai Cluster Control Plane (`services/`)

Zero-dependency Go stdlib control plane for Apple Silicon `nai` clusters:

- **`nai-scheduler`** (`cmd/nai-scheduler`): Dynamic join-token Mac node registry, heartbeat lease state machine (`ready` / `draining` / `suspect` / `dead`), VM placement reconciliation, snapshot catalog, and two-stage Filter -> Score `CacheAffinityStrategy` (Apple Silicon UMA pressure, GUI slots, OverlayBD / `nai-storaged` layer cache fill ratio, snapshot locality, intra-node fork pinning).
- **`nai-gateway`** (`cmd/nai-gateway`): Stateless control-plane router (`/v1/vms*`, real-time scatter-gather `GET /v1/vms`, `/v1/vms/{id}/fork`, `/v1/nodes*`, `/v1/snapshots*`, `/v1/system/info`, plus `/sandboxes*` compatibility) and Mode A `<port>-<vm_id>.<domain>` HTTP/SSE/WS/`CONNECT` data-plane proxy directly reaching Mac nodes over LAN / VPC / WireGuard / Tailscale.

## Security Model (Auth-Only, Network-Layer Encryption)

Following the same principle as AgentENV, `nai` enforces application-layer **authentication** (`--join-token` for node admission, minted `node_token` for heartbeats, and `--api-token` / `X-API-Key` / `Authorization: Bearer` for external control-plane APIs and gateway-to-node forwarding) and intentionally delegates **encryption and cross-network mesh connectivity** to dedicated network tooling (WireGuard, Tailscale, VPC private subnets, or a TLS-terminating ingress proxy).

## Quick Start

### Single-binary mode (embedded scheduler)

```bash
go run ./cmd/nai-gateway \
  --listen :8080 \
  --embedded-scheduler \
  --join-token "$NAI_JOIN_TOKEN" \
  --api-token "$NAI_API_TOKEN" \
  --proxy-domains vm.nai.local
```

### Split HA mode (`nai-scheduler` + `nai-gateway`)

```bash
go run ./cmd/nai-scheduler --listen :8090 --join-token "$NAI_JOIN_TOKEN" --api-token "$NAI_API_TOKEN"
go run ./cmd/nai-gateway   --listen :8080 --scheduler-url http://127.0.0.1:8090 --api-token "$NAI_API_TOKEN"
```

## Testing

```bash
go vet ./...
go test -race -v ./...
```
