# nai Cluster Control Plane (`services/`)

Go control plane for Apple Silicon `nai` clusters:

- **`nai-scheduler`** (`cmd/nai-scheduler`): Dynamic join-token Mac node registry, heartbeat lease state machine (`ready` / `draining` / `suspect` / `dead`), VM placement reconciliation, snapshot catalog, and two-stage Filter -> Score `CacheAffinityStrategy` (Apple Silicon UMA pressure, GUI slots, OverlayBD / `nai-storaged` layer cache fill ratio, snapshot locality, intra-node fork pinning).
- **`nai-gateway`** (`cmd/nai-gateway`): Unified control-plane router (`/v1/vms*`, `/v1/vms/{id}/fork`, `/v1/nodes*`, `/v1/snapshots`, plus `/sandboxes*` compatibility), Mode A `<port>-<vm_id>.<domain>` HTTP/SSE/WS/`CONNECT` data-plane proxy, and outbound `yamux` reverse-tunnel hub (`/internal/v1/tunnel/connect`) so NAT / cross-DC Macs connect outbound with zero inbound ports.

## Quick Start

### Single-binary mode (embedded scheduler)

```bash
go run ./cmd/nai-gateway \
  --listen :8080 \
  --embedded-scheduler \
  --join-token "$NAI_JOIN_TOKEN" \
  --proxy-domains vm.nai.local
```

### Split HA mode (`nai-scheduler` + `nai-gateway`)

```bash
go run ./cmd/nai-scheduler --listen :8090 --join-token "$NAI_JOIN_TOKEN"
go run ./cmd/nai-gateway   --listen :8080 --scheduler-url http://127.0.0.1:8090 --join-token "$NAI_JOIN_TOKEN"
```

## Testing

```bash
go vet ./...
go test -race -v ./...
```
