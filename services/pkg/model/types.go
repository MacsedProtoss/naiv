package model

import "time"

// NodeState describes the health and scheduling eligibility of a Mac host node.
type NodeState string

const (
	NodeStateReady    NodeState = "ready"
	NodeStateDraining NodeState = "draining"
	NodeStateSuspect  NodeState = "suspect"
	NodeStateDead     NodeState = "dead"
)

// TransportMode describes how nai-gateway reaches a node's nai-manager API.
type TransportMode string

const (
	TransportDirect        TransportMode = "direct"
	TransportReverseTunnel TransportMode = "reverse-tunnel"
)

// MemoryPressure mirrors macOS Apple Silicon UMA memory pressure telemetry.
type MemoryPressure string

const (
	MemoryPressureNormal   MemoryPressure = "normal"
	MemoryPressureWarn     MemoryPressure = "warn"
	MemoryPressureCritical MemoryPressure = "critical"
)

// WorkloadKind differentiates ephemeral Agent Sandboxes from persistent Device Farms.
type WorkloadKind string

const (
	WorkloadSandbox WorkloadKind = "sandbox"
	WorkloadFarm    WorkloadKind = "farm"
)

// CachedLayer mirrors nai-storaged's ListCached response per layer key/digest.
type CachedLayer struct {
	Key        string `json:"key,omitempty"`
	Digest     string `json:"digest,omitempty"`
	BytesUsed  uint64 `json:"bytes_used"`
	TotalBytes uint64 `json:"total_bytes"`
	Complete   bool   `json:"complete"`
}

// FillRatio returns a clamped [0.0, 1.0] cache fill fraction for CacheAffinityStrategy.
func (c CachedLayer) FillRatio() float64 {
	if c.Complete {
		return 1.0
	}
	if c.TotalBytes == 0 {
		if c.BytesUsed > 0 {
			return 0.5
		}
		return 0.0
	}
	r := float64(c.BytesUsed) / float64(c.TotalBytes)
	if r < 0 {
		return 0
	}
	if r > 1 {
		return 1
	}
	return r
}

// CanonicalKey returns the preferred scheduling match identifier (digest if present, else key).
func (c CachedLayer) CanonicalKey() string {
	if c.Digest != "" {
		return c.Digest
	}
	return c.Key
}

// SnapshotSummary advertises a locally materialized snapshot available on a Mac node.
type SnapshotSummary struct {
	ID          string    `json:"id"`
	Name        string    `json:"name,omitempty"`
	LayerDigest string    `json:"layer_digest,omitempty"`
	SizeBytes   uint64    `json:"size_bytes,omitempty"`
	Committed   bool      `json:"committed"`
	NodeID      string    `json:"node_id,omitempty"`
	CreatedAt   time.Time `json:"created_at,omitempty"`
}

// VmSummary is the compact per-VM state reported in node heartbeats for placement reconciliation.
type VmSummary struct {
	ID           string       `json:"id"`
	Name         string       `json:"name,omitempty"`
	State        string       `json:"state"`
	Image        string       `json:"image,omitempty"`
	Vcpus        int          `json:"vcpus,omitempty"`
	MemoryMB     int          `json:"memory_mb,omitempty"`
	GuiEnabled   bool         `json:"gui_enabled,omitempty"`
	WorkloadKind WorkloadKind `json:"workload_kind,omitempty"`
	NodeID       string       `json:"node_id,omitempty"`
}

// NodeCapacity captures static and dynamic Apple Silicon Mac resources.
type NodeCapacity struct {
	TotalVcpus       int            `json:"total_vcpus"`
	UsedVcpus        int            `json:"used_vcpus"`
	TotalMemoryMB    int            `json:"total_memory_mb"`
	FreeMemoryMB     int            `json:"free_memory_mb"`
	MemoryPressure   MemoryPressure `json:"memory_pressure"`
	DiskFreeGB       int            `json:"disk_free_gb"`
	MaxVms           int            `json:"max_vms"`
	RunningVms       int            `json:"running_vms"`
	VmStartingCount  int            `json:"vm_starting_count"`
	GuiMaxSlots      int            `json:"gui_max_slots"`
	GuiUsedSlots     int            `json:"gui_used_slots"`
	StoragedUsedGB   float64        `json:"storaged_used_gb,omitempty"`
	StoragedCapGB    float64        `json:"storaged_cap_gb,omitempty"`
	StoragedHitRatio float64        `json:"storaged_hit_ratio,omitempty"`
}

// RegisterNodeRequest is sent by `nai-manager --join` to register dynamically with the cluster.
type RegisterNodeRequest struct {
	NodeID         string            `json:"node_id"`
	JoinToken      string            `json:"join_token,omitempty"`
	Hostname       string            `json:"hostname,omitempty"`
	Arch           string            `json:"arch,omitempty"`
	MacOSVersion   string            `json:"macos_version,omitempty"`
	Region         string            `json:"region,omitempty"`
	DC             string            `json:"dc,omitempty"`
	Endpoint       string            `json:"endpoint,omitempty"`
	Transport      TransportMode     `json:"transport,omitempty"`
	Labels         map[string]string `json:"labels,omitempty"`
	Capacity       NodeCapacity      `json:"capacity"`
	CachedLayers   []CachedLayer     `json:"cached_layers,omitempty"`
	LocalSnapshots []SnapshotSummary `json:"local_snapshots,omitempty"`
	Vms            []VmSummary       `json:"vms,omitempty"`
}

// RegisterNodeResponse returns the minted per-node lease token and heartbeat cadence.
type RegisterNodeResponse struct {
	NodeID             string        `json:"node_id"`
	NodeToken          string        `json:"node_token"`
	HeartbeatIntervalS int           `json:"heartbeat_interval_sec"`
	LeaseTTLS          int           `json:"lease_ttl_sec"`
	Transport          TransportMode `json:"transport"`
}

// HeartbeatRequest refreshes a Mac node's lease, resource pressure, cache inventory, and VM list.
type HeartbeatRequest struct {
	NodeID          string            `json:"node_id"`
	NodeToken       string            `json:"node_token,omitempty"`
	Endpoint        string            `json:"endpoint,omitempty"`
	Transport       TransportMode     `json:"transport,omitempty"`
	Labels          map[string]string `json:"labels,omitempty"`
	Capacity        NodeCapacity      `json:"capacity"`
	CachedLayers    []CachedLayer     `json:"cached_layers,omitempty"`
	LocalSnapshots  []SnapshotSummary `json:"local_snapshots,omitempty"`
	Vms             []VmSummary       `json:"vms,omitempty"`
	TunnelConnected bool              `json:"tunnel_connected,omitempty"`
}

// HeartbeatResponse acknowledges the heartbeat and echoes the node's current cluster state.
type HeartbeatResponse struct {
	NodeID     string    `json:"node_id"`
	State      NodeState `json:"state"`
	ServerTime time.Time `json:"server_time"`
}

// NodeInfo is the live cluster view of a registered Mac node.
type NodeInfo struct {
	NodeID          string            `json:"node_id"`
	Hostname        string            `json:"hostname,omitempty"`
	Arch            string            `json:"arch,omitempty"`
	MacOSVersion    string            `json:"macos_version,omitempty"`
	Region          string            `json:"region,omitempty"`
	DC              string            `json:"dc,omitempty"`
	Endpoint        string            `json:"endpoint,omitempty"`
	Transport       TransportMode     `json:"transport"`
	State           NodeState         `json:"state"`
	Labels          map[string]string `json:"labels,omitempty"`
	Capacity        NodeCapacity      `json:"capacity"`
	CachedLayers    []CachedLayer     `json:"cached_layers,omitempty"`
	LocalSnapshots  []SnapshotSummary `json:"local_snapshots,omitempty"`
	Vms             []VmSummary       `json:"vms,omitempty"`
	TunnelConnected bool              `json:"tunnel_connected"`
	RegisteredAt    time.Time         `json:"registered_at"`
	LastHeartbeat   time.Time         `json:"last_heartbeat"`
}

// ScheduleRequest describes placement constraints and cache/locality hints for a new VM or fork.
type ScheduleRequest struct {
	VmID           string            `json:"vm_id,omitempty"`
	Image          string            `json:"image,omitempty"`
	LayerDigests   []string          `json:"layer_digests,omitempty"`
	SnapshotID     string            `json:"snapshot_id,omitempty"`
	SourceVmID     string            `json:"source_vm_id,omitempty"`
	Vcpus          int               `json:"vcpus,omitempty"`
	MemoryMB       int               `json:"memory_mb,omitempty"`
	DiskGB         int               `json:"disk_gb,omitempty"`
	GuiEnabled     bool              `json:"gui_enabled,omitempty"`
	WorkloadKind   WorkloadKind      `json:"workload_kind,omitempty"`
	PreferRegion   string            `json:"prefer_region,omitempty"`
	PreferDC       string            `json:"prefer_dc,omitempty"`
	PreferNodeID   string            `json:"prefer_node_id,omitempty"`
	RequireLabels  map[string]string `json:"require_labels,omitempty"`
	ExcludeNodeIDs []string          `json:"exclude_node_ids,omitempty"`
}

// ScheduleResponse names the winning Mac node, its transport, and score breakdown.
type ScheduleResponse struct {
	NodeID     string        `json:"node_id"`
	Endpoint   string        `json:"endpoint,omitempty"`
	Transport  TransportMode `json:"transport"`
	Region     string        `json:"region,omitempty"`
	DC         string        `json:"dc,omitempty"`
	Score      float64       `json:"score"`
	Reason     string        `json:"reason,omitempty"`
	Candidates int           `json:"candidates"`
}

// VmPlacement records which Mac node currently owns a VM ID.
type VmPlacement struct {
	VmID         string        `json:"vm_id"`
	NodeID       string        `json:"node_id"`
	Endpoint     string        `json:"endpoint,omitempty"`
	Transport    TransportMode `json:"transport"`
	State        string        `json:"state,omitempty"`
	Image        string        `json:"image,omitempty"`
	Vcpus        int           `json:"vcpus,omitempty"`
	MemoryMB     int           `json:"memory_mb,omitempty"`
	GuiEnabled   bool          `json:"gui_enabled,omitempty"`
	WorkloadKind WorkloadKind  `json:"workload_kind,omitempty"`
	UpdatedAt    time.Time     `json:"updated_at"`
}

// DrainNodeRequest toggles draining state for maintenance or graceful eviction.
type DrainNodeRequest struct {
	Draining bool `json:"draining"`
}

// APIError is the structured JSON error envelope returned by gateway & scheduler.
type APIError struct {
	Error   string `json:"error"`
	Code    string `json:"code,omitempty"`
	Details string `json:"details,omitempty"`
}
