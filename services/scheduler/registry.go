package scheduler

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/nai-virt/naiv/services/pkg/model"
)

var (
	ErrInvalidJoinToken = errors.New("invalid cluster join token")
	ErrInvalidNodeToken = errors.New("invalid node authentication token")
	ErrNodeNotFound     = errors.New("node not found")
	ErrInvalidNodeID    = errors.New("node_id must be non-empty")
	ErrMissingEndpoint  = errors.New("node endpoint must be non-empty (direct LAN / VPN HTTP URL)")
)

// RegistryConfig controls heartbeat lease timeouts and cluster join authentication.
type RegistryConfig struct {
	JoinToken         string        // shared bootstrap token; empty disables join-token check (dev mode)
	HeartbeatInterval time.Duration // advertised to nodes (default 5s)
	SuspectAfter      time.Duration // heartbeat silence threshold for Suspect (default 15s)
	DeadAfter         time.Duration // heartbeat silence threshold for Dead (default 45s)
	PlacementGrace    time.Duration // grace period before heartbeat reconciliation prunes a newly scheduled VM (default 15s)
	Now               func() time.Time
}

func (c *RegistryConfig) withDefaults() RegistryConfig {
	out := *c
	if out.HeartbeatInterval <= 0 {
		out.HeartbeatInterval = 5 * time.Second
	}
	if out.SuspectAfter <= 0 {
		out.SuspectAfter = 15 * time.Second
	}
	if out.DeadAfter <= 0 {
		out.DeadAfter = 45 * time.Second
	}
	if out.PlacementGrace <= 0 {
		out.PlacementGrace = 15 * time.Second
	}
	if out.Now == nil {
		out.Now = func() time.Time { return time.Now().UTC() }
	}
	return out
}

// NodeRegistry manages dynamic Mac node registration, lease heartbeats, affinities, and snapshot/VM reconciliation.
type NodeRegistry struct {
	cfg   RegistryConfig
	store ClusterStore
}

// NewNodeRegistry creates a NodeRegistry backed by placements (wrapped in MemoryClusterStore when
// placements does not already implement ClusterStore).
func NewNodeRegistry(cfg RegistryConfig, placements PlacementStore) *NodeRegistry {
	if cs, ok := placements.(ClusterStore); ok && cs != nil {
		return NewNodeRegistryWithStore(cfg, cs)
	}
	return NewNodeRegistryWithStore(cfg, NewMemoryClusterStore(placements))
}

// NewNodeRegistryWithStore creates a NodeRegistry backed by any ClusterStore (MemoryClusterStore or RedisStore).
func NewNodeRegistryWithStore(cfg RegistryConfig, store ClusterStore) *NodeRegistry {
	if store == nil {
		store = NewMemoryClusterStore(nil)
	}
	return &NodeRegistry{
		cfg:   cfg.withDefaults(),
		store: store,
	}
}

func (r *NodeRegistry) Placements() PlacementStore {
	return r.store
}

func (r *NodeRegistry) Store() ClusterStore {
	return r.store
}

func (r *NodeRegistry) validateJoinToken(candidate string) bool {
	if r.cfg.JoinToken == "" {
		return true
	}
	return subtle.ConstantTimeCompare([]byte(r.cfg.JoinToken), []byte(candidate)) == 1
}

// RegisterNode dynamically admits or refreshes a Mac node using the cluster join token.
func (r *NodeRegistry) RegisterNode(req model.RegisterNodeRequest) (model.RegisterNodeResponse, error) {
	nodeID := strings.TrimSpace(req.NodeID)
	if nodeID == "" {
		return model.RegisterNodeResponse{}, ErrInvalidNodeID
	}
	if !r.validateJoinToken(req.JoinToken) {
		return model.RegisterNodeResponse{}, ErrInvalidJoinToken
	}
	endpoint := strings.TrimRight(strings.TrimSpace(req.Endpoint), "/")
	relayEndpoint := strings.TrimSpace(req.RelayEndpoint)
	if endpoint == "" && relayEndpoint == "" && req.ProbeConnectivity != model.ConnectivityReverse && req.ConnectivityPreference != "reverse" {
		return model.RegisterNodeResponse{}, ErrMissingEndpoint
	}

	now := r.cfg.Now()
	token := randomHex(32)

	prev, exists, err := r.store.GetNode(nodeID)
	if err != nil {
		return model.RegisterNodeResponse{}, err
	}
	var prevDraining bool
	regAt := now
	if exists {
		prevDraining = prev.Draining
		if !prev.Info.RegisteredAt.IsZero() {
			regAt = prev.Info.RegisteredAt
		}
	}

	state := model.NodeStateReady
	if prevDraining {
		state = model.NodeStateDraining
	}

	connectivity := model.ConnectivityDirect
	if req.ProbeConnectivity == model.ConnectivityReverse || req.ConnectivityPreference == "reverse" {
		connectivity = model.ConnectivityReverse
	}
	directOK := connectivity == model.ConnectivityDirect
	if req.ProbeDirectOK != nil {
		directOK = *req.ProbeDirectOK
	}
	if connectivity == model.ConnectivityDirect {
		relayEndpoint = ""
	} else if relayEndpoint == "" && exists && prev.Info.Connectivity == model.ConnectivityReverse {
		relayEndpoint = prev.Info.RelayEndpoint
	}

	info := model.NodeInfo{
		NodeID:         nodeID,
		Hostname:       req.Hostname,
		Arch:           req.Arch,
		MacOSVersion:   req.MacOSVersion,
		Region:         req.Region,
		DC:             req.DC,
		Endpoint:       endpoint,
		Connectivity:   connectivity,
		RelayEndpoint:  relayEndpoint,
		DirectOK:       directOK,
		State:          state,
		Labels:         cloneLabels(req.Labels),
		Capacity:       normalizeCapacity(req.Capacity),
		CachedLayers:   append([]model.CachedLayer(nil), req.CachedLayers...),
		LocalSnapshots: tagSnapshots(nodeID, req.LocalSnapshots),
		Vms:            tagVms(nodeID, req.Vms),
		RegisteredAt:   regAt,
		LastHeartbeat:  now,
	}

	if err := r.store.PutNode(NodeRecord{
		Info:         info,
		NodeToken:    token,
		Draining:     prevDraining,
		LastHBUnixNs: now.UnixNano(),
	}); err != nil {
		return model.RegisterNodeResponse{}, err
	}

	if req.Vms != nil {
		if err := r.store.ReconcileNodeVmsErr(nodeID, info.Endpoint, info.Vms, r.cfg.PlacementGrace, now); err != nil {
			return model.RegisterNodeResponse{}, err
		}
	}

	return model.RegisterNodeResponse{
		NodeID:             nodeID,
		NodeToken:          token,
		HeartbeatIntervalS: int(r.cfg.HeartbeatInterval.Seconds()),
		LeaseTTLS:          int(r.cfg.DeadAfter.Seconds()),
		Connectivity:       connectivity,
	}, nil
}

// Heartbeat renews a node's lease and updates its endpoint, connectivity, UMA pressure, cache inventory, and live VMs.
func (r *NodeRegistry) Heartbeat(req model.HeartbeatRequest) (model.HeartbeatResponse, error) {
	nodeID := strings.TrimSpace(req.NodeID)
	if nodeID == "" {
		return model.HeartbeatResponse{}, ErrInvalidNodeID
	}

	now := r.cfg.Now()
	requireToken := r.cfg.JoinToken != ""

	updated, applied, err := r.store.ApplyHeartbeat(
		nodeID,
		req.NodeToken,
		requireToken,
		func(prev NodeRecord) NodeRecord {
			next := prev
			if ep := strings.TrimRight(strings.TrimSpace(req.Endpoint), "/"); ep != "" {
				next.Info.Endpoint = ep
			}
			if req.ProbeConnectivity == model.ConnectivityDirect || req.ProbeConnectivity == model.ConnectivityReverse {
				next.Info.Connectivity = req.ProbeConnectivity
			} else if req.ConnectivityPreference == "reverse" {
				next.Info.Connectivity = model.ConnectivityReverse
			} else if req.ConnectivityPreference == "direct" {
				next.Info.Connectivity = model.ConnectivityDirect
			} else if next.Info.Connectivity == "" {
				next.Info.Connectivity = model.ConnectivityDirect
			}
			if req.ProbeDirectOK != nil {
				next.Info.DirectOK = *req.ProbeDirectOK
			}
			if next.Info.Connectivity == model.ConnectivityDirect {
				next.Info.RelayEndpoint = ""
			} else if relay := strings.TrimSpace(req.RelayEndpoint); relay != "" {
				next.Info.RelayEndpoint = relay
			}

			if req.Labels != nil {
				next.Info.Labels = cloneLabels(req.Labels)
			}
			next.Info.Capacity = normalizeCapacity(req.Capacity)
			if req.CachedLayers != nil {
				next.Info.CachedLayers = append([]model.CachedLayer(nil), req.CachedLayers...)
			}
			if req.LocalSnapshots != nil {
				next.Info.LocalSnapshots = tagSnapshots(nodeID, req.LocalSnapshots)
			}
			if req.Vms != nil {
				next.Info.Vms = tagVms(nodeID, req.Vms)
			}
			next.Info.LastHeartbeat = now
			if prev.Draining {
				next.Info.State = model.NodeStateDraining
			} else {
				next.Info.State = model.NodeStateReady
			}
			return next
		},
		now.UnixNano(),
	)
	if err != nil {
		return model.HeartbeatResponse{}, err
	}

	if applied && req.Vms != nil {
		if err := r.store.ReconcileNodeVmsErr(nodeID, updated.Info.Endpoint, updated.Info.Vms, r.cfg.PlacementGrace, now); err != nil {
			return model.HeartbeatResponse{}, err
		}
		vmIDs := make([]string, 0, len(updated.Info.Vms))
		for _, vm := range updated.Info.Vms {
			if vm.ID != "" {
				vmIDs = append(vmIDs, vm.ID)
			}
		}
		_ = r.store.ClearPendingReservationsForVms(nodeID, vmIDs)
	}

	snap := r.snapshotNodeRecord(updated, now)
	return model.HeartbeatResponse{
		NodeID:       nodeID,
		State:        snap.State,
		ServerTime:   now,
		Connectivity: snap.Connectivity,
	}, nil
}

// SetDraining toggles maintenance drain on a registered node.
func (r *NodeRegistry) SetDraining(nodeID string, draining bool) (model.NodeInfo, error) {
	now := r.cfg.Now()
	rec, err := r.store.SetNodeDraining(nodeID, draining)
	if err != nil {
		return model.NodeInfo{}, err
	}
	return r.snapshotNodeRecord(rec, now), nil
}

// GetNode returns the live view of a single node with computed lease state.
func (r *NodeRegistry) GetNode(nodeID string) (model.NodeInfo, bool) {
	n, ok, _ := r.GetNodeErr(nodeID)
	return n, ok
}

// GetNodeErr returns the live view of a single node along with any backing-store error.
func (r *NodeRegistry) GetNodeErr(nodeID string) (model.NodeInfo, bool, error) {
	now := r.cfg.Now()
	rec, ok, err := r.store.GetNode(nodeID)
	if err != nil || !ok {
		return model.NodeInfo{}, false, err
	}
	return r.snapshotNodeRecord(rec, now), true, nil
}

// ListNodes returns a deterministic snapshot of all registered nodes with freshly computed states.
func (r *NodeRegistry) ListNodes() []model.NodeInfo {
	nodes, _ := r.ListNodesErr()
	return nodes
}

// ListNodesErr returns all registered nodes along with any backing-store error.
func (r *NodeRegistry) ListNodesErr() ([]model.NodeInfo, error) {
	now := r.cfg.Now()
	recs, err := r.store.ListNodes()
	if err != nil {
		return nil, err
	}
	out := make([]model.NodeInfo, 0, len(recs))
	for _, rec := range recs {
		out = append(out, r.snapshotNodeRecord(rec, now))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out, nil
}

// ListSnapshots aggregates local snapshots across all non-Dead nodes.
func (r *NodeRegistry) ListSnapshots() []model.SnapshotSummary {
	nodes := r.ListNodes()
	out := make([]model.SnapshotSummary, 0)
	for _, n := range nodes {
		if n.State == model.NodeStateDead {
			continue
		}
		out = append(out, n.LocalSnapshots...)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return out[i].NodeID < out[j].NodeID
	})
	return out
}

// GetAffinity fetches a shared build-affinity entry and refreshes live node routing fields.
func (r *NodeRegistry) GetAffinity(key string) (model.BuildAffinity, bool, error) {
	now := r.cfg.Now()
	entry, ok, err := r.store.GetAffinity(key, now)
	if err != nil || !ok {
		return model.BuildAffinity{}, false, err
	}
	if node, exists, nErr := r.GetNodeErr(entry.NodeID); nErr == nil && exists {
		entry.Endpoint = node.Endpoint
		entry.Connectivity = node.EffectiveConnectivity()
		entry.RelayEndpoint = node.RelayEndpoint
	}
	return entry, true, nil
}

// PutAffinity records a shared build-affinity entry across stateless gateway replicas.
func (r *NodeRegistry) PutAffinity(key string, entry model.BuildAffinity, ttl time.Duration) error {
	return r.store.PutAffinity(key, entry, ttl, r.cfg.Now())
}

// snapshotNodeRecord evaluates heartbeat TTL lease expiry for a node record.
func (r *NodeRegistry) snapshotNodeRecord(rec NodeRecord, now time.Time) model.NodeInfo {
	cp := rec.Info
	cp.Labels = cloneLabels(rec.Info.Labels)
	cp.CachedLayers = append([]model.CachedLayer(nil), rec.Info.CachedLayers...)
	cp.LocalSnapshots = append([]model.SnapshotSummary(nil), rec.Info.LocalSnapshots...)
	cp.Vms = append([]model.VmSummary(nil), rec.Info.Vms...)
	if cp.Connectivity == "" {
		cp.Connectivity = model.ConnectivityDirect
	}

	age := now.Sub(rec.Info.LastHeartbeat)
	switch {
	case age > r.cfg.DeadAfter:
		cp.State = model.NodeStateDead
	case age > r.cfg.SuspectAfter:
		cp.State = model.NodeStateSuspect
	case rec.Draining:
		cp.State = model.NodeStateDraining
	default:
		cp.State = model.NodeStateReady
	}
	return cp
}

func normalizeCapacity(c model.NodeCapacity) model.NodeCapacity {
	if c.MemoryPressure == "" {
		c.MemoryPressure = model.MemoryPressureNormal
	}
	return c
}

func cloneLabels(src map[string]string) map[string]string {
	if src == nil {
		return nil
	}
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func tagSnapshots(nodeID string, in []model.SnapshotSummary) []model.SnapshotSummary {
	out := make([]model.SnapshotSummary, len(in))
	for i, s := range in {
		s.NodeID = nodeID
		out[i] = s
	}
	return out
}

func tagVms(nodeID string, in []model.VmSummary) []model.VmSummary {
	out := make([]model.VmSummary, len(in))
	for i, v := range in {
		v.NodeID = nodeID
		out[i] = v
	}
	return out
}

func randomHex(nBytes int) string {
	buf := make([]byte, nBytes)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}
