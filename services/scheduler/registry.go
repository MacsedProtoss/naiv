package scheduler

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/naios/nai/services/pkg/model"
)

var (
	ErrInvalidJoinToken = errors.New("invalid cluster join token")
	ErrInvalidNodeToken = errors.New("invalid node authentication token")
	ErrNodeNotFound     = errors.New("node not found")
	ErrInvalidNodeID    = errors.New("node_id must be non-empty")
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

type nodeRecord struct {
	info      model.NodeInfo
	nodeToken string
	draining  bool
}

// NodeRegistry manages dynamic Mac node registration, lease heartbeats, tunnel connectivity,
// and snapshot/VM reconciliation.
type NodeRegistry struct {
	cfg        RegistryConfig
	placements PlacementStore

	mu    sync.RWMutex
	nodes map[string]*nodeRecord
}

func NewNodeRegistry(cfg RegistryConfig, placements PlacementStore) *NodeRegistry {
	if placements == nil {
		placements = NewMemoryPlacementStore()
	}
	return &NodeRegistry{
		cfg:        cfg.withDefaults(),
		placements: placements,
		nodes:      make(map[string]*nodeRecord),
	}
}

func (r *NodeRegistry) Placements() PlacementStore {
	return r.placements
}

func (r *NodeRegistry) validateJoinToken(candidate string) bool {
	if r.cfg.JoinToken == "" {
		return true
	}
	return subtle.ConstantTimeCompare([]byte(r.cfg.JoinToken), []byte(candidate)) == 1
}

// ValidateNodeToken authenticates either a node's minted per-node lease token or the cluster join token.
func (r *NodeRegistry) ValidateNodeToken(nodeID, token string) bool {
	r.mu.RLock()
	rec, ok := r.nodes[nodeID]
	var minted string
	if ok {
		minted = rec.nodeToken
	}
	r.mu.RUnlock()

	if minted != "" && subtle.ConstantTimeCompare([]byte(minted), []byte(token)) == 1 {
		return true
	}
	if r.cfg.JoinToken == "" {
		return true
	}
	return subtle.ConstantTimeCompare([]byte(r.cfg.JoinToken), []byte(token)) == 1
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

	transport := req.Transport
	if transport == "" {
		if strings.TrimSpace(req.Endpoint) == "" {
			transport = model.TransportReverseTunnel
		} else {
			transport = model.TransportDirect
		}
	}

	now := r.cfg.Now()
	token := randomHex(32)

	r.mu.Lock()
	var prevDraining bool
	var prevTunnel bool
	var regAt time.Time
	if prev, exists := r.nodes[nodeID]; exists {
		prevDraining = prev.draining
		prevTunnel = prev.info.TunnelConnected
		regAt = prev.info.RegisteredAt
	} else {
		regAt = now
	}

	state := model.NodeStateReady
	if prevDraining {
		state = model.NodeStateDraining
	}

	info := model.NodeInfo{
		NodeID:          nodeID,
		Hostname:        req.Hostname,
		Arch:            req.Arch,
		MacOSVersion:    req.MacOSVersion,
		Region:          req.Region,
		DC:              req.DC,
		Endpoint:        strings.TrimRight(strings.TrimSpace(req.Endpoint), "/"),
		Transport:       transport,
		State:           state,
		Labels:          cloneLabels(req.Labels),
		Capacity:        normalizeCapacity(req.Capacity),
		CachedLayers:    append([]model.CachedLayer(nil), req.CachedLayers...),
		LocalSnapshots:  tagSnapshots(nodeID, req.LocalSnapshots),
		Vms:             tagVms(nodeID, req.Vms),
		TunnelConnected: prevTunnel,
		RegisteredAt:    regAt,
		LastHeartbeat:   now,
	}

	r.nodes[nodeID] = &nodeRecord{
		info:      info,
		nodeToken: token,
		draining:  prevDraining,
	}
	r.mu.Unlock()

	if req.Vms != nil {
		r.placements.ReconcileNodeVms(nodeID, info.Endpoint, info.Transport, info.Vms, r.cfg.PlacementGrace, now)
	}

	return model.RegisterNodeResponse{
		NodeID:             nodeID,
		NodeToken:          token,
		HeartbeatIntervalS: int(r.cfg.HeartbeatInterval.Seconds()),
		LeaseTTLS:          int(r.cfg.DeadAfter.Seconds()),
		Transport:          transport,
	}, nil
}

// Heartbeat renews a node's lease and updates its UMA pressure, cache inventory, and live VMs.
func (r *NodeRegistry) Heartbeat(req model.HeartbeatRequest) (model.HeartbeatResponse, error) {
	nodeID := strings.TrimSpace(req.NodeID)
	if nodeID == "" {
		return model.HeartbeatResponse{}, ErrInvalidNodeID
	}

	now := r.cfg.Now()

	r.mu.Lock()
	rec, ok := r.nodes[nodeID]
	if !ok {
		r.mu.Unlock()
		return model.HeartbeatResponse{}, fmt.Errorf("%w: %s", ErrNodeNotFound, nodeID)
	}
	if rec.nodeToken != "" && req.NodeToken != "" {
		if subtle.ConstantTimeCompare([]byte(rec.nodeToken), []byte(req.NodeToken)) != 1 {
			r.mu.Unlock()
			return model.HeartbeatResponse{}, ErrInvalidNodeToken
		}
	} else if r.cfg.JoinToken != "" && rec.nodeToken != "" {
		// When cluster auth is enabled, heartbeats must supply their minted node token.
		r.mu.Unlock()
		return model.HeartbeatResponse{}, ErrInvalidNodeToken
	}

	if ep := strings.TrimRight(strings.TrimSpace(req.Endpoint), "/"); ep != "" {
		rec.info.Endpoint = ep
	}
	if req.Transport != "" {
		rec.info.Transport = req.Transport
	}
	if req.Labels != nil {
		rec.info.Labels = cloneLabels(req.Labels)
	}
	rec.info.Capacity = normalizeCapacity(req.Capacity)
	if req.CachedLayers != nil {
		rec.info.CachedLayers = append([]model.CachedLayer(nil), req.CachedLayers...)
	}
	if req.LocalSnapshots != nil {
		rec.info.LocalSnapshots = tagSnapshots(nodeID, req.LocalSnapshots)
	}
	if req.Vms != nil {
		rec.info.Vms = tagVms(nodeID, req.Vms)
	}
	if req.TunnelConnected {
		rec.info.TunnelConnected = true
	}
	rec.info.LastHeartbeat = now
	if rec.draining {
		rec.info.State = model.NodeStateDraining
	} else {
		rec.info.State = model.NodeStateReady
	}
	endpoint := rec.info.Endpoint
	transport := rec.info.Transport
	state := rec.info.State
	vms := append([]model.VmSummary(nil), rec.info.Vms...)
	hasVmList := req.Vms != nil
	r.mu.Unlock()

	if hasVmList {
		r.placements.ReconcileNodeVms(nodeID, endpoint, transport, vms, r.cfg.PlacementGrace, now)
	}

	return model.HeartbeatResponse{
		NodeID:     nodeID,
		State:      state,
		ServerTime: now,
	}, nil
}

// SetTunnelConnected updates a node's live reverse-tunnel state (invoked by tunnel.Hub StateHook).
func (r *NodeRegistry) SetTunnelConnected(nodeID string, connected bool) {
	r.mu.Lock()
	if rec, ok := r.nodes[nodeID]; ok {
		rec.info.TunnelConnected = connected
	}
	r.mu.Unlock()
}

// SetDraining toggles maintenance drain on a registered node.
func (r *NodeRegistry) SetDraining(nodeID string, draining bool) (model.NodeInfo, error) {
	now := r.cfg.Now()
	r.mu.Lock()
	defer r.mu.Unlock()

	rec, ok := r.nodes[nodeID]
	if !ok {
		return model.NodeInfo{}, fmt.Errorf("%w: %s", ErrNodeNotFound, nodeID)
	}
	rec.draining = draining
	return r.snapshotNodeLocked(rec, now), nil
}

// GetNode returns the live view of a single node with computed lease state.
func (r *NodeRegistry) GetNode(nodeID string) (model.NodeInfo, bool) {
	now := r.cfg.Now()
	r.mu.RLock()
	defer r.mu.RUnlock()

	rec, ok := r.nodes[nodeID]
	if !ok {
		return model.NodeInfo{}, false
	}
	return r.snapshotNodeLocked(rec, now), true
}

// ListNodes returns a deterministic snapshot of all registered nodes with freshly computed states.
func (r *NodeRegistry) ListNodes() []model.NodeInfo {
	now := r.cfg.Now()
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make([]model.NodeInfo, 0, len(r.nodes))
	for _, rec := range r.nodes {
		out = append(out, r.snapshotNodeLocked(rec, now))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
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

// ComputeState evaluates heartbeat TTL lease expiry for a node record.
func (r *NodeRegistry) snapshotNodeLocked(rec *nodeRecord, now time.Time) model.NodeInfo {
	cp := rec.info
	cp.Labels = cloneLabels(rec.info.Labels)
	cp.CachedLayers = append([]model.CachedLayer(nil), rec.info.CachedLayers...)
	cp.LocalSnapshots = append([]model.SnapshotSummary(nil), rec.info.LocalSnapshots...)
	cp.Vms = append([]model.VmSummary(nil), rec.info.Vms...)

	age := now.Sub(rec.info.LastHeartbeat)
	switch {
	case age > r.cfg.DeadAfter:
		cp.State = model.NodeStateDead
	case age > r.cfg.SuspectAfter:
		cp.State = model.NodeStateSuspect
	case rec.draining:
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
