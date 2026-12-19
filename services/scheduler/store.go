package scheduler

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/naios/nai/services/pkg/model"
)

var (
	// ErrStoreUnavailable signals a transient backing-store (e.g. Redis) failure so HTTP handlers
	// return 503 Service Unavailable and clients/nodes can retry safely.
	ErrStoreUnavailable = errors.New("cluster state store unavailable")
	// ErrScheduleLockTimeout signals contention acquiring the distributed scheduling mutex.
	ErrScheduleLockTimeout = errors.New("timed out acquiring scheduling lock")
)

// PlacementStore persists VM-ID -> Node placement mappings.
// Kept as a narrow interface for backward compatibility; ClusterStore embeds/extends it.
type PlacementStore interface {
	Get(vmID string) (model.VmPlacement, bool)
	Put(p model.VmPlacement)
	Delete(vmID string)
	List() []model.VmPlacement
	ListByNode(nodeID string) []model.VmPlacement
	ReconcileNodeVms(nodeID string, endpoint string, vms []model.VmSummary, graceWindow time.Duration, now time.Time)
}

// NodeRecord is the persisted registry representation of a Mac worker node.
type NodeRecord struct {
	Info          model.NodeInfo `json:"info"`
	NodeToken     string         `json:"node_token"`
	Draining      bool           `json:"draining"`
	LastHBUnixNs  int64          `json:"last_hb_unix_ns"`
}

// ClusterStore is the unified HA backing store for nai-scheduler (MemoryStore or RedisStore).
type ClusterStore interface {
	PlacementStore

	// Node registry operations.
	GetNode(nodeID string) (NodeRecord, bool, error)
	PutNode(rec NodeRecord) error
	ApplyHeartbeat(nodeID string, expectedToken string, requireToken bool, updater func(prev NodeRecord) NodeRecord, incomingNs int64) (NodeRecord, bool, error)
	SetNodeDraining(nodeID string, draining bool) (NodeRecord, error)
	ListNodes() ([]NodeRecord, error)

	// Placement error-aware variants (PlacementStore methods delegate here for convenience).
	GetPlacementErr(vmID string) (model.VmPlacement, bool, error)
	PutPlacementErr(p model.VmPlacement) error
	DeletePlacementErr(vmID string) error
	ListPlacementsErr() ([]model.VmPlacement, error)
	ReconcileNodeVmsErr(nodeID string, endpoint string, vms []model.VmSummary, graceWindow time.Duration, now time.Time) error

	// Shared multi-replica build affinity (replaces process-local gateway buildAffinity map).
	GetAffinity(key string, now time.Time) (model.BuildAffinity, bool, error)
	PutAffinity(key string, entry model.BuildAffinity, ttl time.Duration, now time.Time) error

	// Short-lived tentative scheduling reservations (separated from heartbeat Capacity to prevent RMW races).
	AddPendingReservation(res model.PendingReservation, now time.Time) error
	ListPendingReservations(now time.Time) (map[string][]model.PendingReservation, error)
	ClearPendingReservationsForVms(nodeID string, vmIDs []string) error

	// Distributed critical section protecting Engine.Schedule across M scheduler replicas.
	WithScheduleLock(ctx context.Context, ttl time.Duration, fn func() error) error

	Close() error
}

// MemoryPlacementStore is a fast, concurrency-safe in-memory PlacementStore.
type MemoryPlacementStore struct {
	mu    sync.RWMutex
	items map[string]model.VmPlacement
}

func NewMemoryPlacementStore() *MemoryPlacementStore {
	return &MemoryPlacementStore{
		items: make(map[string]model.VmPlacement),
	}
}

func (s *MemoryPlacementStore) Get(vmID string) (model.VmPlacement, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.items[vmID]
	return p, ok
}

func (s *MemoryPlacementStore) Put(p model.VmPlacement) {
	if p.UpdatedAt.IsZero() {
		p.UpdatedAt = time.Now().UTC()
	}
	s.mu.Lock()
	s.items[p.VmID] = p
	s.mu.Unlock()
}

func (s *MemoryPlacementStore) Delete(vmID string) {
	s.mu.Lock()
	delete(s.items, vmID)
	s.mu.Unlock()
}

func (s *MemoryPlacementStore) List() []model.VmPlacement {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.VmPlacement, 0, len(s.items))
	for _, p := range s.items {
		out = append(out, p)
	}
	return out
}

func (s *MemoryPlacementStore) ListByNode(nodeID string) []model.VmPlacement {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.VmPlacement, 0)
	for _, p := range s.items {
		if p.NodeID == nodeID {
			out = append(out, p)
		}
	}
	return out
}

// ReconcileNodeVms merges ground-truth VM summaries from a node heartbeat into the placement index.
// Any previously recorded placement on nodeID that is absent from vms and older than graceWindow
// (so freshly created VMs still starting up are not prematurely evicted) is pruned.
func (s *MemoryPlacementStore) ReconcileNodeVms(
	nodeID string,
	endpoint string,
	vms []model.VmSummary,
	graceWindow time.Duration,
	now time.Time,
) {
	seen := make(map[string]struct{}, len(vms))
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, vm := range vms {
		if vm.ID == "" {
			continue
		}
		seen[vm.ID] = struct{}{}
		s.items[vm.ID] = model.VmPlacement{
			VmID:         vm.ID,
			NodeID:       nodeID,
			Endpoint:     endpoint,
			State:        vm.State,
			Image:        vm.Image,
			Vcpus:        vm.Vcpus,
			MemoryMB:     vm.MemoryMB,
			GuiEnabled:   vm.GuiEnabled,
			WorkloadKind: vm.WorkloadKind,
			UpdatedAt:    now,
		}
	}

	for id, p := range s.items {
		if p.NodeID != nodeID {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		if now.Sub(p.UpdatedAt) >= graceWindow {
			delete(s.items, id)
		}
	}
}

// MemoryClusterStore implements ClusterStore purely in memory (zero external dependencies).
type MemoryClusterStore struct {
	placements PlacementStore

	mu          sync.RWMutex
	nodes       map[string]NodeRecord
	affinities  map[string]model.BuildAffinity
	pendingRes  map[string]map[string]model.PendingReservation // nodeID -> resID -> PendingReservation
	scheduleMu  sync.Mutex
}

func NewMemoryClusterStore(placements PlacementStore) *MemoryClusterStore {
	if placements == nil {
		placements = NewMemoryPlacementStore()
	}
	return &MemoryClusterStore{
		placements: placements,
		nodes:      make(map[string]NodeRecord),
		affinities: make(map[string]model.BuildAffinity),
		pendingRes: make(map[string]map[string]model.PendingReservation),
	}
}

func (m *MemoryClusterStore) Get(vmID string) (model.VmPlacement, bool) {
	return m.placements.Get(vmID)
}

func (m *MemoryClusterStore) Put(p model.VmPlacement) {
	m.placements.Put(p)
}

func (m *MemoryClusterStore) Delete(vmID string) {
	m.placements.Delete(vmID)
}

func (m *MemoryClusterStore) List() []model.VmPlacement {
	return m.placements.List()
}

func (m *MemoryClusterStore) ListByNode(nodeID string) []model.VmPlacement {
	return m.placements.ListByNode(nodeID)
}

func (m *MemoryClusterStore) ReconcileNodeVms(nodeID string, endpoint string, vms []model.VmSummary, graceWindow time.Duration, now time.Time) {
	m.placements.ReconcileNodeVms(nodeID, endpoint, vms, graceWindow, now)
}

func (m *MemoryClusterStore) GetPlacementErr(vmID string) (model.VmPlacement, bool, error) {
	p, ok := m.placements.Get(vmID)
	return p, ok, nil
}

func (m *MemoryClusterStore) PutPlacementErr(p model.VmPlacement) error {
	m.placements.Put(p)
	return nil
}

func (m *MemoryClusterStore) DeletePlacementErr(vmID string) error {
	m.placements.Delete(vmID)
	return nil
}

func (m *MemoryClusterStore) ListPlacementsErr() ([]model.VmPlacement, error) {
	return m.placements.List(), nil
}

func (m *MemoryClusterStore) ReconcileNodeVmsErr(nodeID string, endpoint string, vms []model.VmSummary, graceWindow time.Duration, now time.Time) error {
	m.placements.ReconcileNodeVms(nodeID, endpoint, vms, graceWindow, now)
	return nil
}

func (m *MemoryClusterStore) GetNode(nodeID string) (NodeRecord, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.nodes[nodeID]
	if !ok {
		return NodeRecord{}, false, nil
	}
	return cloneNodeRecord(rec), true, nil
}

func (m *MemoryClusterStore) PutNode(rec NodeRecord) error {
	m.mu.Lock()
	m.nodes[rec.Info.NodeID] = cloneNodeRecord(rec)
	m.mu.Unlock()
	return nil
}

func (m *MemoryClusterStore) ApplyHeartbeat(
	nodeID string,
	expectedToken string,
	requireToken bool,
	updater func(prev NodeRecord) NodeRecord,
	incomingNs int64,
) (NodeRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	rec, ok := m.nodes[nodeID]
	if !ok {
		return NodeRecord{}, false, fmt.Errorf("%w: %s", ErrNodeNotFound, nodeID)
	}
	if err := verifyNodeToken(rec.NodeToken, expectedToken, requireToken); err != nil {
		return NodeRecord{}, false, err
	}
	if incomingNs > 0 && rec.LastHBUnixNs > 0 && incomingNs < rec.LastHBUnixNs {
		return cloneNodeRecord(rec), false, nil
	}

	next := updater(cloneNodeRecord(rec))
	// Always preserve authoritative token & admin draining flag across heartbeats.
	next.NodeToken = rec.NodeToken
	next.Draining = rec.Draining
	if incomingNs > 0 {
		next.LastHBUnixNs = incomingNs
	}
	m.nodes[nodeID] = cloneNodeRecord(next)
	return cloneNodeRecord(next), true, nil
}

func (m *MemoryClusterStore) SetNodeDraining(nodeID string, draining bool) (NodeRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	rec, ok := m.nodes[nodeID]
	if !ok {
		return NodeRecord{}, fmt.Errorf("%w: %s", ErrNodeNotFound, nodeID)
	}
	rec.Draining = draining
	m.nodes[nodeID] = rec
	return cloneNodeRecord(rec), nil
}

func (m *MemoryClusterStore) ListNodes() ([]NodeRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]NodeRecord, 0, len(m.nodes))
	for _, rec := range m.nodes {
		out = append(out, cloneNodeRecord(rec))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Info.NodeID < out[j].Info.NodeID })
	return out, nil
}

func (m *MemoryClusterStore) GetAffinity(key string, now time.Time) (model.BuildAffinity, bool, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return model.BuildAffinity{}, false, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.affinities[key]
	if !ok {
		return model.BuildAffinity{}, false, nil
	}
	if !entry.ExpiresAt.IsZero() && !entry.ExpiresAt.After(now) {
		delete(m.affinities, key)
		return model.BuildAffinity{}, false, nil
	}
	return entry, true, nil
}

func (m *MemoryClusterStore) PutAffinity(key string, entry model.BuildAffinity, ttl time.Duration, now time.Time) error {
	key = strings.TrimSpace(key)
	if key == "" || strings.TrimSpace(entry.NodeID) == "" {
		return nil
	}
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	entry.Key = key
	entry.ExpiresAt = now.Add(ttl)

	m.mu.Lock()
	for k, v := range m.affinities {
		if !v.ExpiresAt.IsZero() && !v.ExpiresAt.After(now) {
			delete(m.affinities, k)
		}
	}
	m.affinities[key] = entry
	m.mu.Unlock()
	return nil
}

func (m *MemoryClusterStore) AddPendingReservation(res model.PendingReservation, now time.Time) error {
	if strings.TrimSpace(res.NodeID) == "" {
		return nil
	}
	if strings.TrimSpace(res.ID) == "" {
		res.ID = randomHex(8)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	bucket := m.pendingRes[res.NodeID]
	if bucket == nil {
		bucket = make(map[string]model.PendingReservation)
		m.pendingRes[res.NodeID] = bucket
	}
	for id, existing := range bucket {
		if !existing.ExpiresAt.After(now) {
			delete(bucket, id)
		}
	}
	bucket[res.ID] = res
	return nil
}

func (m *MemoryClusterStore) ListPendingReservations(now time.Time) (map[string][]model.PendingReservation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string][]model.PendingReservation, len(m.pendingRes))
	for nodeID, bucket := range m.pendingRes {
		for id, res := range bucket {
			if !res.ExpiresAt.After(now) {
				delete(bucket, id)
				continue
			}
			out[nodeID] = append(out[nodeID], res)
		}
		if len(bucket) == 0 {
			delete(m.pendingRes, nodeID)
		}
	}
	return out, nil
}

func (m *MemoryClusterStore) ClearPendingReservationsForVms(nodeID string, vmIDs []string) error {
	if nodeID == "" || len(vmIDs) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(vmIDs))
	for _, id := range vmIDs {
		if id != "" {
			seen[id] = struct{}{}
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	bucket := m.pendingRes[nodeID]
	for resID, res := range bucket {
		if res.VmID != "" {
			if _, ok := seen[res.VmID]; ok {
				delete(bucket, resID)
			}
		}
	}
	if len(bucket) == 0 {
		delete(m.pendingRes, nodeID)
	}
	return nil
}

func (m *MemoryClusterStore) WithScheduleLock(_ context.Context, _ time.Duration, fn func() error) error {
	m.scheduleMu.Lock()
	defer m.scheduleMu.Unlock()
	return fn()
}

func (m *MemoryClusterStore) Close() error {
	return nil
}

func verifyNodeToken(stored, candidate string, requireToken bool) error {
	if stored != "" && candidate != "" {
		if subtle.ConstantTimeCompare([]byte(stored), []byte(candidate)) != 1 {
			return ErrInvalidNodeToken
		}
		return nil
	}
	if requireToken && stored != "" {
		return ErrInvalidNodeToken
	}
	return nil
}

func cloneNodeRecord(rec NodeRecord) NodeRecord {
	cp := rec
	cp.Info.Labels = cloneLabels(rec.Info.Labels)
	cp.Info.CachedLayers = append([]model.CachedLayer(nil), rec.Info.CachedLayers...)
	cp.Info.LocalSnapshots = append([]model.SnapshotSummary(nil), rec.Info.LocalSnapshots...)
	cp.Info.Vms = append([]model.VmSummary(nil), rec.Info.Vms...)
	return cp
}
