package scheduler

import (
	"sync"
	"time"

	"github.com/naios/nai/services/pkg/model"
)

// PlacementStore persists VM-ID -> Node placement mappings.
// Abstracted as an interface so an HA Redis/Postgres backend can replace the default memory store.
type PlacementStore interface {
	Get(vmID string) (model.VmPlacement, bool)
	Put(p model.VmPlacement)
	Delete(vmID string)
	List() []model.VmPlacement
	ListByNode(nodeID string) []model.VmPlacement
	ReconcileNodeVms(nodeID string, endpoint string, transport model.TransportMode, vms []model.VmSummary, graceWindow time.Duration, now time.Time)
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
	transport model.TransportMode,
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
			Transport:    transport,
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
