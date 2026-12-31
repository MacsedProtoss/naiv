package scheduler

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/nai-virt/naiv/services/pkg/model"
)

func newTestRedisStore(t *testing.T) (*RedisStore, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	store, err := NewRedisStore(RedisStoreConfig{
		Addr:      mr.Addr(),
		KeyPrefix: "nai:test:",
	})
	if err != nil {
		t.Fatalf("NewRedisStore: %v", err)
	}
	t.Cleanup(func() {
		_ = store.Close()
	})
	return store, mr
}

func TestRedisStoreRestartPreservesNodesTokensDrainingPlacementsAndAffinities(t *testing.T) {
	store1, mr := newTestRedisStore(t)

	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	reg1 := NewNodeRegistryWithStore(RegistryConfig{
		JoinToken: "join-secret",
		Now:       clock,
	}, store1)

	resp, err := reg1.RegisterNode(model.RegisterNodeRequest{
		NodeID:    "mac-ha-1",
		JoinToken: "join-secret",
		Endpoint:  "http://10.0.1.10:9090",
		Capacity:  model.NodeCapacity{TotalVcpus: 16, TotalMemoryMB: 32768, FreeMemoryMB: 24000, MaxVms: 20},
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if _, err := reg1.SetDraining("mac-ha-1", true); err != nil {
		t.Fatalf("set draining: %v", err)
	}
	if err := store1.PutPlacementErr(model.VmPlacement{
		VmID:      "vm-persist-1",
		NodeID:    "mac-ha-1",
		Endpoint:  "http://10.0.1.10:9090",
		State:     "running",
		UpdatedAt: now,
	}); err != nil {
		t.Fatalf("put placement: %v", err)
	}
	if err := reg1.PutAffinity("ctx-abc", model.BuildAffinity{
		NodeID:   "mac-ha-1",
		Endpoint: "http://10.0.1.10:9090",
	}, 10*time.Minute); err != nil {
		t.Fatalf("put affinity: %v", err)
	}

	// Simulate nai-scheduler process restart: open a brand-new RedisStore & NodeRegistry on same Redis.
	store2, err := NewRedisStore(RedisStoreConfig{
		Addr:      mr.Addr(),
		KeyPrefix: "nai:test:",
	})
	if err != nil {
		t.Fatalf("NewRedisStore #2: %v", err)
	}
	defer store2.Close()

	reg2 := NewNodeRegistryWithStore(RegistryConfig{
		JoinToken: "join-secret",
		Now:       clock,
	}, store2)

	// Heartbeat with the previously minted node_token must succeed and preserve draining=true AND dynamic new IP!
	now = now.Add(3 * time.Second)
	hb, err := reg2.Heartbeat(model.HeartbeatRequest{
		NodeID:    "mac-ha-1",
		NodeToken: resp.NodeToken,
		Endpoint:  "http://10.0.1.99:9090",
		Capacity:  model.NodeCapacity{TotalVcpus: 16, TotalMemoryMB: 32768, FreeMemoryMB: 20000, MaxVms: 20},
	})
	if err != nil {
		t.Fatalf("heartbeat after restart failed: %v", err)
	}
	if hb.State != model.NodeStateDraining {
		t.Fatalf("expected draining state preserved after heartbeat, got %s", hb.State)
	}

	// Placement & Affinity both survive restart and reflect the live refreshed endpoint!
	p, ok := reg2.Placements().Get("vm-persist-1")
	if !ok || p.NodeID != "mac-ha-1" {
		t.Fatalf("expected placement survived restart, got (%+v, %v)", p, ok)
	}
	aff, ok, err := reg2.GetAffinity("ctx-abc")
	if err != nil || !ok || aff.NodeID != "mac-ha-1" || aff.Endpoint != "http://10.0.1.99:9090" {
		t.Fatalf("expected live-refreshed affinity after restart, got (%+v, %v, %v)", aff, ok, err)
	}
}

func TestRedisStoreReconcileForeignOwnershipGraceWindowAndMalformedJSON(t *testing.T) {
	store, _ := newTestRedisStore(t)
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	// Seed VMs across node-a and node-b, plus a newly scheduled VM within grace window.
	_ = store.PutPlacementErr(model.VmPlacement{VmID: "vm-stale-a", NodeID: "node-a", Endpoint: "http://a", UpdatedAt: now.Add(-30 * time.Second)})
	_ = store.PutPlacementErr(model.VmPlacement{VmID: "vm-booting-a", NodeID: "node-a", Endpoint: "http://a", UpdatedAt: now.Add(-2 * time.Second)})
	_ = store.PutPlacementErr(model.VmPlacement{VmID: "vm-moved", NodeID: "node-a", Endpoint: "http://a", UpdatedAt: now.Add(-30 * time.Second)})

	// Move vm-moved from node-a to node-b (atomic reverse-index cleanup).
	_ = store.PutPlacementErr(model.VmPlacement{VmID: "vm-moved", NodeID: "node-b", Endpoint: "http://b", UpdatedAt: now})

	// Also inject a stale reverse-index entry for vm-moved back onto node-a (AgentENV race test!).
	if err := store.client.SAdd(context.Background(), store.nodeVmsKey("node-a"), "vm-moved").Err(); err != nil {
		t.Fatalf("inject stale index: %v", err)
	}

	// Inject malformed JSON placement to verify non-destructive miss.
	if err := store.client.HSet(context.Background(), store.placementsHashKey(), "vm-corrupt", "{bad-json").Err(); err != nil {
		t.Fatalf("inject corrupt json: %v", err)
	}
	if _, ok, err := store.GetPlacementErr("vm-corrupt"); err != nil || ok {
		t.Fatalf("expected non-destructive miss for corrupt JSON, got (%v, %v)", ok, err)
	}

	// Reconcile node-a with an empty VM list and 15s grace window:
	// - vm-stale-a (>15s old, owned by node-a) MUST be deleted
	// - vm-booting-a (2s old < 15s grace) MUST survive!
	// - vm-moved (owned by node-b!) MUST NOT be deleted!
	if err := store.ReconcileNodeVmsErr("node-a", "http://a", []model.VmSummary{}, 15*time.Second, now); err != nil {
		t.Fatalf("reconcile node-a: %v", err)
	}

	if _, ok := store.Get("vm-stale-a"); ok {
		t.Fatal("expected vm-stale-a to be pruned")
	}
	if p, ok := store.Get("vm-booting-a"); !ok || p.NodeID != "node-a" {
		t.Fatalf("expected vm-booting-a protected by grace window, got (%+v, %v)", p, ok)
	}
	if p, ok := store.Get("vm-moved"); !ok || p.NodeID != "node-b" {
		t.Fatalf("expected foreign vm-moved on node-b to survive node-a reconcile, got (%+v, %v)", p, ok)
	}
}

func TestRedisStoreStaleHeartbeatRejection(t *testing.T) {
	store, _ := newTestRedisStore(t)
	t1 := time.Date(2026, 12, 19, 12, 0, 10, 0, time.UTC)
	t2 := t1.Add(5 * time.Second)

	now := t1
	reg := NewNodeRegistryWithStore(RegistryConfig{Now: func() time.Time { return now }}, store)
	resp, err := reg.RegisterNode(model.RegisterNodeRequest{
		NodeID:   "mac-ord-1",
		Endpoint: "http://10.0.0.1:9090",
		Capacity: model.NodeCapacity{TotalVcpus: 8, TotalMemoryMB: 16384, FreeMemoryMB: 12000},
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	// Newer heartbeat at t2 updates endpoint to .2
	now = t2
	if _, err := reg.Heartbeat(model.HeartbeatRequest{
		NodeID:    "mac-ord-1",
		NodeToken: resp.NodeToken,
		Endpoint:  "http://10.0.0.2:9090",
		Capacity:  model.NodeCapacity{TotalVcpus: 8, TotalMemoryMB: 16384, FreeMemoryMB: 10000},
	}); err != nil {
		t.Fatalf("hb t2: %v", err)
	}

	// Out-of-order delayed heartbeat at t1+1s must NOT overwrite .2 back to .1!
	now = t1.Add(1 * time.Second)
	if _, err := reg.Heartbeat(model.HeartbeatRequest{
		NodeID:    "mac-ord-1",
		NodeToken: resp.NodeToken,
		Endpoint:  "http://10.0.0.1:9090",
		Capacity:  model.NodeCapacity{TotalVcpus: 8, TotalMemoryMB: 16384, FreeMemoryMB: 15000},
	}); err != nil {
		t.Fatalf("hb stale: %v", err)
	}

	now = t2
	n, ok := reg.GetNode("mac-ord-1")
	if !ok || n.Endpoint != "http://10.0.0.2:9090" {
		t.Fatalf("stale heartbeat clobbered newer endpoint: got %+v", n)
	}
}

func TestMultiReplicaSchedulerConcurrentGuiSlotReservationOverRedis(t *testing.T) {
	store1, mr := newTestRedisStore(t)
	store2, err := NewRedisStore(RedisStoreConfig{
		Addr:      mr.Addr(),
		KeyPrefix: "nai:test:",
	})
	if err != nil {
		t.Fatalf("store2: %v", err)
	}
	defer store2.Close()

	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	reg1 := NewNodeRegistryWithStore(RegistryConfig{Now: clock, PlacementGrace: 15 * time.Second}, store1)
	reg2 := NewNodeRegistryWithStore(RegistryConfig{Now: clock, PlacementGrace: 15 * time.Second}, store2)
	eng1 := NewEngine(reg1, NewCacheAffinityStrategy())
	eng2 := NewEngine(reg2, NewCacheAffinityStrategy())

	// Single Mac node with strictly 1 macOS GUI slot.
	_, err = reg1.RegisterNode(model.RegisterNodeRequest{
		NodeID:   "mac-gui-1",
		Endpoint: "http://10.0.2.1:9090",
		Capacity: model.NodeCapacity{
			TotalVcpus: 16, TotalMemoryMB: 32768, FreeMemoryMB: 28000,
			MaxVms: 10, GuiMaxSlots: 1, GuiUsedSlots: 0,
		},
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	// Race 2 concurrent GUI Schedule calls across 2 separate nai-scheduler replicas!
	var successes atomic.Int32
	var noNodeErrs atomic.Int32
	var wg sync.WaitGroup
	for _, eng := range []*Engine{eng1, eng2} {
		wg.Add(1)
		go func(e *Engine) {
			defer wg.Done()
			_, sErr := e.Schedule(model.ScheduleRequest{
				Vcpus:      4,
				MemoryMB:   4096,
				GuiEnabled: true,
			})
			if sErr == nil {
				successes.Add(1)
			} else if errors.Is(sErr, ErrNoEligibleNode) {
				noNodeErrs.Add(1)
			} else {
				t.Errorf("unexpected schedule error: %v", sErr)
			}
		}(eng)
	}
	wg.Wait()

	if successes.Load() != 1 || noNodeErrs.Load() != 1 {
		t.Fatalf("expected exactly 1 GUI winner and 1 ErrNoEligibleNode across 2 scheduler replicas, got ok=%d err=%d",
			successes.Load(), noNodeErrs.Load())
	}
}
