package scheduler

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nai-virt/naiv/services/pkg/model"
)

func TestNodeRegistrationHeartbeatAndLeaseStates(t *testing.T) {
	now := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
	reg := NewNodeRegistry(RegistryConfig{
		JoinToken:    "cluster-secret-42",
		SuspectAfter: 15 * time.Second,
		DeadAfter:    45 * time.Second,
		Now:          func() time.Time { return now },
	}, nil)

	// Invalid join token rejected.
	if _, err := reg.RegisterNode(model.RegisterNodeRequest{
		NodeID:    "mac-01",
		JoinToken: "wrong",
		Endpoint:  "http://10.0.1.11:7654",
	}); !errors.Is(err, ErrInvalidJoinToken) {
		t.Fatalf("expected ErrInvalidJoinToken, got %v", err)
	}

	// Missing endpoint rejected (direct LAN / VPN HTTP URL required).
	if _, err := reg.RegisterNode(model.RegisterNodeRequest{
		NodeID:    "mac-01",
		JoinToken: "cluster-secret-42",
	}); !errors.Is(err, ErrMissingEndpoint) {
		t.Fatalf("expected ErrMissingEndpoint, got %v", err)
	}

	// Valid registration mints a node token.
	resp, err := reg.RegisterNode(model.RegisterNodeRequest{
		NodeID:    "mac-01",
		JoinToken: "cluster-secret-42",
		Region:    "us-west",
		DC:        "dc-a",
		Endpoint:  "http://10.0.1.11:7654",
		Capacity:  model.NodeCapacity{TotalVcpus: 24, TotalMemoryMB: 131072, FreeMemoryMB: 98304, MaxVms: 40},
	})
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}
	if resp.NodeToken == "" {
		t.Fatalf("unexpected register response: %+v", resp)
	}

	// Heartbeat with wrong node token fails.
	if _, err := reg.Heartbeat(model.HeartbeatRequest{
		NodeID:    "mac-01",
		NodeToken: "bad-token",
	}); !errors.Is(err, ErrInvalidNodeToken) {
		t.Fatalf("expected ErrInvalidNodeToken, got %v", err)
	}

	// Advance 20s -> Suspect.
	now = now.Add(20 * time.Second)
	n, _ := reg.GetNode("mac-01")
	if n.State != model.NodeStateSuspect {
		t.Fatalf("expected suspect after 20s, got %s", n.State)
	}

	// Advance another 30s (50s total) -> Dead.
	now = now.Add(30 * time.Second)
	n, _ = reg.GetNode("mac-01")
	if n.State != model.NodeStateDead {
		t.Fatalf("expected dead after 50s, got %s", n.State)
	}

	// Fresh heartbeat brings node back to Ready and reconciles VMs.
	hb, err := reg.Heartbeat(model.HeartbeatRequest{
		NodeID:    "mac-01",
		NodeToken: resp.NodeToken,
		Capacity:  model.NodeCapacity{TotalVcpus: 24, TotalMemoryMB: 131072, FreeMemoryMB: 90000, MaxVms: 40, RunningVms: 1},
		Vms: []model.VmSummary{
			{ID: "vm-alpha", State: "running", Image: "macos-26.5"},
		},
	})
	if err != nil || hb.State != model.NodeStateReady {
		t.Fatalf("heartbeat recovery failed: resp=%+v err=%v", hb, err)
	}
	p, ok := reg.Placements().Get("vm-alpha")
	if !ok || p.NodeID != "mac-01" {
		t.Fatalf("expected vm-alpha placement on mac-01, got ok=%v p=%+v", ok, p)
	}

	// Drain sets Draining while keeping placement intact.
	drained, err := reg.SetDraining("mac-01", true)
	if err != nil || drained.State != model.NodeStateDraining {
		t.Fatalf("drain failed: %+v err=%v", drained, err)
	}
}

func TestCacheAffinityStrategyAndHardFilters(t *testing.T) {
	now := time.Now().UTC()
	reg := NewNodeRegistry(RegistryConfig{Now: func() time.Time { return now }}, nil)
	eng := NewEngine(reg, NewCacheAffinityStrategy())

	// Node A: cold cache, same DC, normal UMA, 2 GUI slots.
	_, _ = reg.RegisterNode(model.RegisterNodeRequest{
		NodeID:   "mac-cold-a",
		Region:   "us-west",
		DC:       "dc-a",
		Endpoint: "http://10.0.1.10:7654",
		Capacity: model.NodeCapacity{
			TotalVcpus: 24, TotalMemoryMB: 131072, FreeMemoryMB: 100000,
			MemoryPressure: model.MemoryPressureNormal, MaxVms: 40, RunningVms: 2,
			GuiMaxSlots: 2, GuiUsedSlots: 0,
		},
	})

	// Node B: warm nai-storaged cache (100% fill on sha256:base-265) via direct endpoint.
	_, _ = reg.RegisterNode(model.RegisterNodeRequest{
		NodeID:   "mac-warm-b",
		Region:   "us-east",
		DC:       "dc-b",
		Endpoint: "http://10.0.2.20:7654",
		Capacity: model.NodeCapacity{
			TotalVcpus: 24, TotalMemoryMB: 131072, FreeMemoryMB: 80000,
			MemoryPressure: model.MemoryPressureNormal, MaxVms: 40, RunningVms: 8,
			GuiMaxSlots: 0,
		},
		CachedLayers: []model.CachedLayer{
			{Digest: "sha256:base-265", BytesUsed: 8_000_000_000, TotalBytes: 8_000_000_000, Complete: true},
		},
	})

	// Node C: has local snapshot `snap-golden` but UMA pressure is CRITICAL -> MUST BE FILTERED OUT.
	_, _ = reg.RegisterNode(model.RegisterNodeRequest{
		NodeID:   "mac-crit-c",
		Region:   "us-west",
		DC:       "dc-a",
		Endpoint: "http://10.0.1.12:7654",
		Capacity: model.NodeCapacity{
			TotalVcpus: 24, TotalMemoryMB: 131072, FreeMemoryMB: 8000,
			MemoryPressure: model.MemoryPressureCritical, MaxVms: 40, RunningVms: 35,
		},
		LocalSnapshots: []model.SnapshotSummary{{ID: "snap-golden", Committed: true}},
	})

	// 1. Layer cache affinity: warm Node B (+35 cache) beats cold Node A even across regions!
	res, err := eng.Schedule(model.ScheduleRequest{
		LayerDigests: []string{"sha256:base-265"},
		MemoryMB:     4096,
		Vcpus:        4,
	})
	if err != nil {
		t.Fatalf("schedule failed: %v", err)
	}
	if res.NodeID != "mac-warm-b" || res.Endpoint != "http://10.0.2.20:7654" {
		t.Fatalf("expected warm mac-warm-b, got %+v", res)
	}

	// 2. Drain Node B -> hard filter skips B, picks A.
	_, _ = reg.SetDraining("mac-warm-b", true)
	res2, err := eng.Schedule(model.ScheduleRequest{
		LayerDigests: []string{"sha256:base-265"},
		MemoryMB:     4096,
	})
	if err != nil || res2.NodeID != "mac-cold-a" {
		t.Fatalf("expected fallback to mac-cold-a when B draining, got %+v err=%v", res2, err)
	}
	_, _ = reg.SetDraining("mac-warm-b", false)

	// 3. GUI request must select mac-cold-a (GuiMaxSlots=2) and skip mac-warm-b (GuiMaxSlots=0).
	guiRes, err := eng.Schedule(model.ScheduleRequest{
		LayerDigests: []string{"sha256:base-265"},
		GuiEnabled:   true,
	})
	if err != nil || guiRes.NodeID != "mac-cold-a" {
		t.Fatalf("expected GUI placement on mac-cold-a, got %+v err=%v", guiRes, err)
	}

	// 4. Snapshot on CRITICAL-pressure mac-crit-c is rejected; once pressure recovers to normal, C wins (+40).
	snapRes, err := eng.Schedule(model.ScheduleRequest{SnapshotID: "snap-golden"})
	if err != nil || snapRes.NodeID == "mac-crit-c" {
		t.Fatalf("critical-pressure node mac-crit-c must not be selected: %+v err=%v", snapRes, err)
	}
	_, _ = reg.Heartbeat(model.HeartbeatRequest{
		NodeID: "mac-crit-c",
		Capacity: model.NodeCapacity{
			TotalVcpus: 24, TotalMemoryMB: 131072, FreeMemoryMB: 64000,
			MemoryPressure: model.MemoryPressureNormal, MaxVms: 40, RunningVms: 10,
		},
	})
	snapRes2, err := eng.Schedule(model.ScheduleRequest{SnapshotID: "snap-golden"})
	if err != nil || snapRes2.NodeID != "mac-crit-c" {
		t.Fatalf("expected mac-crit-c after recovery for local snapshot, got %+v err=%v", snapRes2, err)
	}

	// 5. Intra-node fork pins strictly to source VM's host node.
	reg.Placements().Put(model.VmPlacement{
		VmID:     "vm-src-99",
		NodeID:   "mac-cold-a",
		Endpoint: "http://10.0.1.10:7654",
	})
	forkRes, err := eng.Schedule(model.ScheduleRequest{
		SourceVmID:   "vm-src-99",
		LayerDigests: []string{"sha256:base-265"}, // even though B has higher cache score!
	})
	if err != nil || forkRes.NodeID != "mac-cold-a" {
		t.Fatalf("fork must pin strictly to source node mac-cold-a, got %+v err=%v", forkRes, err)
	}

	// 6. UMA warn pressure (-25) + starting throttle (-5 * N) steers traffic away from overloaded warm node.
	_, _ = reg.Heartbeat(model.HeartbeatRequest{
		NodeID: "mac-warm-b",
		Capacity: model.NodeCapacity{
			TotalVcpus: 24, TotalMemoryMB: 131072, FreeMemoryMB: 20000,
			MemoryPressure: model.MemoryPressureWarn, MaxVms: 40, RunningVms: 12,
			VmStartingCount: 4, // -25 - 20 = -45 penalty outweighs +35 cache bonus!
		},
	})
	warnRes, err := eng.Schedule(model.ScheduleRequest{
		LayerDigests: []string{"sha256:base-265"},
		PreferDC:     "dc-a",
	})
	if err != nil || warnRes.NodeID == "mac-warm-b" {
		t.Fatalf("expected UMA warn + starting burst penalty to steer away from mac-warm-b, got %+v err=%v", warnRes, err)
	}
}

func TestSchedulerMetricsExposition(t *testing.T) {
	reg := NewNodeRegistry(RegistryConfig{}, nil)
	eng := NewEngine(reg, NewCacheAffinityStrategy())
	svc := NewService(reg, eng)
	svc.SetAPIKey("secret-sched-key")

	_, err := reg.RegisterNode(model.RegisterNodeRequest{
		NodeID:   "mac-obs-1",
		Region:   "us-west",
		DC:       "dc1",
		Endpoint: "http://10.0.0.10:7654",
		Capacity: model.NodeCapacity{
			TotalVcpus: 16, UsedVcpus: 4,
			TotalMemoryMB: 32768, FreeMemoryMB: 24576,
			MemoryPressure: model.MemoryPressureNormal,
			MaxVms:         20, RunningVms: 2, VmStartingCount: 1,
			StoragedUsedGB: 2.5, StoragedHitRatio: 0.9,
		},
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	// Trigger a successful and an error scheduling decision via HTTP.
	reqOK := httptest.NewRequest(http.MethodPost, "/internal/v1/schedule", bytes.NewBufferString(`{"vcpus":2,"memory_mb":2048}`))
	reqOK.Header.Set("X-API-Key", "secret-sched-key")
	recOK := httptest.NewRecorder()
	svc.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 schedule, got %d: %s", recOK.Code, recOK.Body.String())
	}

	reqErr := httptest.NewRequest(http.MethodPost, "/internal/v1/schedule", bytes.NewBufferString(`{"vcpus":999,"memory_mb":2048}`))
	reqErr.Header.Set("X-API-Key", "secret-sched-key")
	recErr := httptest.NewRecorder()
	svc.ServeHTTP(recErr, reqErr)
	if recErr.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 schedule error, got %d", recErr.Code)
	}

	// /metrics must be exempt from API key auth and include histograms + fleet gauges.
	recM := httptest.NewRecorder()
	svc.ServeHTTP(recM, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if recM.Code != http.StatusOK {
		t.Fatalf("expected 200 /metrics without auth, got %d", recM.Code)
	}
	body := recM.Body.String()
	for _, want := range []string{
		`nai_cluster_nodes{state="ready"} 1`,
		`nai_cluster_vcpus_total 16`,
		`nai_node_running_vms{node_id="mac-obs-1",region="us-west",dc="dc1"} 2`,
		`nai_node_storaged_hit_ratio{node_id="mac-obs-1"} 0.9`,
		`nai_scheduler_schedule_assignments_total{strategy="cache-affinity",status="ok"} 1`,
		`nai_scheduler_schedule_assignments_total{strategy="cache-affinity",status="error"} 1`,
		`nai_scheduler_schedule_duration_seconds_count{strategy="cache-affinity",status="ok"} 1`,
		`nai_scheduler_http_request_duration_seconds_count{method="POST",route="/internal/v1/schedule",status="200"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing metric %q in:\n%s", want, body)
		}
	}
}
