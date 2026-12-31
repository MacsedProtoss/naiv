package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/nai-virt/naiv/services/pkg/model"
	sched "github.com/nai-virt/naiv/services/scheduler"
)

func TestGatewayMetricsAndNodeStorageProxy(t *testing.T) {
	var storageCalls atomic.Int32
	nodeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(HeaderAPIKey) != "node-secret" {
			http.Error(w, "missing node api key", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/v1/storage/cached" {
			storageCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"layers":[{"digest":"sha256:abc","complete":true}],"cache_bytes":1024}`))
			return
		}
		if r.URL.Path == "/v1/vms" && r.Method == http.MethodPost {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"vm-obs-1","state":"running"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer nodeSrv.Close()

	reg := sched.NewNodeRegistry(sched.RegistryConfig{}, nil)
	svc := sched.NewService(reg, sched.NewEngine(reg, sched.NewCacheAffinityStrategy()))
	_, err := reg.RegisterNode(model.RegisterNodeRequest{
		NodeID:   "mac-gw-1",
		Region:   "us-west",
		DC:       "dc1",
		Endpoint: nodeSrv.URL,
		Capacity: model.NodeCapacity{
			TotalVcpus: 16, UsedVcpus: 2,
			TotalMemoryMB: 32768, FreeMemoryMB: 28000,
			MemoryPressure: model.MemoryPressureNormal,
			MaxVms:         20, RunningVms: 1,
		},
	})
	if err != nil {
		t.Fatalf("register node: %v", err)
	}

	gw := NewServer(NewDirectSchedulerClient(svc), ServerConfig{
		APIKey:     "client-secret",
		NodeAPIKey: "node-secret",
	})
	defer gw.Close()

	// 1. Proxy GET /v1/nodes/{id}/storage/cached with client API key.
	reqCache := httptest.NewRequest(http.MethodGet, "/v1/nodes/mac-gw-1/storage/cached", nil)
	reqCache.Header.Set(HeaderAPIKey, "client-secret")
	recCache := httptest.NewRecorder()
	gw.ServeHTTP(recCache, reqCache)
	if recCache.Code != http.StatusOK || storageCalls.Load() != 1 {
		t.Fatalf("expected 200 storage cached proxy, got %d body=%s", recCache.Code, recCache.Body.String())
	}
	if !strings.Contains(recCache.Body.String(), "sha256:abc") {
		t.Fatalf("unexpected storage cached response: %s", recCache.Body.String())
	}

	// 2. Create a VM through gateway to populate upstream proxy + scheduler + HTTP histograms.
	reqCreate := httptest.NewRequest(http.MethodPost, "/v1/vms", strings.NewReader(`{"image":"ubuntu","vcpus":2,"memory_mb":2048}`))
	reqCreate.Header.Set(HeaderAPIKey, "client-secret")
	recCreate := httptest.NewRecorder()
	gw.ServeHTTP(recCreate, reqCreate)
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("expected 201 create, got %d body=%s", recCreate.Code, recCreate.Body.String())
	}

	// 3. Public GET /metrics must succeed without API key and expose fleet + scheduler + gateway series.
	recM := httptest.NewRecorder()
	gw.ServeHTTP(recM, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if recM.Code != http.StatusOK {
		t.Fatalf("expected 200 /metrics without auth, got %d", recM.Code)
	}
	body := recM.Body.String()
	for _, want := range []string{
		`nai_cluster_nodes{state="ready"} 1`,
		`nai_cluster_placements 1`,
		`nai_scheduler_schedule_assignments_total{strategy="cache-affinity",status="ok"} 1`,
		`nai_gateway_http_request_duration_seconds_count{method="POST",route="/v1/vms",route_source="control_plane",status="201"} 1`,
		`nai_gateway_http_request_duration_seconds_count{method="GET",route="/v1/nodes/{id}/storage/cached",route_source="control_plane",status="200"} 1`,
		`nai_gateway_upstream_proxy_duration_seconds_count{route="/v1/vms",status="201"} 1`,
		`nai_gateway_scheduler_call_duration_seconds_count{op="schedule",status="ok"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing expected metric %q in:\n%s", want, body)
		}
	}
}

func TestGatewayBatchVmMetricsAggregationAndFallback(t *testing.T) {
	// Node A supports native batch endpoint `GET /v1/vms/metrics?vm_ids=...`.
	var nodeABatchCalls atomic.Int32
	nodeA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/vms/metrics" {
			nodeABatchCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"vms":{"vm-a1":{"vm_id":"vm-a1","samples":[{"cpu_percent":12.5}]},"vm-a2":{"vm_id":"vm-a2","samples":[{"cpu_percent":25.0}]}}}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer nodeA.Close()

	// Node B simulates an older node (404 on batch) and only serves single-VM `/v1/vms/{id}/metrics`.
	var nodeBSingleCalls atomic.Int32
	nodeB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/vms/vm-b1/metrics" {
			nodeBSingleCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"vm_id":"vm-b1","samples":[{"cpu_percent":42.0}]}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer nodeB.Close()

	// Node C is closed (unreachable) to verify partial vs strict failure behavior.
	nodeC := httptest.NewServer(http.NotFoundHandler())
	nodeCURL := nodeC.URL
	nodeC.Close()

	reg := sched.NewNodeRegistry(sched.RegistryConfig{}, nil)
	svc := sched.NewService(reg, nil)
	for _, n := range []struct {
		id, url string
	}{
		{"node-a", nodeA.URL},
		{"node-b", nodeB.URL},
		{"node-c", nodeCURL},
	} {
		_, err := reg.RegisterNode(model.RegisterNodeRequest{
			NodeID:   n.id,
			Endpoint: n.url,
			Capacity: model.NodeCapacity{TotalVcpus: 8, TotalMemoryMB: 16384, FreeMemoryMB: 8192, MemoryPressure: model.MemoryPressureNormal},
		})
		if err != nil {
			t.Fatalf("register %s: %v", n.id, err)
		}
	}
	reg.Placements().Put(model.VmPlacement{VmID: "vm-a1", NodeID: "node-a", Endpoint: nodeA.URL})
	reg.Placements().Put(model.VmPlacement{VmID: "vm-a2", NodeID: "node-a", Endpoint: nodeA.URL})
	reg.Placements().Put(model.VmPlacement{VmID: "vm-b1", NodeID: "node-b", Endpoint: nodeB.URL})
	reg.Placements().Put(model.VmPlacement{VmID: "vm-c1", NodeID: "node-c", Endpoint: nodeCURL})

	gw := NewServer(NewDirectSchedulerClient(svc), ServerConfig{})
	defer gw.Close()

	// 1. Native `/v1/vms/metrics?vm_ids=...` fans out across Node A (1 batch call) + Node B (fallback) + ignores unknown VM.
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/vms/metrics?vm_ids=vm-a1,vm-a2,vm-b1,vm-missing", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 batch metrics, got %d: %s", rec.Code, rec.Body.String())
	}
	if nodeABatchCalls.Load() != 1 || nodeBSingleCalls.Load() != 1 {
		t.Fatalf("expected 1 batch call on nodeA and 1 fallback call on nodeB, got %d / %d", nodeABatchCalls.Load(), nodeBSingleCalls.Load())
	}
	var nativeResp struct {
		Vms map[string]map[string]any `json:"vms"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &nativeResp); err != nil {
		t.Fatalf("unmarshal native response: %v", err)
	}
	if len(nativeResp.Vms) != 3 || nativeResp.Vms["vm-a1"] == nil || nativeResp.Vms["vm-a2"] == nil || nativeResp.Vms["vm-b1"] == nil {
		t.Fatalf("expected 3 VMs in batch metrics, got %+v", nativeResp.Vms)
	}

	// 2. AgentENV alias `/sandboxes/metrics?sandbox_ids=...` returns `{"sandboxes": {...}}`.
	recE2B := httptest.NewRecorder()
	gw.ServeHTTP(recE2B, httptest.NewRequest(http.MethodGet, "/sandboxes/metrics?sandbox_ids=vm-a1,vm-b1", nil))
	if recE2B.Code != http.StatusOK {
		t.Fatalf("expected 200 /sandboxes/metrics, got %d: %s", recE2B.Code, recE2B.Body.String())
	}
	var e2bResp struct {
		Sandboxes map[string]map[string]any `json:"sandboxes"`
	}
	if err := json.Unmarshal(recE2B.Body.Bytes(), &e2bResp); err != nil {
		t.Fatalf("unmarshal /sandboxes/metrics: %v", err)
	}
	if len(e2bResp.Sandboxes) != 2 {
		t.Fatalf("expected 2 sandboxes, got %+v", e2bResp.Sandboxes)
	}

	// 3. Invalid inputs rejected with 400 (missing, duplicate, whitespace).
	for _, bad := range []string{
		"/v1/vms/metrics",
		"/v1/vms/metrics?vm_ids=",
		"/v1/vms/metrics?vm_ids=vm-a1,vm-a1",
		"/v1/vms/metrics?vm_ids=vm-a1,%20vm-b1",
	} {
		rBad := httptest.NewRecorder()
		gw.ServeHTTP(rBad, httptest.NewRequest(http.MethodGet, bad, nil))
		if rBad.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d", bad, rBad.Code)
		}
	}

	// 4. Unreachable node fails closed (502) by default, succeeds with partial headers when X-Nai-Allow-Partial: true.
	recFail := httptest.NewRecorder()
	gw.ServeHTTP(recFail, httptest.NewRequest(http.MethodGet, "/v1/vms/metrics?vm_ids=vm-a1,vm-c1", nil))
	if recFail.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on unreachable node, got %d", recFail.Code)
	}

	reqPartial := httptest.NewRequest(http.MethodGet, "/v1/vms/metrics?vm_ids=vm-a1,vm-c1", nil)
	reqPartial.Header.Set(HeaderAllowPartial, "true")
	recPartial := httptest.NewRecorder()
	gw.ServeHTTP(recPartial, reqPartial)
	if recPartial.Code != http.StatusOK {
		t.Fatalf("expected 200 with allow-partial, got %d: %s", recPartial.Code, recPartial.Body.String())
	}
	if recPartial.Header().Get(HeaderUnreachableNodes) != "node-c" {
		t.Fatalf("expected unreachable header node-c, got %q", recPartial.Header().Get(HeaderUnreachableNodes))
	}
}
