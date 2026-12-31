package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/nai-virt/naiv/services/pkg/model"
	sched "github.com/nai-virt/naiv/services/scheduler"
)

func TestGatewayBuildContextAffinitySSECancelAndPruneFanout(t *testing.T) {
	var node1Builds, node2Builds atomic.Int32
	var node1Cancels atomic.Int32

	makeNode := func(name string, buildCounter *atomic.Int32, cancelCounter *atomic.Int32) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/v1/build/contexts" && r.Method == http.MethodPost:
				_, _ = io.ReadAll(r.Body)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"context_id":"ctx-123456","size_bytes":10,"sha256":"sha256:aaa"}`))
			case r.URL.Path == "/v1/build" && r.Method == http.MethodPost:
				buildCounter.Add(1)
				w.Header().Set("Content-Type", "text/event-stream")
				w.Header().Set(HeaderBuildID, "bld-999")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("event: started\ndata: {\"type\":\"started\",\"build_id\":\"bld-999\",\"total_steps\":1}\n\n"))
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				_, _ = w.Write([]byte("event: done\ndata: {\"type\":\"done\",\"summary\":{\"build_id\":\"bld-999\",\"image_names\":[\"app:v1\"],\"layer_count\":1,\"cache_hits\":1,\"steps_executed\":0,\"total_duration_ms\":5}}\n\n"))
			case r.URL.Path == "/v1/builds/bld-999" && r.Method == http.MethodDelete:
				if cancelCounter != nil {
					cancelCounter.Add(1)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"build_id":"bld-999","cancelled":true}`))
			case r.URL.Path == "/v1/builder/prune" && r.Method == http.MethodPost:
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"dry_run":false,"entries_removed":2,"layers_removed":1,"bytes_reclaimed":1024,"active_leases_skipped":0}`))
			default:
				http.NotFound(w, r)
			}
		}))
	}

	n1 := makeNode("mac-1", &node1Builds, &node1Cancels)
	defer n1.Close()
	n2 := makeNode("mac-2", &node2Builds, nil)
	defer n2.Close()

	reg := sched.NewNodeRegistry(sched.RegistryConfig{}, nil)
	svc := sched.NewService(reg, sched.NewEngine(reg, sched.NewCacheAffinityStrategy()))
	for _, item := range []struct {
		id  string
		url string
	}{
		{"mac-1", n1.URL},
		{"mac-2", n2.URL},
	} {
		if _, err := reg.RegisterNode(model.RegisterNodeRequest{
			NodeID:   item.id,
			Endpoint: item.url,
			Capacity: model.NodeCapacity{
				TotalVcpus:    16,
				TotalMemoryMB: 65536,
				FreeMemoryMB:  49152,
				MaxVms:        16,
			},
		}); err != nil {
			t.Fatalf("register %s: %v", item.id, err)
		}
	}

	gw := NewServer(NewDirectSchedulerClient(svc), ServerConfig{})
	defer gw.Close()
	gwSrv := httptest.NewServer(gw)
	defer gwSrv.Close()

	// 1. Upload build context explicitly pinned to mac-1
	req1, _ := http.NewRequest(http.MethodPost, gwSrv.URL+"/v1/build/contexts", strings.NewReader("tar-bytes!"))
	req1.Header.Set(HeaderTargetNode, "mac-1")
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatalf("upload context: %v", err)
	}
	defer resp1.Body.Close()
	if resp1.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d", resp1.StatusCode)
	}
	if resp1.Header.Get(HeaderNodeID) != "mac-1" {
		t.Fatalf("expected X-Nai-Node-Id=mac-1, got %q", resp1.Header.Get(HeaderNodeID))
	}

	// 2. Start build referencing context_id WITHOUT HeaderTargetNode -> MUST route to mac-1 via context affinity!
	req2, _ := http.NewRequest(http.MethodPost, gwSrv.URL+"/v1/build", bytes.NewReader([]byte(`{"context_id":"ctx-123456","tags":["app:v1"]}`)))
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("start build: %v", err)
	}
	sseBytes, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || !strings.Contains(string(sseBytes), "event: done") {
		t.Fatalf("unexpected SSE build response status=%d body=%s", resp2.StatusCode, string(sseBytes))
	}
	if node1Builds.Load() != 1 || node2Builds.Load() != 0 {
		t.Fatalf("context affinity failed: node1=%d node2=%d", node1Builds.Load(), node2Builds.Load())
	}

	// 3. Cancel build bld-999 -> MUST route to mac-1 via build affinity!
	req3, _ := http.NewRequest(http.MethodDelete, gwSrv.URL+"/v1/builds/bld-999", nil)
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatalf("cancel build: %v", err)
	}
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK || node1Cancels.Load() != 1 {
		t.Fatalf("cancel routing failed: status=%d cancels=%d", resp3.StatusCode, node1Cancels.Load())
	}

	// 4. Prune without target node -> aggregates across mac-1 and mac-2!
	req4, _ := http.NewRequest(http.MethodPost, gwSrv.URL+"/v1/builder/prune", strings.NewReader(`{"all":true}`))
	req4.Header.Set("Content-Type", "application/json")
	resp4, err := http.DefaultClient.Do(req4)
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	defer resp4.Body.Close()
	var pruneResp struct {
		EntriesRemoved int    `json:"entries_removed"`
		LayersRemoved  int    `json:"layers_removed"`
		BytesReclaimed uint64 `json:"bytes_reclaimed"`
	}
	if err := json.NewDecoder(resp4.Body).Decode(&pruneResp); err != nil {
		t.Fatalf("decode prune: %v", err)
	}
	if pruneResp.EntriesRemoved != 4 || pruneResp.LayersRemoved != 2 || pruneResp.BytesReclaimed != 2048 {
		t.Fatalf("unexpected aggregated prune totals: %+v", pruneResp)
	}
}
