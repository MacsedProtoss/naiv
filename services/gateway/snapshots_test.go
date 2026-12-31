package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/nai-virt/naiv/services/pkg/model"
	sched "github.com/nai-virt/naiv/services/scheduler"
)

func TestGatewaySnapshotLifecycleAffinityPruneAndTasks(t *testing.T) {
	var mu sync.Mutex
	var n1Calls, n2Calls []string

	mockNode := func(nodeID string, calls *[]string, pruned []string, reclaimedBytes uint64) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			*calls = append(*calls, r.Method+" "+r.URL.Path)
			mu.Unlock()
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/healthz":
				writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
			case r.Method == http.MethodPost && r.URL.Path == "/v1/vms":
				writeJSON(w, http.StatusCreated, map[string]any{"vm_id": "vm-snap-src", "state": "running"})
			case r.Method == http.MethodPost && r.URL.Path == "/v1/vms/vm-snap-src/snapshots":
				// Newly created snapshot before next 5s heartbeat!
				writeJSON(w, http.StatusCreated, map[string]any{"snapshot_id": "snap-fresh-1", "ok": true})
			case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/snapshots/"):
				id := strings.TrimPrefix(r.URL.Path, "/v1/snapshots/")
				writeJSON(w, http.StatusOK, map[string]any{"snapshot_id": id, "node": nodeID})
			case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/snapshots/"):
				id := strings.TrimPrefix(r.URL.Path, "/v1/snapshots/")
				writeJSON(w, http.StatusOK, map[string]any{"snapshot_id": id, "deleted": true, "node": nodeID})
			case r.Method == http.MethodPost && r.URL.Path == "/v1/snapshots/snap-fresh-1/promote":
				writeJSON(w, http.StatusAccepted, map[string]any{"task_id": "task-promote-1"})
			case r.Method == http.MethodGet && r.URL.Path == "/v1/tasks/task-promote-1":
				writeJSON(w, http.StatusOK, map[string]any{"task_id": "task-promote-1", "status": "succeeded", "node": nodeID})
			case r.Method == http.MethodGet && r.URL.Path == "/v1/tasks/task-promote-1/events":
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "event: task\ndata: {\"task_id\":\"task-promote-1\",\"status\":\"succeeded\"}\n\n")
			case r.Method == http.MethodPost && r.URL.Path == "/v1/snapshots/prune":
				writeJSON(w, http.StatusOK, gcReport{
					DryRun:            false,
					Scanned:           2,
					LiveLeased:        []string{},
					ReferencedByChild: []string{},
					Reclaimed:         pruned,
					BytesReclaimed:    reclaimedBytes,
				})
			default:
				writeJSONError(w, http.StatusNotFound, "unmocked: "+r.Method+" "+r.URL.Path)
			}
		}))
	}

	node1 := mockNode("mac-1", &n1Calls, []string{"orphan-a"}, 1024)
	defer node1.Close()
	node2 := mockNode("mac-2", &n2Calls, []string{"orphan-b"}, 2048)
	defer node2.Close()

	reg := sched.NewNodeRegistry(sched.RegistryConfig{JoinToken: "join-tok"}, nil)
	schedSvc := sched.NewService(reg, sched.NewEngine(reg, sched.NewCacheAffinityStrategy()))
	gw := NewServer(NewDirectSchedulerClient(schedSvc), ServerConfig{APIKey: "api-tok"})

	register := func(id, ep string, snaps []model.SnapshotSummary) {
		body, _ := json.Marshal(model.RegisterNodeRequest{
			NodeID:    id,
			Endpoint:  ep,
			JoinToken: "join-tok",
			Capacity: model.NodeCapacity{
				TotalVcpus: 16, TotalMemoryMB: 32768, FreeMemoryMB: 24576, MaxVms: 16, MemoryPressure: model.MemoryPressureNormal,
			},
		})
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/nodes/register", bytes.NewReader(body)))
		if rec.Code != http.StatusOK {
			t.Fatalf("register %s failed: %d %s", id, rec.Code, rec.Body.String())
		}
		var regResp model.RegisterNodeResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &regResp)
		hbBody, _ := json.Marshal(model.HeartbeatRequest{
			NodeID:         id,
			NodeToken:      regResp.NodeToken,
			Capacity:       model.NodeCapacity{TotalVcpus: 16, TotalMemoryMB: 32768, FreeMemoryMB: 24576, MaxVms: 16, MemoryPressure: model.MemoryPressureNormal},
			LocalSnapshots: snaps,
		})
		hbRec := httptest.NewRecorder()
		gw.ServeHTTP(hbRec, httptest.NewRequest(http.MethodPost, "/v1/nodes/heartbeat", bytes.NewReader(hbBody)))
		if hbRec.Code != http.StatusOK {
			t.Fatalf("heartbeat %s failed: %d", id, hbRec.Code)
		}
	}

	register("mac-1", node1.URL, []model.SnapshotSummary{{ID: "snap-dup", Name: "snap-dup"}, {ID: "snap-only-1"}})
	register("mac-2", node2.URL, []model.SnapshotSummary{{ID: "snap-dup", Name: "snap-dup"}})

	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer api-tok")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, req)
		return rec
	}

	// 1. Create VM pinned to mac-1, then create `snap-fresh-1` (NOT yet in heartbeat!).
	rCreate := doReq(http.MethodPost, "/v1/vms", `{"config":{"vm_id":"vm-snap-src","cpus":2,"memory_mib":2048},"prefer_node_id":"mac-1"}`)
	if rCreate.Code != http.StatusCreated {
		t.Fatalf("create vm: %d %s", rCreate.Code, rCreate.Body.String())
	}
	rSnap := doReq(http.MethodPost, "/v1/vms/vm-snap-src/snapshots", `{"snapshot_id":"snap-fresh-1"}`)
	if rSnap.Code != http.StatusCreated {
		t.Fatalf("create snap: %d %s", rSnap.Code, rSnap.Body.String())
	}

	// 2. Immediately inspect `snap-fresh-1` BEFORE any heartbeat — hits `snap:` affinity on mac-1!
	rInspect := doReq(http.MethodGet, "/v1/snapshots/snap-fresh-1", "")
	if rInspect.Code != http.StatusOK || !strings.Contains(rInspect.Body.String(), `"node":"mac-1"`) {
		t.Fatalf("inspect fresh snap: %d %s", rInspect.Code, rInspect.Body.String())
	}

	// 3. Promote `snap-fresh-1` -> returns 202 task_id, and `/v1/tasks/{id}` + `/events` SSE route to mac-1!
	rProm := doReq(http.MethodPost, "/v1/snapshots/snap-fresh-1/promote", `{}`)
	if rProm.Code != http.StatusAccepted {
		t.Fatalf("promote: %d %s", rProm.Code, rProm.Body.String())
	}
	rTask := doReq(http.MethodGet, "/v1/tasks/task-promote-1", "")
	if rTask.Code != http.StatusOK || !strings.Contains(rTask.Body.String(), `"node":"mac-1"`) {
		t.Fatalf("get task: %d %s", rTask.Code, rTask.Body.String())
	}
	rTaskSSE := doReq(http.MethodGet, "/v1/tasks/task-promote-1/events", "")
	if rTaskSSE.Code != http.StatusOK || !strings.Contains(rTaskSSE.Body.String(), "task-promote-1") {
		t.Fatalf("task events SSE: %d %s", rTaskSSE.Code, rTaskSSE.Body.String())
	}

	// 4. Delete `snap-fresh-1` -> routes to mac-1.
	rDel := doReq(http.MethodDelete, "/v1/snapshots/snap-fresh-1?force=true", "")
	if rDel.Code != http.StatusOK || !strings.Contains(rDel.Body.String(), `"deleted":true`) {
		t.Fatalf("delete snap: %d %s", rDel.Code, rDel.Body.String())
	}

	// 5. Ambiguous snapshot on both mac-1 and mac-2 without `--node` -> 409 Conflict; with `?node_id=mac-2` -> 200 on mac-2!
	rAmb := doReq(http.MethodDelete, "/v1/snapshots/snap-dup", "")
	if rAmb.Code != http.StatusConflict {
		t.Fatalf("expected 409 for ambiguous snap-dup, got %d %s", rAmb.Code, rAmb.Body.String())
	}
	rDisamb := doReq(http.MethodDelete, "/v1/snapshots/snap-dup?node_id=mac-2", "")
	if rDisamb.Code != http.StatusOK || !strings.Contains(rDisamb.Body.String(), `"node":"mac-2"`) {
		t.Fatalf("disambiguated delete failed: %d %s", rDisamb.Code, rDisamb.Body.String())
	}

	// 6. `POST /v1/snapshots/prune` fans out across both mac-1 & mac-2 and aggregates GcReport!
	rPrune := doReq(http.MethodPost, "/v1/snapshots/prune", `{"dry_run":false}`)
	if rPrune.Code != http.StatusOK {
		t.Fatalf("prune: %d %s", rPrune.Code, rPrune.Body.String())
	}
	var rep gcReport
	if err := json.Unmarshal(rPrune.Body.Bytes(), &rep); err != nil {
		t.Fatalf("decode prune report: %v", err)
	}
	if rep.Scanned != 4 || rep.BytesReclaimed != 3072 || len(rep.Reclaimed) != 2 {
		t.Fatalf("unexpected aggregated gcReport: %+v", rep)
	}
}
