package gateway

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nai-virt/naiv/services/pkg/model"
	sched "github.com/nai-virt/naiv/services/scheduler"
)

// mockNode simulates a Mac host running nai-manager over direct HTTP (handling create, list,
// lifecycle start/stop, fork, SSE exec, WebSocket 101 upgrade, Mode A proxy, and CONNECT).
type mockNode struct {
	id          string
	requireAuth string
	server      *httptest.Server
	counter     atomic.Int32
	mu          sync.Mutex
	vms         map[string]map[string]any
}

func newMockNode(id, requireAuth string) *mockNode {
	m := &mockNode{
		id:          id,
		requireAuth: requireAuth,
		vms:         make(map[string]map[string]any),
	}
	m.server = httptest.NewServer(http.HandlerFunc(m.serveHTTP))
	return m
}

func (m *mockNode) Close() { m.server.Close() }

func (m *mockNode) serveHTTP(w http.ResponseWriter, r *http.Request) {
	// Support HTTP CONNECT for Mode A raw TCP tunneling (`CONNECT <vm_id>:<port>`).
	if r.Method == http.MethodConnect {
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = rw.Flush()
		_, _ = fmt.Fprintf(conn, "CONNECTED:%s:%s\n", m.id, r.Host)
		line, _ := bufio.NewReader(conn).ReadString('\n')
		_, _ = fmt.Fprintf(conn, "ECHO:%s", line)
		return
	}

	// Data-plane `/proxy/` routes do NOT require management API key; echo whether gateway leaked it.
	if strings.Contains(r.URL.Path, "/proxy/") {
		writeJSON(w, http.StatusOK, map[string]any{
			"served_by_node": m.id,
			"upstream_path":  r.URL.Path,
			"target_port":    r.Header.Get(HeaderTargetPort),
			"forwarded_host": r.Header.Get("X-Forwarded-Host"),
			"saw_api_key":    r.Header.Get(HeaderAPIKey) != "" || r.Header.Get("Authorization") != "",
		})
		return
	}

	// Enforce node-side API key on control-plane routes when configured (mirrors nai-manager --api-token).
	if m.requireAuth != "" {
		gotKey := r.Header.Get(HeaderAPIKey)
		gotBearer := extractBearer(r.Header.Get("Authorization"))
		if gotKey != m.requireAuth && gotBearer != m.requireAuth {
			writeJSONError(w, http.StatusUnauthorized, "node unauthorized")
			return
		}
	}

	switch {
	case r.URL.Path == "/v1/vms" && r.Method == http.MethodGet:
		m.mu.Lock()
		list := make([]map[string]any, 0, len(m.vms))
		for _, v := range m.vms {
			cp := make(map[string]any, len(v))
			for k, val := range v {
				cp[k] = val
			}
			list = append(list, cp)
		}
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, list)

	case r.URL.Path == "/v1/vms" && r.Method == http.MethodPost:
		raw, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(raw, &req)
		n := m.counter.Add(1)
		vmID := fmt.Sprintf("vm-%s-%d", m.id, n)
		if explicit, ok := req["vm_id"].(string); ok && explicit != "" {
			vmID = explicit
		}
		if cfg, ok := req["config"].(map[string]any); ok {
			if explicit, ok := cfg["vm_id"].(string); ok && explicit != "" {
				vmID = explicit
			}
		}
		entry := map[string]any{
			"id":        vmID,
			"vm_id":     vmID,
			"node_id":   m.id,
			"state":     "running",
			"body_size": len(raw),
		}
		m.mu.Lock()
		m.vms[vmID] = entry
		m.mu.Unlock()
		writeJSON(w, http.StatusCreated, entry)

	case strings.HasPrefix(r.URL.Path, "/v1/vms/") && strings.HasSuffix(r.URL.Path, "/stop") && r.Method == http.MethodPost:
		vmID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/vms/"), "/stop")
		m.mu.Lock()
		if v, ok := m.vms[vmID]; ok {
			v["state"] = "stopped"
		}
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"id": vmID, "state": "stopped"})

	case strings.HasPrefix(r.URL.Path, "/v1/vms/") && strings.HasSuffix(r.URL.Path, "/start") && r.Method == http.MethodPost:
		vmID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/vms/"), "/start")
		m.mu.Lock()
		if v, ok := m.vms[vmID]; ok {
			v["state"] = "running"
		}
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"id": vmID, "state": "running"})

	case strings.HasPrefix(r.URL.Path, "/v1/vms/") && strings.HasSuffix(r.URL.Path, "/fork") && r.Method == http.MethodPost:
		srcID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/vms/"), "/fork")
		m.mu.Lock()
		_, exists := m.vms[srcID]
		m.mu.Unlock()
		if !exists {
			writeJSONError(w, http.StatusNotFound, "source vm not on node "+m.id)
			return
		}
		n := m.counter.Add(1)
		childID := fmt.Sprintf("vm-%s-fork-%d", m.id, n)
		entry := map[string]any{
			"id":        childID,
			"vm_id":     childID,
			"parent_id": srcID,
			"node_id":   m.id,
			"state":     "running",
		}
		m.mu.Lock()
		m.vms[childID] = entry
		m.mu.Unlock()
		writeJSON(w, http.StatusCreated, entry)

	case strings.HasPrefix(r.URL.Path, "/v1/vms/") && strings.HasSuffix(r.URL.Path, "/exec/stream"):
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		_, _ = fmt.Fprintf(w, "data: exec-on-%s-step1\n\n", m.id)
		fl.Flush()
		_, _ = fmt.Fprintf(w, "data: exec-on-%s-done\n\n", m.id)
		fl.Flush()

	case strings.HasPrefix(r.URL.Path, "/v1/vms/") && strings.HasSuffix(r.URL.Path, "/exec") &&
		strings.EqualFold(r.Header.Get("Upgrade"), "websocket"):
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dummy\r\n\r\n")
		_ = rw.Flush()
		buf := make([]byte, 64)
		n, _ := rw.Read(buf)
		if n > 0 {
			_, _ = conn.Write(append([]byte("echo:"), buf[:n]...))
		}

	case strings.HasPrefix(r.URL.Path, "/v1/vms/") && r.Method == http.MethodDelete:
		vmID := strings.TrimPrefix(r.URL.Path, "/v1/vms/")
		m.mu.Lock()
		delete(m.vms, vmID)
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"deleted": vmID, "node_id": m.id})

	case strings.HasPrefix(r.URL.Path, "/v1/vms/") && r.Method == http.MethodGet:
		vmID := strings.TrimPrefix(r.URL.Path, "/v1/vms/")
		m.mu.Lock()
		v, ok := m.vms[vmID]
		m.mu.Unlock()
		if !ok {
			writeJSONError(w, http.StatusNotFound, "vm not found")
			return
		}
		writeJSON(w, http.StatusOK, v)

	default:
		http.NotFound(w, r)
	}
}

func TestEndToEndDirectClusterWithDoubleLayerAuthAndScatterGather(t *testing.T) {
	const (
		joinToken = "nai-test-join-token"
		apiKey    = "nai-cluster-api-key-secret"
	)
	authHdr := map[string]string{HeaderAPIKey: apiKey}

	reg := sched.NewNodeRegistry(sched.RegistryConfig{JoinToken: joinToken}, nil)
	schedSvc := sched.NewService(reg, sched.NewEngine(reg, sched.NewCacheAffinityStrategy()))
	gwServer := NewServer(NewDirectSchedulerClient(schedSvc), ServerConfig{
		ProxyDomains: []string{"vm.nai.local"},
		APIKey:       apiKey,
	})
	defer gwServer.Close()

	gwHTTP := httptest.NewServer(gwServer)
	defer gwHTTP.Close()
	gwAddr := strings.TrimPrefix(gwHTTP.URL, "http://")

	// Start two direct-LAN mock Mac nodes enforcing node-side API auth (same key as gateway).
	nodeA := newMockNode("mac-lan-a", apiKey)
	defer nodeA.Close()
	nodeB := newMockNode("mac-lan-b", apiKey)
	defer nodeB.Close()

	// 1. Verify control-plane auth rejects missing/wrong API key, while /healthz remains open.
	healthResp, _ := mustDo(t, http.MethodGet, gwHTTP.URL+"/healthz", nil, nil)
	if healthResp.StatusCode != http.StatusOK {
		t.Fatalf("expected /healthz 200 without auth, got %d", healthResp.StatusCode)
	}
	unauthResp, _ := mustDo(t, http.MethodGet, gwHTTP.URL+"/v1/vms", nil, nil)
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without API key on /v1/vms, got %d", unauthResp.StatusCode)
	}
	wrongKeyResp, _ := mustDo(t, http.MethodGet, gwHTTP.URL+"/v1/nodes", nil, map[string]string{HeaderAPIKey: "wrong"})
	if wrongKeyResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong API key on /v1/nodes, got %d", wrongKeyResp.StatusCode)
	}

	// 2. Register Node A (cold cache, GUI slots) and Node B (warm cache, local snapshot).
	//    Notice /v1/nodes/register authenticates via JoinToken, NOT APIKey.
	regA := mustPostJSON[model.RegisterNodeResponse](t, gwHTTP.URL+"/v1/nodes/register", model.RegisterNodeRequest{
		NodeID:    "mac-lan-a",
		JoinToken: joinToken,
		Region:    "us-west",
		DC:        "dc-lan",
		Endpoint:  nodeA.server.URL,
		Capacity: model.NodeCapacity{
			TotalVcpus: 24, TotalMemoryMB: 131072, FreeMemoryMB: 96000,
			MemoryPressure: model.MemoryPressureNormal, MaxVms: 40, RunningVms: 1,
			GuiMaxSlots: 2, GuiUsedSlots: 0,
		},
	})
	if regA.NodeToken == "" {
		t.Fatalf("expected minted node token for mac-lan-a")
	}

	mustPostJSON[model.RegisterNodeResponse](t, gwHTTP.URL+"/v1/nodes/register", model.RegisterNodeRequest{
		NodeID:    "mac-lan-b",
		JoinToken: joinToken,
		Region:    "eu-central",
		DC:        "dc-vpn",
		Endpoint:  nodeB.server.URL,
		Capacity: model.NodeCapacity{
			TotalVcpus: 24, TotalMemoryMB: 131072, FreeMemoryMB: 88000,
			MemoryPressure: model.MemoryPressureNormal, MaxVms: 40, RunningVms: 3,
		},
		CachedLayers: []model.CachedLayer{
			{Digest: "sha256:macos-265-base", BytesUsed: 8_000_000_000, TotalBytes: 8_000_000_000, Complete: true},
		},
		LocalSnapshots: []model.SnapshotSummary{
			{ID: "snap-xcode-17", Committed: true},
		},
	})

	// 3. Create VM requesting `sha256:macos-265-base` using Bearer auth: MUST land on warm mac-lan-b.
	bearerHdr := map[string]string{"Authorization": "Bearer " + apiKey}
	resp, body := mustDo(t, http.MethodPost, gwHTTP.URL+"/v1/vms", map[string]any{
		"image":         "ghcr.io/naios/macos:26.5",
		"layer_digests": []string{"sha256:macos-265-base"},
		"vcpus":         4,
		"memory_mb":     4096,
	}, bearerHdr)
	if resp.StatusCode != http.StatusCreated || resp.Header.Get(HeaderNodeID) != "mac-lan-b" {
		t.Fatalf("expected 201 create on mac-lan-b, got status=%d node=%s body=%s",
			resp.StatusCode, resp.Header.Get(HeaderNodeID), string(body))
	}
	vmWarmID := extractVmIDFromJSON(body)

	// 4. Create GUI VM via AgentENV `/sandboxes`: MUST land on mac-lan-a (only GUI node).
	respA, bodyA := mustDo(t, http.MethodPost, gwHTTP.URL+"/sandboxes", map[string]any{
		"image":     "ghcr.io/naios/macos:26.5",
		"gui":       true,
		"vcpus":     4,
		"memory_mb": 4096,
	}, authHdr)
	if respA.StatusCode != http.StatusCreated || respA.Header.Get(HeaderNodeID) != "mac-lan-a" {
		t.Fatalf("expected GUI sandbox on mac-lan-a, got status=%d node=%s body=%s",
			respA.StatusCode, respA.Header.Get(HeaderNodeID), string(bodyA))
	}
	vmLanID := extractVmIDFromJSON(bodyA)

	// 5. Real-time Scatter-Gather GET /v1/vms reflects live state immediately after /stop and /start!
	stopResp, _ := mustDo(t, http.MethodPost, gwHTTP.URL+"/v1/vms/"+vmWarmID+"/stop", nil, authHdr)
	if stopResp.StatusCode != http.StatusOK {
		t.Fatalf("stop failed: %d", stopResp.StatusCode)
	}
	listResp, listBody := mustDo(t, http.MethodGet, gwHTTP.URL+"/v1/vms", nil, authHdr)
	if listResp.StatusCode != http.StatusOK {
		t.Fatalf("scatter-gather list failed: %d %s", listResp.StatusCode, string(listBody))
	}
	var listWrap struct {
		Vms []map[string]any `json:"vms"`
	}
	if err := json.Unmarshal(listBody, &listWrap); err != nil || len(listWrap.Vms) != 2 {
		t.Fatalf("expected 2 live VMs from scatter-gather, got %s", string(listBody))
	}
	foundStopped := false
	for _, vm := range listWrap.Vms {
		if vm["id"] == vmWarmID && vm["state"] == "stopped" && vm["node_id"] == "mac-lan-b" {
			foundStopped = true
		}
	}
	if !foundStopped {
		t.Fatalf("scatter-gather GET /v1/vms did not reflect live stopped state for %s: %s", vmWarmID, string(listBody))
	}
	// Placement state in scheduler also updated immediately!
	if pl, ok := schedSvc.Registry().Placements().Get(vmWarmID); !ok || pl.State != "stopped" {
		t.Fatalf("expected placement state immediately synced to stopped, got ok=%v state=%q", ok, pl.State)
	}

	// 6. Fork `vmLanID` via `POST /v1/vms/{id}/fork`: MUST pin strictly to mac-lan-a.
	forkResp, forkBody := mustDo(t, http.MethodPost, gwHTTP.URL+"/v1/vms/"+vmLanID+"/fork", map[string]any{
		"layer_digests": []string{"sha256:macos-265-base"},
	}, authHdr)
	if forkResp.StatusCode != http.StatusCreated || forkResp.Header.Get(HeaderNodeID) != "mac-lan-a" {
		t.Fatalf("expected fork pinned on mac-lan-a, got status=%d node=%s body=%s",
			forkResp.StatusCode, forkResp.Header.Get(HeaderNodeID), string(forkBody))
	}

	// 7. Stream SSE `/v1/vms/{id}/exec/stream` across direct node connection.
	sseResp, sseBody := mustDo(t, http.MethodGet, gwHTTP.URL+"/v1/vms/"+vmWarmID+"/exec/stream", nil, authHdr)
	if sseResp.StatusCode != http.StatusOK || !strings.Contains(string(sseBody), "exec-on-mac-lan-b-done") {
		t.Fatalf("unexpected SSE response: status=%d body=%s", sseResp.StatusCode, string(sseBody))
	}

	// 8. Mode A HTTP subdomain data-plane proxy bypasses gateway API-key auth and does NOT leak it!
	reqProxy, _ := http.NewRequest(http.MethodGet, gwHTTP.URL+"/api/hello", nil)
	reqProxy.Host = fmt.Sprintf("8080-%s.vm.nai.local", vmWarmID)
	proxyResp, err := http.DefaultClient.Do(reqProxy)
	if err != nil {
		t.Fatalf("Mode A HTTP proxy failed: %v", err)
	}
	proxyBody, _ := io.ReadAll(proxyResp.Body)
	_ = proxyResp.Body.Close()
	if proxyResp.StatusCode != http.StatusOK ||
		!strings.Contains(string(proxyBody), `"served_by_node":"mac-lan-b"`) ||
		!strings.Contains(string(proxyBody), `"saw_api_key":false`) {
		t.Fatalf("unexpected Mode A HTTP proxy response: %d %s", proxyResp.StatusCode, string(proxyBody))
	}

	// 9. Mode A raw TCP `CONNECT 2222-<vmWarmID>.vm.nai.local:443`.
	rawConn, err := net.DialTimeout("tcp", gwAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial gateway for CONNECT failed: %v", err)
	}
	defer func() { _ = rawConn.Close() }()
	_ = rawConn.SetDeadline(time.Now().Add(5 * time.Second))
	connectTarget := fmt.Sprintf("2222-%s.vm.nai.local:443", vmWarmID)
	_, _ = fmt.Fprintf(rawConn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", connectTarget, connectTarget)
	br := bufio.NewReader(rawConn)
	connResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || connResp.StatusCode != http.StatusOK {
		t.Fatalf("Mode A CONNECT failed: resp=%v err=%v", connResp, err)
	}
	greeting, err := br.ReadString('\n')
	if err != nil || !strings.Contains(greeting, "CONNECTED:mac-lan-b:"+vmWarmID+":2222") {
		t.Fatalf("unexpected CONNECT greeting: %q err=%v", greeting, err)
	}
	_, _ = io.WriteString(rawConn, "ping-direct\n")
	echo, err := br.ReadString('\n')
	if err != nil || echo != "ECHO:ping-direct\n" {
		t.Fatalf("unexpected CONNECT echo: %q err=%v", echo, err)
	}

	// 10. WebSocket 101 Upgrade on GET /v1/vms/{id}/exec (with API key).
	wsConn, err := net.DialTimeout("tcp", gwAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial gateway ws: %v", err)
	}
	defer wsConn.Close()
	_ = wsConn.SetDeadline(time.Now().Add(3 * time.Second))
	reqRaw := fmt.Sprintf(
		"GET /v1/vms/%s/exec HTTP/1.1\r\nHost: %s\r\nX-API-Key: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
		vmWarmID, gwAddr, apiKey,
	)
	_, _ = io.WriteString(wsConn, reqRaw)
	wsBR := bufio.NewReader(wsConn)
	wsResp, err := http.ReadResponse(wsBR, &http.Request{Method: http.MethodGet})
	if err != nil || wsResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 Switching Protocols, got resp=%v err=%v", wsResp, err)
	}
	_, _ = io.WriteString(wsConn, "hello-pty")
	got := make([]byte, len("echo:hello-pty"))
	if _, err := io.ReadFull(wsBR, got); err != nil || string(got) != "echo:hello-pty" {
		t.Fatalf("unexpected WS echo: %q err=%v", string(got), err)
	}

	// 11. Lossless >64KiB create request body is NOT truncated by captureRequestBody!
	largePayload := map[string]any{
		"vm_id": "vm-large-body",
		"blob":  strings.Repeat("A", 128*1024),
	}
	largeBytes, _ := json.Marshal(largePayload)
	largeReq, _ := http.NewRequest(http.MethodPost, gwHTTP.URL+"/v1/vms", bytes.NewReader(largeBytes))
	largeReq.Header.Set("Content-Type", "application/json")
	largeReq.Header.Set(HeaderAPIKey, apiKey)
	largeResp, err := http.DefaultClient.Do(largeReq)
	if err != nil {
		t.Fatalf("large body create failed: %v", err)
	}
	largeRespBody, _ := io.ReadAll(largeResp.Body)
	_ = largeResp.Body.Close()
	if largeResp.StatusCode != http.StatusCreated || !strings.Contains(string(largeRespBody), fmt.Sprintf(`"body_size":%d`, len(largeBytes))) {
		t.Fatalf("large create body was truncated! expected body_size=%d got %d %s", len(largeBytes), largeResp.StatusCode, string(largeRespBody))
	}

	// 12. DELETE VM removes placement from cluster index.
	delResp, _ := mustDo(t, http.MethodDelete, gwHTTP.URL+"/v1/vms/"+vmWarmID, nil, authHdr)
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 delete, got %d", delResp.StatusCode)
	}
	afterGet, _ := mustDo(t, http.MethodGet, gwHTTP.URL+"/v1/vms/"+vmWarmID, nil, authHdr)
	if afterGet.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after deleting vm placement, got %d", afterGet.StatusCode)
	}
}

func TestExternalHTTPSchedulerStatusPreservationAndPartialScatterGather(t *testing.T) {
	const (
		joinToken = "ext-join"
		apiKey    = "ext-api-key"
	)
	reg := sched.NewNodeRegistry(sched.RegistryConfig{JoinToken: joinToken}, nil)
	schedSvc := sched.NewService(reg, nil)
	schedSvc.SetAPIKey(apiKey)
	schedHTTP := httptest.NewServer(schedSvc)
	defer schedHTTP.Close()

	gwServer := NewServer(NewHTTPSchedulerClient(schedHTTP.URL, apiKey), ServerConfig{
		APIKey:                 apiKey,
		ClusterListNodeTimeout: 500 * time.Millisecond,
	})
	defer gwServer.Close()
	gwHTTP := httptest.NewServer(gwServer)
	defer gwHTTP.Close()
	authHdr := map[string]string{HeaderAPIKey: apiKey}

	// 1. No nodes registered yet -> POST /v1/vms MUST return 503 Service Unavailable (NOT 502!).
	noNodeResp, _ := mustDo(t, http.MethodPost, gwHTTP.URL+"/v1/vms", map[string]any{"image": "macos:26.5"}, authHdr)
	if noNodeResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 from external scheduler when 0 nodes exist, got %d", noNodeResp.StatusCode)
	}

	// 2. Register with missing endpoint -> MUST return 400 Bad Request (NOT 502!).
	badRegResp, _ := mustDo(t, http.MethodPost, gwHTTP.URL+"/v1/nodes/register", model.RegisterNodeRequest{
		NodeID:    "mac-no-ep",
		JoinToken: joinToken,
	}, nil)
	if badRegResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing endpoint, got %d", badRegResp.StatusCode)
	}

	// 3. Register healthy node + one unreachable node; verify wrong heartbeat token returns 401 (NOT 502!).
	nodeGood := newMockNode("mac-good", apiKey)
	defer nodeGood.Close()
	mustPostJSON[model.RegisterNodeResponse](t, gwHTTP.URL+"/v1/nodes/register", model.RegisterNodeRequest{
		NodeID:    "mac-good",
		JoinToken: joinToken,
		Endpoint:  nodeGood.server.URL,
		Capacity:  model.NodeCapacity{TotalVcpus: 16, TotalMemoryMB: 65536, FreeMemoryMB: 48000, MaxVms: 20},
	})
	badHBResp, _ := mustDo(t, http.MethodPost, gwHTTP.URL+"/v1/nodes/heartbeat", model.HeartbeatRequest{
		NodeID:    "mac-good",
		NodeToken: "stale-or-wrong-token",
	}, nil)
	if badHBResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong node heartbeat token via external scheduler, got %d", badHBResp.StatusCode)
	}

	// Create 1 VM on mac-good.
	createResp, _ := mustDo(t, http.MethodPost, gwHTTP.URL+"/v1/vms", map[string]any{"vm_id": "vm-ext-1"}, authHdr)
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 create on mac-good, got %d", createResp.StatusCode)
	}

	// Register an unreachable node (closed server) to verify partial scatter-gather headers + strict mode!
	deadSrv := httptest.NewServer(http.NotFoundHandler())
	deadURL := deadSrv.URL
	deadSrv.Close()
	mustPostJSON[model.RegisterNodeResponse](t, gwHTTP.URL+"/v1/nodes/register", model.RegisterNodeRequest{
		NodeID:    "mac-down",
		JoinToken: joinToken,
		Endpoint:  deadURL,
		Capacity:  model.NodeCapacity{TotalVcpus: 8, TotalMemoryMB: 32768, FreeMemoryMB: 16000, MaxVms: 10},
	})

	// Default allow-partial=true returns mac-good's VM + unreachable node headers.
	partResp, partBody := mustDo(t, http.MethodGet, gwHTTP.URL+"/v1/vms", nil, authHdr)
	if partResp.StatusCode != http.StatusOK ||
		partResp.Header.Get(HeaderUnreachableNodeCount) != "1" ||
		partResp.Header.Get(HeaderUnreachableNodes) != "mac-down" ||
		!strings.Contains(string(partBody), "vm-ext-1") {
		t.Fatalf("unexpected partial scatter-gather: status=%d count=%q nodes=%q body=%s",
			partResp.StatusCode, partResp.Header.Get(HeaderUnreachableNodeCount),
			partResp.Header.Get(HeaderUnreachableNodes), string(partBody))
	}

	// Explicit X-Nai-Allow-Partial: false fails with 502.
	strictResp, _ := mustDo(t, http.MethodGet, gwHTTP.URL+"/v1/vms", nil, map[string]string{
		HeaderAPIKey:       apiKey,
		HeaderAllowPartial: "false",
	})
	if strictResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 with X-Nai-Allow-Partial: false, got %d", strictResp.StatusCode)
	}
}

func TestGatewayMilestone3ANestedConfigAndSnapshotFork(t *testing.T) {
	nodeSnap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/vms":
			writeJSON(w, http.StatusCreated, map[string]any{"vm_id": "vm-gui-1", "state": "created"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/snapshots/snap-golden/fork":
			writeJSON(w, http.StatusCreated, []map[string]any{
				{"vm_id": "fork-a", "state": "running"},
				{"vm_id": "fork-b", "state": "running"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/vms":
			writeJSON(w, http.StatusOK, []map[string]any{
				{"vm_id": "vm-gui-1", "state": "created", "vcpus": 4, "memory_mb": 8192, "gui_enabled": true},
				{"vm_id": "fork-a", "state": "running"},
				{"vm_id": "fork-b", "state": "running"},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/vms/"):
			writeJSON(w, http.StatusOK, map[string]any{"vm_id": strings.TrimPrefix(r.URL.Path, "/v1/vms/"), "node": "mac-snap"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer nodeSnap.Close()

	nodeNoGui := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/vms" {
			writeJSON(w, http.StatusOK, []map[string]any{})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"vm_id": "wrong-node"})
	}))
	defer nodeNoGui.Close()

	reg := sched.NewNodeRegistry(sched.RegistryConfig{}, nil)
	schedSvc := sched.NewService(reg, sched.NewEngine(reg, sched.NewCacheAffinityStrategy()))
	gw := NewServer(NewDirectSchedulerClient(schedSvc), ServerConfig{})
	defer gw.Close()
	gwHTTP := httptest.NewServer(gw)
	defer gwHTTP.Close()

	mustPostJSON[model.RegisterNodeResponse](t, gwHTTP.URL+"/v1/nodes/register", model.RegisterNodeRequest{
		NodeID:   "mac-snap",
		Endpoint: nodeSnap.URL,
		Capacity: model.NodeCapacity{
			TotalVcpus: 16, TotalMemoryMB: 65536, FreeMemoryMB: 48000, MaxVms: 20, GuiMaxSlots: 4,
		},
		LocalSnapshots: []model.SnapshotSummary{{ID: "snap-golden", Committed: true}},
	})
	mustPostJSON[model.RegisterNodeResponse](t, gwHTTP.URL+"/v1/nodes/register", model.RegisterNodeRequest{
		NodeID:   "mac-headless",
		Endpoint: nodeNoGui.URL,
		Capacity: model.NodeCapacity{
			TotalVcpus: 32, TotalMemoryMB: 131072, FreeMemoryMB: 120000, MaxVms: 40, GuiMaxSlots: 0,
		},
	})

	// 1. Nested Milestone 3A `config` with `display device` must land on mac-snap (only GUI node).
	resp, body := mustDo(t, http.MethodPost, gwHTTP.URL+"/v1/vms", map[string]any{
		"config": map[string]any{
			"vm_id":      "vm-gui-1",
			"image_id":   "macos-26.5",
			"cpus":       4,
			"memory_mib": 8192,
			"devices":    []map[string]string{{"type": "display"}},
		},
	}, nil)
	if resp.StatusCode != http.StatusCreated || resp.Header.Get(HeaderNodeID) != "mac-snap" {
		t.Fatalf("nested config GUI schedule failed: status=%d node=%s body=%s",
			resp.StatusCode, resp.Header.Get(HeaderNodeID), string(body))
	}

	// 2. POST /v1/snapshots/snap-golden/fork returns array of 2 VMs -> both placements recorded!
	forkResp, forkBody := mustDo(t, http.MethodPost, gwHTTP.URL+"/v1/snapshots/snap-golden/fork", map[string]any{
		"count": 2,
	}, nil)
	if forkResp.StatusCode != http.StatusCreated || forkResp.Header.Get(HeaderNodeID) != "mac-snap" {
		t.Fatalf("snapshot fork failed: status=%d node=%s body=%s",
			forkResp.StatusCode, forkResp.Header.Get(HeaderNodeID), string(forkBody))
	}
	for _, id := range []string{"fork-a", "fork-b"} {
		r, b := mustDo(t, http.MethodGet, gwHTTP.URL+"/v1/vms/"+id, nil, nil)
		if r.StatusCode != http.StatusOK || !strings.Contains(string(b), "mac-snap") {
			t.Fatalf("expected forked VM %s routed to mac-snap, got %d %s", id, r.StatusCode, string(b))
		}
	}

	// 3. GET /v1/system/info returns cluster totals.
	infoResp, infoBody := mustDo(t, http.MethodGet, gwHTTP.URL+"/v1/system/info", nil, nil)
	if infoResp.StatusCode != http.StatusOK || !strings.Contains(string(infoBody), `"nodes_total":2`) {
		t.Fatalf("GET /v1/system/info unexpected: %d %s", infoResp.StatusCode, string(infoBody))
	}

	// 4. Scatter-gather GET /v1/vms carries live node fields + enriched node_id.
	listResp, listBody := mustDo(t, http.MethodGet, gwHTTP.URL+"/v1/vms", nil, nil)
	if listResp.StatusCode != http.StatusOK ||
		!strings.Contains(string(listBody), `"vcpus":4`) ||
		!strings.Contains(string(listBody), `"memory_mb":8192`) ||
		!strings.Contains(string(listBody), `"gui_enabled":true`) ||
		!strings.Contains(string(listBody), `"node_id":"mac-snap"`) {
		t.Fatalf("GET /v1/vms missing expected scatter-gather fields: %d %s", listResp.StatusCode, string(listBody))
	}
}

func mustPostJSON[T any](t *testing.T, url string, payload any) T {
	t.Helper()
	resp, body := mustDo(t, http.MethodPost, url, payload, nil)
	if resp.StatusCode >= 300 {
		t.Fatalf("POST %s failed (%d): %s", url, resp.StatusCode, string(body))
	}
	var out T
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode response from %s: %v (body=%s)", url, err, string(body))
	}
	return out
}

func mustDo(t *testing.T, method, url string, payload any, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, url, err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	return resp, respBody
}
