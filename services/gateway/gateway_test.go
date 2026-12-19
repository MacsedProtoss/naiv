package gateway

import (
	"bufio"
	"bytes"
	"context"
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

	"github.com/naios/nai/services/pkg/model"
	"github.com/naios/nai/services/pkg/tunnel"
	sched "github.com/naios/nai/services/scheduler"
)

// mockNode simulates a Mac host running nai-manager (handling create, fork, SSE exec, Mode A proxy, and CONNECT).
type mockNode struct {
	id      string
	server  *httptest.Server
	counter atomic.Int32
	mu      sync.Mutex
	vms     map[string]string
}

func newMockNode(id string) *mockNode {
	m := &mockNode{
		id:  id,
		vms: make(map[string]string),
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
		// Echo greeting + client line to verify full duplex raw TCP over CONNECT (even over yamux!).
		_, _ = fmt.Fprintf(conn, "CONNECTED:%s:%s\n", m.id, r.Host)
		line, _ := bufio.NewReader(conn).ReadString('\n')
		_, _ = fmt.Fprintf(conn, "ECHO:%s", line)
		return
	}

	switch {
	case r.URL.Path == "/v1/vms" && r.Method == http.MethodPost:
		n := m.counter.Add(1)
		vmID := fmt.Sprintf("vm-%s-%d", m.id, n)
		m.mu.Lock()
		m.vms[vmID] = "running"
		m.mu.Unlock()
		writeJSON(w, http.StatusCreated, map[string]any{
			"id":      vmID,
			"node_id": m.id,
			"state":   "running",
		})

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
		m.mu.Lock()
		m.vms[childID] = "running"
		m.mu.Unlock()
		writeJSON(w, http.StatusCreated, map[string]any{
			"id":        childID,
			"parent_id": srcID,
			"node_id":   m.id,
			"state":     "running",
		})

	case strings.HasPrefix(r.URL.Path, "/v1/vms/") && strings.HasSuffix(r.URL.Path, "/exec/stream"):
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		_, _ = fmt.Fprintf(w, "data: exec-on-%s-step1\n\n", m.id)
		fl.Flush()
		_, _ = fmt.Fprintf(w, "data: exec-on-%s-done\n\n", m.id)
		fl.Flush()

	case strings.Contains(r.URL.Path, "/proxy/"):
		writeJSON(w, http.StatusOK, map[string]any{
			"served_by_node": m.id,
			"upstream_path":  r.URL.Path,
			"target_port":    r.Header.Get(HeaderTargetPort),
			"forwarded_host": r.Header.Get("X-Forwarded-Host"),
		})

	case strings.HasPrefix(r.URL.Path, "/v1/vms/") && r.Method == http.MethodDelete:
		vmID := strings.TrimPrefix(r.URL.Path, "/v1/vms/")
		m.mu.Lock()
		delete(m.vms, vmID)
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"deleted": vmID, "node_id": m.id})

	case strings.HasPrefix(r.URL.Path, "/v1/vms/") && r.Method == http.MethodGet:
		vmID := strings.TrimPrefix(r.URL.Path, "/v1/vms/")
		writeJSON(w, http.StatusOK, map[string]any{"id": vmID, "node_id": m.id, "state": "running"})

	default:
		http.NotFound(w, r)
	}
}

func TestEndToEndMixedDirectAndReverseTunnelCluster(t *testing.T) {
	const joinToken = "nai-test-join-token"

	// 1. Boot standalone nai-scheduler and nai-gateway wired together via HTTP (plus Direct client test coverage).
	reg := sched.NewNodeRegistry(sched.RegistryConfig{JoinToken: joinToken}, nil)
	schedSvc := sched.NewService(reg, sched.NewEngine(reg, sched.NewCacheAffinityStrategy()))
	gwServer := NewServer(NewDirectSchedulerClient(schedSvc), ServerConfig{
		ProxyDomains: []string{"vm.nai.local"},
	})
	defer gwServer.Close()

	gwHTTP := httptest.NewServer(gwServer)
	defer gwHTTP.Close()
	gwAddr := strings.TrimPrefix(gwHTTP.URL, "http://")

	// 2. Start two mock Mac nodes:
	//    - Node A (`mac-lan-a`): same-DC direct HTTP endpoint, cold cache, has GUI slots.
	//    - Node B (`mac-nat-b`): cross-DC NAT Mac behind firewall -> NO endpoint advertised,
	//      reaches gateway strictly via outbound yamux reverse tunnel, warm OverlayBD cache (`sha256:macos-265-base`)!
	nodeA := newMockNode("mac-lan-a")
	defer nodeA.Close()
	nodeB := newMockNode("mac-nat-b")
	defer nodeB.Close()

	// Register Node A (direct LAN) via gateway `/v1/nodes/register`.
	regA := mustPostJSON[model.RegisterNodeResponse](t, gwHTTP.URL+"/v1/nodes/register", model.RegisterNodeRequest{
		NodeID:    "mac-lan-a",
		JoinToken: joinToken,
		Region:    "us-west",
		DC:        "dc-lan",
		Endpoint:  nodeA.server.URL,
		Transport: model.TransportDirect,
		Capacity: model.NodeCapacity{
			TotalVcpus: 24, TotalMemoryMB: 131072, FreeMemoryMB: 96000,
			MemoryPressure: model.MemoryPressureNormal, MaxVms: 40, RunningVms: 1,
			GuiMaxSlots: 2, GuiUsedSlots: 0,
		},
	})
	if regA.NodeToken == "" {
		t.Fatalf("expected minted node token for mac-lan-a")
	}

	// Register Node B (NAT reverse-tunnel, no endpoint!) via gateway `/v1/nodes/register`.
	regB := mustPostJSON[model.RegisterNodeResponse](t, gwHTTP.URL+"/v1/nodes/register", model.RegisterNodeRequest{
		NodeID:    "mac-nat-b",
		JoinToken: joinToken,
		Region:    "eu-central",
		DC:        "dc-nat",
		Transport: model.TransportReverseTunnel,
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

	// Launch Node B's outbound yamux reverse-tunnel agent dialing gwAddr using its minted NodeToken!
	tunnelCtx, tunnelCancel := context.WithCancel(context.Background())
	defer tunnelCancel()
	go func() {
		_ = tunnel.RunAgent(tunnelCtx, tunnel.AgentConfig{
			GatewayAddr:     gwAddr,
			NodeID:          "mac-nat-b",
			Token:           regB.NodeToken,
			LocalTargetAddr: strings.TrimPrefix(nodeB.server.URL, "http://"),
		})
	}()

	deadline := time.Now().Add(3 * time.Second)
	for !gwServer.TunnelHub().Connected("mac-nat-b") {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for mac-nat-b outbound reverse tunnel")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 3. Create VM requesting `sha256:macos-265-base`: CacheAffinityStrategy MUST choose NAT Node B
	//    and gateway MUST transparently create the VM over Node B's outbound yamux reverse tunnel!
	resp, body := mustDo(t, http.MethodPost, gwHTTP.URL+"/v1/vms", map[string]any{
		"image":         "ghcr.io/naios/macos:26.5",
		"layer_digests": []string{"sha256:macos-265-base"},
		"vcpus":         4,
		"memory_mb":     4096,
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 create on NAT node, got %d: %s", resp.StatusCode, string(body))
	}
	if got := resp.Header.Get(HeaderNodeID); got != "mac-nat-b" {
		t.Fatalf("expected warm reverse-tunnel node mac-nat-b, got %q", got)
	}
	vmNatID := extractVmIDFromJSON(body)
	if vmNatID == "" {
		t.Fatalf("missing vm id in create response: %s", string(body))
	}

	// 4. Create GUI VM via AgentENV compatibility `/sandboxes`: MUST land on direct LAN Node A!
	respA, bodyA := mustDo(t, http.MethodPost, gwHTTP.URL+"/sandboxes", map[string]any{
		"image":     "ghcr.io/naios/macos:26.5",
		"gui":       true,
		"vcpus":     4,
		"memory_mb": 4096,
	}, nil)
	if respA.StatusCode != http.StatusCreated || respA.Header.Get(HeaderNodeID) != "mac-lan-a" {
		t.Fatalf("expected GUI sandbox on mac-lan-a, got status=%d node=%s body=%s",
			respA.StatusCode, respA.Header.Get(HeaderNodeID), string(bodyA))
	}
	vmLanID := extractVmIDFromJSON(bodyA)

	// 5. Fork `vmLanID` via `POST /v1/vms/{id}/fork`: MUST pin strictly to mac-lan-a even with warm layer hint!
	forkResp, forkBody := mustDo(t, http.MethodPost, gwHTTP.URL+"/v1/vms/"+vmLanID+"/fork", map[string]any{
		"layer_digests": []string{"sha256:macos-265-base"},
	}, nil)
	if forkResp.StatusCode != http.StatusCreated || forkResp.Header.Get(HeaderNodeID) != "mac-lan-a" {
		t.Fatalf("expected fork pinned on mac-lan-a, got status=%d node=%s body=%s",
			forkResp.StatusCode, forkResp.Header.Get(HeaderNodeID), string(forkBody))
	}
	forkChildID := extractVmIDFromJSON(forkBody)
	if forkChildID == "" {
		t.Fatalf("missing child vm id from fork: %s", string(forkBody))
	}

	// 6. Stream SSE `/v1/vms/{id}/exec/stream` across the NAT reverse tunnel!
	sseResp, sseBody := mustDo(t, http.MethodGet, gwHTTP.URL+"/v1/vms/"+vmNatID+"/exec/stream", nil, nil)
	if sseResp.StatusCode != http.StatusOK || !strings.Contains(string(sseBody), "exec-on-mac-nat-b-done") {
		t.Fatalf("unexpected SSE over reverse tunnel: status=%d body=%s", sseResp.StatusCode, string(sseBody))
	}

	// 7. Mode A HTTP subdomain data-plane proxy (`Host: 8080-<vmNatID>.vm.nai.local`) -> NAT node via yamux!
	reqProxy, _ := http.NewRequest(http.MethodGet, gwHTTP.URL+"/api/hello", nil)
	reqProxy.Host = fmt.Sprintf("8080-%s.vm.nai.local", vmNatID)
	proxyResp, err := http.DefaultClient.Do(reqProxy)
	if err != nil {
		t.Fatalf("Mode A HTTP proxy failed: %v", err)
	}
	proxyBody, _ := io.ReadAll(proxyResp.Body)
	_ = proxyResp.Body.Close()
	if proxyResp.StatusCode != http.StatusOK ||
		!strings.Contains(string(proxyBody), `"served_by_node":"mac-nat-b"`) ||
		!strings.Contains(string(proxyBody), `"target_port":"8080"`) {
		t.Fatalf("unexpected Mode A HTTP proxy response: %d %s", proxyResp.StatusCode, string(proxyBody))
	}

	// 8. Mode A raw TCP `CONNECT 2222-<vmNatID>.vm.nai.local:443` across NAT reverse tunnel!
	rawConn, err := net.DialTimeout("tcp", gwAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial gateway for CONNECT failed: %v", err)
	}
	defer func() { _ = rawConn.Close() }()
	_ = rawConn.SetDeadline(time.Now().Add(5 * time.Second))
	connectTarget := fmt.Sprintf("2222-%s.vm.nai.local:443", vmNatID)
	_, _ = fmt.Fprintf(rawConn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", connectTarget, connectTarget)
	br := bufio.NewReader(rawConn)
	connResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || connResp.StatusCode != http.StatusOK {
		t.Fatalf("Mode A CONNECT failed: resp=%v err=%v", connResp, err)
	}
	greeting, err := br.ReadString('\n')
	if err != nil || !strings.Contains(greeting, "CONNECTED:mac-nat-b:"+vmNatID+":2222") {
		t.Fatalf("unexpected CONNECT tunnel greeting: %q err=%v", greeting, err)
	}
	_, _ = io.WriteString(rawConn, "ping-over-yamux\n")
	echo, err := br.ReadString('\n')
	if err != nil || echo != "ECHO:ping-over-yamux\n" {
		t.Fatalf("unexpected CONNECT echo: %q err=%v", echo, err)
	}

	// 9. Cluster snapshot catalog aggregates snapshots from mac-nat-b.
	snapResp, snapBody := mustDo(t, http.MethodGet, gwHTTP.URL+"/v1/snapshots", nil, nil)
	if snapResp.StatusCode != http.StatusOK || !strings.Contains(string(snapBody), "snap-xcode-17") {
		t.Fatalf("expected snap-xcode-17 in /v1/snapshots, got %d %s", snapResp.StatusCode, string(snapBody))
	}

	// 10. DELETE VM removes placement from cluster index.
	delResp, _ := mustDo(t, http.MethodDelete, gwHTTP.URL+"/v1/vms/"+vmNatID, nil, nil)
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 delete, got %d", delResp.StatusCode)
	}
	afterGet, _ := mustDo(t, http.MethodGet, gwHTTP.URL+"/v1/vms/"+vmNatID, nil, nil)
	if afterGet.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after deleting vm placement, got %d", afterGet.StatusCode)
	}
}

func TestExternalHTTPSchedulerClientRoundTrip(t *testing.T) {
	// Verify gateway talking to a SEPARATE standalone nai-scheduler process over HTTP works end-to-end,
	// including minted per-node token validation for outbound yamux reverse tunnels!
	reg := sched.NewNodeRegistry(sched.RegistryConfig{JoinToken: "ext-secret"}, nil)
	schedHTTP := httptest.NewServer(sched.NewService(reg, nil))
	defer schedHTTP.Close()

	gwServer := NewServer(NewHTTPSchedulerClient(schedHTTP.URL, "ext-secret"), ServerConfig{
		ProxyDomains: []string{"vm.nai.local"},
	})
	defer gwServer.Close()
	gwHTTP := httptest.NewServer(gwServer)
	defer gwHTTP.Close()
	gwAddr := strings.TrimPrefix(gwHTTP.URL, "http://")

	node := newMockNode("mac-ext-nat")
	defer node.Close()

	regResp := mustPostJSON[model.RegisterNodeResponse](t, gwHTTP.URL+"/v1/nodes/register", model.RegisterNodeRequest{
		NodeID:    "mac-ext-nat",
		JoinToken: "ext-secret",
		Transport: model.TransportReverseTunnel,
		Capacity:  model.NodeCapacity{TotalVcpus: 16, TotalMemoryMB: 65536, FreeMemoryMB: 48000, MaxVms: 20},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = tunnel.RunAgent(ctx, tunnel.AgentConfig{
			GatewayAddr:     gwAddr,
			NodeID:          "mac-ext-nat",
			Token:           regResp.NodeToken, // minted per-node token verified via scheduler /verify-token!
			LocalTargetAddr: strings.TrimPrefix(node.server.URL, "http://"),
		})
	}()

	deadline := time.Now().Add(3 * time.Second)
	for !gwServer.TunnelHub().Connected("mac-ext-nat") {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for external-scheduler reverse tunnel")
		}
		time.Sleep(10 * time.Millisecond)
	}

	resp, body := mustDo(t, http.MethodPost, gwHTTP.URL+"/v1/vms", map[string]any{"image": "macos:26.5"}, nil)
	if resp.StatusCode != http.StatusCreated || resp.Header.Get(HeaderNodeID) != "mac-ext-nat" {
		t.Fatalf("external scheduler round-trip failed: status=%d node=%s body=%s",
			resp.StatusCode, resp.Header.Get(HeaderNodeID), string(body))
	}
	vmID := extractVmIDFromJSON(body)

	getResp, getBody := mustDo(t, http.MethodGet, gwHTTP.URL+"/v1/vms/"+vmID, nil, nil)
	if getResp.StatusCode != http.StatusOK || !strings.Contains(string(getBody), "mac-ext-nat") {
		t.Fatalf("external scheduler GET vm failed: %d %s", getResp.StatusCode, string(getBody))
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
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/vms/"):
			writeJSON(w, http.StatusOK, map[string]any{"vm_id": strings.TrimPrefix(r.URL.Path, "/v1/vms/"), "node": "mac-snap"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer nodeSnap.Close()

	nodeNoGui := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusCreated, map[string]any{"vm_id": "wrong-node"})
	}))
	defer nodeNoGui.Close()

	reg := sched.NewNodeRegistry(sched.RegistryConfig{}, nil)
	schedSvc := sched.NewService(reg, sched.NewEngine(reg, sched.NewCacheAffinityStrategy()))
	gw := NewServer(NewDirectSchedulerClient(schedSvc), ServerConfig{})
	defer gw.Close()
	gwHTTP := httptest.NewServer(gw)
	defer gwHTTP.Close()

	// Node 1 has GUI slots + local snapshot `snap-golden`.
	mustPostJSON[model.RegisterNodeResponse](t, gwHTTP.URL+"/v1/nodes/register", model.RegisterNodeRequest{
		NodeID:    "mac-snap",
		Endpoint:  nodeSnap.URL,
		Transport: model.TransportDirect,
		Capacity: model.NodeCapacity{
			TotalVcpus: 16, TotalMemoryMB: 65536, FreeMemoryMB: 48000, MaxVms: 20, GuiMaxSlots: 4,
		},
		LocalSnapshots: []model.SnapshotSummary{{ID: "snap-golden", Committed: true}},
	})
	// Node 2 has more free RAM, NO GUI slots, NO snapshot.
	mustPostJSON[model.RegisterNodeResponse](t, gwHTTP.URL+"/v1/nodes/register", model.RegisterNodeRequest{
		NodeID:    "mac-headless",
		Endpoint:  nodeNoGui.URL,
		Transport: model.TransportDirect,
		Capacity: model.NodeCapacity{
			TotalVcpus: 32, TotalMemoryMB: 131072, FreeMemoryMB: 120000, MaxVms: 40, GuiMaxSlots: 0,
		},
	})

	// 1. Nested Milestone 3A `config` with `profile: macos-gui` must land on mac-snap (only GUI node).
	resp, body := mustDo(t, http.MethodPost, gwHTTP.URL+"/v1/vms", map[string]any{
		"config": map[string]any{
			"vm_id":      "vm-gui-1",
			"image_id":   "macos-26.5",
			"cpus":       4,
			"memory_mib": 8192,
			"profile":    "macos-gui",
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

	// 4. GET /v1/vms carries vcpus/memory_mb/gui_enabled from nested config create.
	listResp, listBody := mustDo(t, http.MethodGet, gwHTTP.URL+"/v1/vms", nil, nil)
	if listResp.StatusCode != http.StatusOK ||
		!strings.Contains(string(listBody), `"vcpus":4`) ||
		!strings.Contains(string(listBody), `"memory_mb":8192`) ||
		!strings.Contains(string(listBody), `"gui_enabled":true`) {
		t.Fatalf("GET /v1/vms missing enriched fields: %d %s", listResp.StatusCode, string(listBody))
	}
}

func TestGatewayWebSocketUpgradeOverReverseTunnel(t *testing.T) {
	// Mock node that speaks HTTP 101 Switching Protocols on GET /v1/vms/{id}/exec and echoes bytes.
	nodeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/vms" {
			writeJSON(w, http.StatusCreated, map[string]any{"vm_id": "vm-ws-1", "state": "running"})
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/v1/vms/vm-ws-1/exec" &&
			strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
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
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer nodeSrv.Close()

	reg := sched.NewNodeRegistry(sched.RegistryConfig{JoinToken: "ws-secret"}, nil)
	schedSvc := sched.NewService(reg, sched.NewEngine(reg, sched.NewCacheAffinityStrategy()))
	gw := NewServer(NewDirectSchedulerClient(schedSvc), ServerConfig{})
	defer gw.Close()
	gwHTTP := httptest.NewServer(gw)
	defer gwHTTP.Close()
	gwAddr := strings.TrimPrefix(gwHTTP.URL, "http://")

	regResp := mustPostJSON[model.RegisterNodeResponse](t, gwHTTP.URL+"/v1/nodes/register", model.RegisterNodeRequest{
		NodeID:    "mac-ws",
		JoinToken: "ws-secret",
		Transport: model.TransportReverseTunnel,
		Capacity:  model.NodeCapacity{TotalVcpus: 8, TotalMemoryMB: 32768, FreeMemoryMB: 24000, MaxVms: 10},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = tunnel.RunAgent(ctx, tunnel.AgentConfig{
			GatewayAddr:     gwAddr,
			NodeID:          "mac-ws",
			Token:           regResp.NodeToken,
			LocalTargetAddr: strings.TrimPrefix(nodeSrv.URL, "http://"),
		})
	}()
	deadline := time.Now().Add(3 * time.Second)
	for !gw.TunnelHub().Connected("mac-ws") {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for reverse tunnel")
		}
		time.Sleep(10 * time.Millisecond)
	}

	mustDo(t, http.MethodPost, gwHTTP.URL+"/v1/vms", map[string]any{"vm_id": "vm-ws-1"}, nil)

	// Dial gateway directly with raw HTTP/1.1 Upgrade: websocket and verify full-duplex echo across yamux!
	conn, err := net.DialTimeout("tcp", gwAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial gateway: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	reqRaw := "GET /v1/vms/vm-ws-1/exec HTTP/1.1\r\nHost: " + gwAddr + "\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
	if _, err := io.WriteString(conn, reqRaw); err != nil {
		t.Fatalf("write ws upgrade: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read ws upgrade response: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 Switching Protocols over yamux, got %d", resp.StatusCode)
	}
	if _, err := io.WriteString(conn, "hello-pty"); err != nil {
		t.Fatalf("write upgraded payload: %v", err)
	}
	got := make([]byte, len("echo:hello-pty"))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("read echoed upgraded payload: %v", err)
	}
	if string(got) != "echo:hello-pty" {
		t.Fatalf("unexpected upgraded echo: %q", string(got))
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
