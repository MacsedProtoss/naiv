package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/nai-virt/naiv/services/pkg/model"
	"github.com/nai-virt/naiv/services/relay"
	sched "github.com/nai-virt/naiv/services/scheduler"
)

func TestMultiReplicaTLBStatelessBuildAffinityAndDynamicIPRefreshOverRedis(t *testing.T) {
	mr := miniredis.RunT(t)

	// Two separate nai-scheduler replicas sharing Redis.
	store1, err := sched.NewRedisStore(sched.RedisStoreConfig{Addr: mr.Addr(), KeyPrefix: "nai:tlb:"})
	if err != nil {
		t.Fatalf("redis store1: %v", err)
	}
	defer store1.Close()
	store2, err := sched.NewRedisStore(sched.RedisStoreConfig{Addr: mr.Addr(), KeyPrefix: "nai:tlb:"})
	if err != nil {
		t.Fatalf("redis store2: %v", err)
	}
	defer store2.Close()

	svc1 := sched.NewService(sched.NewNodeRegistryWithStore(sched.RegistryConfig{JoinToken: "join-k"}, store1), nil)
	svc1.SetAPIKey("api-k")
	schedHTTP1 := httptest.NewServer(svc1)
	defer schedHTTP1.Close()

	svc2 := sched.NewService(sched.NewNodeRegistryWithStore(sched.RegistryConfig{JoinToken: "join-k"}, store2), nil)
	svc2.SetAPIKey("api-k")
	schedHTTP2 := httptest.NewServer(svc2)
	defer schedHTTP2.Close()

	// Two separate stateless nai-gateway replicas behind a simulated TLB.
	gw1 := NewServer(NewHTTPSchedulerClient(schedHTTP1.URL, "api-k"), ServerConfig{
		APIKey:           "api-k",
		SkipFleetMetrics: false,
	})
	defer gw1.Close()
	gw2 := NewServer(NewHTTPSchedulerClient(schedHTTP2.URL, "api-k"), ServerConfig{
		APIKey:           "api-k",
		SkipFleetMetrics: true,
	})
	defer gw2.Close()

	// Node 1 starts on endpoint A, then later rotates IP to endpoint B.
	var epACalls, epBCalls atomic.Int32
	node1A := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			return
		}
		epACalls.Add(1)
		switch r.URL.Path {
		case "/v1/build/contexts":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"context_id":"ctx-tlb-42"}`))
		case "/v1/vms":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"vm-dyn-1","state":"running"}`))
		case "/v1/build":
			w.Header().Set(HeaderBuildID, "bld-tlb-99")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("built-on-node1-epA"))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"served_by":"epA"}`))
		}
	}))
	defer node1A.Close()

	node1B := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			return
		}
		epBCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"served_by":"epB"}`))
	}))
	defer node1B.Close()

	// Register a second idle node so random scheduling wouldn't accidentally hit node-1.
	node2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"served_by":"node2"}`))
	}))
	defer node2.Close()

	// Register mac-1 (via gw1) and mac-2 (via gw2).
	regBody1, _ := json.Marshal(model.RegisterNodeRequest{
		NodeID:    "mac-1",
		JoinToken: "join-k",
		Endpoint:  node1A.URL,
		Capacity:  model.NodeCapacity{TotalVcpus: 16, TotalMemoryMB: 32768, FreeMemoryMB: 28000, MaxVms: 20},
	})
	recReg1 := httptest.NewRecorder()
	gw1.ServeHTTP(recReg1, httptest.NewRequest(http.MethodPost, "/v1/nodes/register", strings.NewReader(string(regBody1))))
	if recReg1.Code != http.StatusOK {
		t.Fatalf("register mac-1: %d %s", recReg1.Code, recReg1.Body.String())
	}
	var regResp1 model.RegisterNodeResponse
	_ = json.Unmarshal(recReg1.Body.Bytes(), &regResp1)

	regBody2, _ := json.Marshal(model.RegisterNodeRequest{
		NodeID:    "mac-2",
		JoinToken: "join-k",
		Endpoint:  node2.URL,
		Capacity:  model.NodeCapacity{TotalVcpus: 32, TotalMemoryMB: 65536, FreeMemoryMB: 60000, MaxVms: 40},
	})
	recReg2 := httptest.NewRecorder()
	gw2.ServeHTTP(recReg2, httptest.NewRequest(http.MethodPost, "/v1/nodes/register", strings.NewReader(string(regBody2))))
	if recReg2.Code != http.StatusOK {
		t.Fatalf("register mac-2: %d %s", recReg2.Code, recReg2.Body.String())
	}

	// 1. Cross-replica Build Affinity: upload context on gw1 (explicitly targeting mac-1),
	//    then start build on gw2 WITHOUT target header (mac-2 has higher capacity, so only Redis affinity pins mac-1!).
	reqCtx := httptest.NewRequest(http.MethodPost, "/v1/build/contexts", strings.NewReader("tar-bytes"))
	reqCtx.Header.Set(HeaderAPIKey, "api-k")
	reqCtx.Header.Set(HeaderTargetNode, "mac-1")
	recCtx := httptest.NewRecorder()
	gw1.ServeHTTP(recCtx, reqCtx)
	if recCtx.Code != http.StatusCreated {
		t.Fatalf("upload context on gw1: %d %s", recCtx.Code, recCtx.Body.String())
	}

	reqBuild := httptest.NewRequest(http.MethodPost, "/v1/build", strings.NewReader(`{"context_id":"ctx-tlb-42"}`))
	reqBuild.Header.Set(HeaderAPIKey, "api-k")
	recBuild := httptest.NewRecorder()
	gw2.ServeHTTP(recBuild, reqBuild)
	if recBuild.Code != http.StatusOK || recBuild.Body.String() != "built-on-node1-epA" {
		t.Fatalf("expected gw2 build to follow shared Redis affinity to mac-1, got %d %q", recBuild.Code, recBuild.Body.String())
	}

	// 2. Dynamic IP refresh: create VM on mac-1 via gw1, then rotate mac-1 endpoint to node1B via heartbeat on gw2,
	//    then query existing VM via gw1 -> MUST route directly to new endpoint node1B!
	reqCreate := httptest.NewRequest(http.MethodPost, "/v1/vms", strings.NewReader(`{"image":"macos","vcpus":2,"memory_mb":2048}`))
	reqCreate.Header.Set(HeaderAPIKey, "api-k")
	reqCreate.Header.Set(HeaderPreferNode, "mac-1")
	recCreate := httptest.NewRecorder()
	gw1.ServeHTTP(recCreate, reqCreate)
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("create vm: %d %s", recCreate.Code, recCreate.Body.String())
	}

	hbBody, _ := json.Marshal(model.HeartbeatRequest{
		NodeID:    "mac-1",
		NodeToken: regResp1.NodeToken,
		Endpoint:  node1B.URL,
		Capacity:  model.NodeCapacity{TotalVcpus: 16, TotalMemoryMB: 32768, FreeMemoryMB: 26000, MaxVms: 20},
	})
	recHB := httptest.NewRecorder()
	gw2.ServeHTTP(recHB, httptest.NewRequest(http.MethodPost, "/v1/nodes/heartbeat", strings.NewReader(string(hbBody))))
	if recHB.Code != http.StatusOK {
		t.Fatalf("heartbeat IP refresh: %d %s", recHB.Code, recHB.Body.String())
	}

	reqGet := httptest.NewRequest(http.MethodGet, "/v1/vms/vm-dyn-1", nil)
	reqGet.Header.Set(HeaderAPIKey, "api-k")
	recGet := httptest.NewRecorder()
	gw1.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusOK || !strings.Contains(recGet.Body.String(), `"served_by":"epB"`) || epBCalls.Load() != 1 {
		t.Fatalf("expected gw1 to route existing VM to rotated IP node1B, got %d %s (epBCalls=%d)", recGet.Code, recGet.Body.String(), epBCalls.Load())
	}

	// 3. SkipFleetMetrics on gw2 omits fleet gauges while retaining gateway histograms.
	recM2 := httptest.NewRecorder()
	gw2.ServeHTTP(recM2, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if strings.Contains(recM2.Body.String(), "nai_cluster_nodes") {
		t.Fatalf("expected gw2 SkipFleetMetrics to omit nai_cluster_nodes:\n%s", recM2.Body.String())
	}
	if !strings.Contains(recM2.Body.String(), "nai_gateway_http_request_duration_seconds") {
		t.Fatalf("expected gw2 metrics to still contain gateway histograms")
	}
}

func TestDirectFirstAutoFallbackToRelayAcrossMultiReplicaGatewaysAndAutoUpgrade(t *testing.T) {
	// Start thin nai-relay sharing the same --api-token ("shared-api-key").
	relaySrv := relay.NewServer(relay.Config{
		APIKey:       "shared-api-key",
		PingInterval: 200 * time.Millisecond,
		PongTimeout:  2 * time.Second,
	})
	defer relaySrv.Close()
	relayHTTP := httptest.NewServer(relaySrv)
	defer relayHTTP.Close()
	relayAddr := strings.TrimPrefix(relayHTTP.URL, "http://")
	relaySrv.SetAdvertiseInternalAddr(relayAddr)

	// Shared scheduler + 2 stateless gateways behind simulated TLB.
	reg := sched.NewNodeRegistry(sched.RegistryConfig{JoinToken: "join-k"}, nil)
	schedSvc := sched.NewService(reg, nil)
	schedSvc.SetAPIKey("shared-api-key")
	schedHTTP := httptest.NewServer(schedSvc)
	defer schedHTTP.Close()

	gw1 := NewServer(NewHTTPSchedulerClient(schedHTTP.URL, "shared-api-key"), ServerConfig{
		APIKey:          "shared-api-key",
		ProxyDomains:    []string{"vm.nai.local"},
		RelayPublicURLs: []string{relayHTTP.URL},
		ProbeTimeout:    200 * time.Millisecond,
	})
	defer gw1.Close()
	gw2 := NewServer(NewHTTPSchedulerClient(schedHTTP.URL, "shared-api-key"), ServerConfig{
		APIKey:          "shared-api-key",
		ProxyDomains:    []string{"vm.nai.local"},
		RelayPublicURLs: []string{relayHTTP.URL},
		ProbeTimeout:    200 * time.Millisecond,
	})
	defer gw2.Close()

	// Node A: directly reachable prod Mac.
	nodeDirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			w.WriteHeader(http.StatusOK)
		case "/v1/vms":
			if r.Method == http.MethodPost {
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"id":"vm-dir-1","state":"running"}`))
				return
			}
			_, _ = w.Write([]byte(`{"vms":[{"id":"vm-dir-1","state":"running"}]}`))
		case "/v1/vms/metrics":
			_, _ = w.Write([]byte(`{"vms":{"vm-dir-1":[{"cpu_percent":10.0}]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer nodeDirect.Close()

	// Node B: local HTTP/CONNECT server simulating an office Mac behind one-way NAT.
	var officeHits atomic.Int32
	nodeOffice := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			hj, _ := w.(http.Hijacker)
			c, brw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer c.Close()
			_, _ = io.WriteString(brw, "HTTP/1.1 200 Connection Established\r\n\r\n")
			_ = brw.Flush()
			data, _ := io.ReadAll(brw)
			_, _ = c.Write([]byte("office-ssh:" + string(data)))
			return
		}
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			return
		}
		officeHits.Add(1)
		switch r.URL.Path {
		case "/v1/vms":
			if r.Method == http.MethodPost {
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"id":"vm-off-1","state":"running"}`))
				return
			}
			_, _ = w.Write([]byte(`{"vms":[{"id":"vm-off-1","state":"running"}]}`))
		case "/v1/storage/cached":
			_, _ = w.Write([]byte(`{"connected":true,"node":"mac-office"}`))
		case "/v1/vms/metrics":
			_, _ = w.Write([]byte(`{"vms":{"vm-off-1":[{"cpu_percent":55.5}]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer nodeOffice.Close()
	officeLocalAddr := strings.TrimPrefix(nodeOffice.URL, "http://")

	// 1. Register reachable Mac -> direct probe succeeds -> connectivity="direct", NO relay URLs.
	regDirBody, _ := json.Marshal(model.RegisterNodeRequest{
		NodeID:    "mac-direct",
		JoinToken: "join-k",
		Endpoint:  nodeDirect.URL,
		Capacity:  model.NodeCapacity{TotalVcpus: 8, TotalMemoryMB: 16384, FreeMemoryMB: 12000, MaxVms: 10},
	})
	recDir := httptest.NewRecorder()
	gw1.ServeHTTP(recDir, httptest.NewRequest(http.MethodPost, "/v1/nodes/register", strings.NewReader(string(regDirBody))))
	var respDir model.RegisterNodeResponse
	_ = json.Unmarshal(recDir.Body.Bytes(), &respDir)
	if respDir.Connectivity != model.ConnectivityDirect || len(respDir.RelayURLs) != 0 {
		t.Fatalf("expected reachable node to stay direct without relay, got %+v", respDir)
	}

	// 2. Register office Mac with UNREACHABLE direct endpoint (closed port) -> auto-probed to "reverse" + relay_urls!
	closedSrv := httptest.NewServer(http.NotFoundHandler())
	unreachableURL := closedSrv.URL
	closedSrv.Close()

	regOffBody, _ := json.Marshal(model.RegisterNodeRequest{
		NodeID:    "mac-office",
		JoinToken: "join-k",
		Endpoint:  unreachableURL,
		Capacity:  model.NodeCapacity{TotalVcpus: 8, TotalMemoryMB: 16384, FreeMemoryMB: 12000, MaxVms: 10},
	})
	recOff := httptest.NewRecorder()
	gw1.ServeHTTP(recOff, httptest.NewRequest(http.MethodPost, "/v1/nodes/register", strings.NewReader(string(regOffBody))))
	var respOff model.RegisterNodeResponse
	_ = json.Unmarshal(recOff.Body.Bytes(), &respOff)
	if respOff.Connectivity != model.ConnectivityReverse || len(respOff.RelayURLs) != 1 || respOff.RelayURLs[0] != relayHTTP.URL {
		t.Fatalf("expected unreachable node auto-probed to reverse with relay URL, got %+v", respOff)
	}

	// 3. Before office Mac connects its revdial control stream, scheduler MUST reject scheduling on mac-office (relay-pending).
	if _, sErr := schedSvc.Engine().Schedule(model.ScheduleRequest{PreferNodeID: "mac-office", ExcludeNodeIDs: []string{"mac-direct"}}); sErr == nil {
		t.Fatal("expected schedule to reject reverse node before relay_endpoint is reported")
	}

	// 4. Office Mac opens outbound revdial control stream to nai-relay and sends immediate heartbeat with relay_endpoint.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	internalAddr := connectMockOfficeMacToRelay(t, ctx, relayAddr, "mac-office", "shared-api-key", officeLocalAddr)

	hbOff, _ := json.Marshal(model.HeartbeatRequest{
		NodeID:        "mac-office",
		NodeToken:     respOff.NodeToken,
		Endpoint:      unreachableURL,
		RelayEndpoint: internalAddr,
		Capacity:      model.NodeCapacity{TotalVcpus: 8, TotalMemoryMB: 16384, FreeMemoryMB: 12000, MaxVms: 10},
	})
	recHB := httptest.NewRecorder()
	gw2.ServeHTTP(recHB, httptest.NewRequest(http.MethodPost, "/v1/nodes/heartbeat", strings.NewReader(string(hbOff))))
	if recHB.Code != http.StatusOK {
		t.Fatalf("office heartbeat failed: %d %s", recHB.Code, recHB.Body.String())
	}

	// 5. Create VMs on both nodes, then test scatter-gather, storage/cached, batch metrics, and raw CONNECT across gw1 & gw2!
	for _, tc := range []struct {
		gw   *Server
		node string
	}{
		{gw1, "mac-direct"},
		{gw2, "mac-office"},
	} {
		req := httptest.NewRequest(http.MethodPost, "/v1/vms", strings.NewReader(`{"image":"macos","vcpus":2,"memory_mb":2048}`))
		req.Header.Set(HeaderAPIKey, "shared-api-key")
		req.Header.Set(HeaderPreferNode, tc.node)
		rec := httptest.NewRecorder()
		tc.gw.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create on %s failed: %d %s", tc.node, rec.Code, rec.Body.String())
		}
	}

	// Scatter-gather GET /v1/vms through gw1 spans BOTH direct mac-direct AND relayed mac-office!
	reqList := httptest.NewRequest(http.MethodGet, "/v1/vms", nil)
	reqList.Header.Set(HeaderAPIKey, "shared-api-key")
	recList := httptest.NewRecorder()
	gw1.ServeHTTP(recList, reqList)
	if recList.Code != http.StatusOK || !strings.Contains(recList.Body.String(), "vm-dir-1") || !strings.Contains(recList.Body.String(), "vm-off-1") {
		t.Fatalf("scatter-gather across direct+reverse failed: %d %s", recList.Code, recList.Body.String())
	}

	// Storage cached proxy to relayed mac-office via gw1!
	reqCache := httptest.NewRequest(http.MethodGet, "/v1/nodes/mac-office/storage/cached", nil)
	reqCache.Header.Set(HeaderAPIKey, "shared-api-key")
	recCache := httptest.NewRecorder()
	gw1.ServeHTTP(recCache, reqCache)
	if recCache.Code != http.StatusOK || !strings.Contains(recCache.Body.String(), `"node":"mac-office"`) {
		t.Fatalf("storage cached over relay failed: %d %s", recCache.Code, recCache.Body.String())
	}

	// Batch VM metrics spanning direct + relayed nodes via gw2!
	reqBatch := httptest.NewRequest(http.MethodGet, "/v1/vms/metrics?vm_ids=vm-dir-1,vm-off-1", nil)
	reqBatch.Header.Set(HeaderAPIKey, "shared-api-key")
	recBatch := httptest.NewRecorder()
	gw2.ServeHTTP(recBatch, reqBatch)
	if recBatch.Code != http.StatusOK || !strings.Contains(recBatch.Body.String(), "55.5") || !strings.Contains(recBatch.Body.String(), "10") {
		t.Fatalf("batch metrics across direct+reverse failed: %d %s", recBatch.Code, recBatch.Body.String())
	}

	// Real TCP HTTP CONNECT Mode A data-plane tunnel to relayed mac-office via live gw2 TCP listener!
	gw2HTTP := httptest.NewServer(gw2)
	defer gw2HTTP.Close()
	cConn, err := net.DialTimeout("tcp", strings.TrimPrefix(gw2HTTP.URL, "http://"), 3*time.Second)
	if err != nil {
		t.Fatalf("dial gw2: %v", err)
	}
	defer cConn.Close()
	_, _ = io.WriteString(cConn, "CONNECT 22-vm-off-1.vm.nai.local:443 HTTP/1.1\r\nHost: 22-vm-off-1.vm.nai.local:443\r\n\r\n")
	br := bufio.NewReader(cConn)
	cResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || cResp.StatusCode != http.StatusOK {
		t.Fatalf("Mode A CONNECT over relay failed: resp=%+v err=%v", cResp, err)
	}
	_, _ = io.WriteString(cConn, "ping-office-vm")
	if cw, ok := cConn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	echoed, _ := io.ReadAll(br)
	if string(echoed) != "office-ssh:ping-office-vm" {
		t.Fatalf("unexpected Mode A CONNECT relay echo: %q", string(echoed))
	}

	// 6. Auto-upgrade back to Direct when mac-office moves onto a reachable IP!
	hbUpgrade, _ := json.Marshal(model.HeartbeatRequest{
		NodeID:    "mac-office",
		NodeToken: respOff.NodeToken,
		Endpoint:  nodeOffice.URL, // now directly reachable!
		Capacity:  model.NodeCapacity{TotalVcpus: 8, TotalMemoryMB: 16384, FreeMemoryMB: 12000, MaxVms: 10},
	})
	recUp := httptest.NewRecorder()
	gw1.ServeHTTP(recUp, httptest.NewRequest(http.MethodPost, "/v1/nodes/heartbeat", strings.NewReader(string(hbUpgrade))))
	var hbUpResp model.HeartbeatResponse
	_ = json.Unmarshal(recUp.Body.Bytes(), &hbUpResp)
	if hbUpResp.Connectivity != model.ConnectivityDirect || len(hbUpResp.RelayURLs) != 0 {
		t.Fatalf("expected mac-office to auto-upgrade back to direct on reachable IP, got %+v", hbUpResp)
	}
	// Even after killing the reverse control stream, requests now succeed directly!
	cancel()
	reqDirectAgain := httptest.NewRequest(http.MethodGet, "/v1/nodes/mac-office/storage/cached", nil)
	reqDirectAgain.Header.Set(HeaderAPIKey, "shared-api-key")
	recDirectAgain := httptest.NewRecorder()
	gw2.ServeHTTP(recDirectAgain, reqDirectAgain)
	if recDirectAgain.Code != http.StatusOK {
		t.Fatalf("expected direct routing after auto-upgrade, got %d %s", recDirectAgain.Code, recDirectAgain.Body.String())
	}
}

func connectMockOfficeMacToRelay(t *testing.T, ctx context.Context, relayAddr, nodeID, token, localTarget string) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", relayAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial relay control: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	req := fmt.Sprintf("GET /v1/relay/control?node_id=%s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: %s\r\n%s: %s\r\n\r\n",
		nodeID, relayAddr, relay.UpgradeRevCtl, relay.HeaderAPIKey, token)
	_, _ = io.WriteString(conn, req)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("control 101 failed: resp=%+v err=%v", resp, err)
	}
	internalAddr := resp.Header.Get(relay.HeaderRelayInternalAddr)
	go func() {
		defer conn.Close()
		go func() { <-ctx.Done(); _ = conn.Close() }()
		for {
			line, rErr := br.ReadString('\n')
			if rErr != nil {
				return
			}
			fields := strings.Fields(strings.TrimSpace(line))
			if len(fields) == 0 {
				continue
			}
			if fields[0] == "PING" {
				_, _ = io.WriteString(conn, "PONG\n")
			} else if fields[0] == "DIAL" && len(fields) >= 2 {
				connID := fields[1]
				go func() {
					rc, err := net.DialTimeout("tcp", relayAddr, 3*time.Second)
					if err != nil {
						return
					}
					pReq := fmt.Sprintf("POST /v1/relay/pickup?node_id=%s&conn_id=%s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: %s\r\n%s: %s\r\n\r\n",
						nodeID, connID, relayAddr, relay.UpgradeRevConn, relay.HeaderAPIKey, token)
					_, _ = io.WriteString(rc, pReq)
					pbr := bufio.NewReader(rc)
					pResp, pErr := http.ReadResponse(pbr, &http.Request{Method: http.MethodPost})
					if pErr != nil || pResp.StatusCode != http.StatusSwitchingProtocols {
						_ = rc.Close()
						return
					}
					lc, err := net.DialTimeout("tcp", localTarget, 3*time.Second)
					if err != nil {
						_ = rc.Close()
						return
					}
					var rSrc io.Reader = rc
					if pbr.Buffered() > 0 {
						rSrc = io.MultiReader(pbr, rc)
					}
					done := make(chan struct{}, 2)
					go func() {
						_, _ = io.Copy(lc, rSrc)
						if cw, ok := lc.(interface{ CloseWrite() error }); ok {
							_ = cw.CloseWrite()
						}
						done <- struct{}{}
					}()
					go func() {
						_, _ = io.Copy(rc, lc)
						if cw, ok := rc.(interface{ CloseWrite() error }); ok {
							_ = cw.CloseWrite()
						}
						done <- struct{}{}
					}()
					<-done
					<-done
					_ = rc.Close()
					_ = lc.Close()
				}()
			}
		}
	}()
	return internalAddr
}

func TestDataPlaneConnectPreservesCustomHeadersAndUpstreamRejections(t *testing.T) {
	nodeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Method != http.MethodConnect {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("X-Access-Token") != "guest-tok-123" {
			w.Header().Set("X-Reject-Reason", "missing-access-token")
			http.Error(w, "forbidden guest token", http.StatusForbidden)
			return
		}
		if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("X-Hop-Secret") != "" {
			http.Error(w, "hop-by-hop header leaked", http.StatusBadRequest)
			return
		}
		hj, _ := w.(http.Hijacker)
		c, brw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = fmt.Fprintf(brw, "HTTP/1.1 200 Connection Established\r\nX-Node-Trace: %s\r\n\r\n", r.Header.Get("X-Request-Id"))
		_ = brw.Flush()
		payload, _ := io.ReadAll(brw)
		_, _ = c.Write([]byte("ok:" + string(payload)))
	}))
	defer nodeSrv.Close()

	reg := sched.NewNodeRegistry(sched.RegistryConfig{}, nil)
	svc := sched.NewService(reg, nil)
	_, err := reg.RegisterNode(model.RegisterNodeRequest{
		NodeID:   "mac-hdr-1",
		Endpoint: nodeSrv.URL,
		Capacity: model.NodeCapacity{TotalVcpus: 8, TotalMemoryMB: 16384, FreeMemoryMB: 12000},
	})
	if err != nil {
		t.Fatalf("register node: %v", err)
	}
	reg.Placements().Put(model.VmPlacement{VmID: "vm-hdr-1", NodeID: "mac-hdr-1", Endpoint: nodeSrv.URL})

	gw := NewServer(NewDirectSchedulerClient(svc), ServerConfig{ProxyDomains: []string{"vm.nai.local"}})
	defer gw.Close()
	gwHTTP := httptest.NewServer(gw)
	defer gwHTTP.Close()
	gwAddr := strings.TrimPrefix(gwHTTP.URL, "http://")

	// 1. Valid custom headers are preserved end-to-end while hop-by-hop headers are stripped; 2xx response headers returned.
	c1, err := net.DialTimeout("tcp", gwAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial gw: %v", err)
	}
	defer c1.Close()
	_, _ = io.WriteString(c1,
		"CONNECT 22-vm-hdr-1.vm.nai.local:443 HTTP/1.1\r\n"+
			"Host: 22-vm-hdr-1.vm.nai.local:443\r\n"+
			"X-Access-Token: guest-tok-123\r\n"+
			"X-Request-Id: trace-777\r\n"+
			"Connection: X-Hop-Secret\r\n"+
			"X-Hop-Secret: must-strip\r\n"+
			"Proxy-Authorization: Basic secret\r\n\r\n")
	br1 := bufio.NewReader(c1)
	resp1, err := http.ReadResponse(br1, &http.Request{Method: http.MethodConnect})
	if err != nil || resp1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 CONNECT with custom headers, got resp=%+v err=%v", resp1, err)
	}
	if got := resp1.Header.Get("X-Node-Trace"); got != "trace-777" {
		t.Fatalf("expected upstream 2xx header X-Node-Trace=trace-777, got %q", got)
	}
	_, _ = io.WriteString(c1, "hello")
	if cw, ok := c1.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	body1, _ := io.ReadAll(br1)
	if string(body1) != "ok:hello" {
		t.Fatalf("unexpected tunnel echo: %q", string(body1))
	}

	// 2. Non-2xx upstream rejection (403) is preserved verbatim rather than collapsed to 502.
	c2, err := net.DialTimeout("tcp", gwAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial gw 2: %v", err)
	}
	defer c2.Close()
	_, _ = io.WriteString(c2, "CONNECT 22-vm-hdr-1.vm.nai.local:443 HTTP/1.1\r\nHost: 22-vm-hdr-1.vm.nai.local:443\r\n\r\n")
	br2 := bufio.NewReader(c2)
	resp2, err := http.ReadResponse(br2, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read 403 CONNECT response: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden preserved from node, got %d", resp2.StatusCode)
	}
	if got := resp2.Header.Get("X-Reject-Reason"); got != "missing-access-token" {
		t.Fatalf("expected rejection header X-Reject-Reason=missing-access-token, got %q", got)
	}

	// 3. CONNECT records upstream proxy duration metrics for both 200 and 403 outcomes.
	recM := httptest.NewRecorder()
	gw.ServeHTTP(recM, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	mBody := recM.Body.String()
	for _, want := range []string{
		`nai_gateway_upstream_proxy_duration_seconds_count{route="/v1/vms/{id}/proxy",status="200"} 1`,
		`nai_gateway_upstream_proxy_duration_seconds_count{route="/v1/vms/{id}/proxy",status="403"} 1`,
	} {
		if !strings.Contains(mBody, want) {
			t.Fatalf("missing CONNECT upstream metric %q in:\n%s", want, mBody)
		}
	}
}

func TestGatewayProxyPreservesEncodedPathsConnectAuthorityAndEscapedSchedulerKeys(t *testing.T) {
	// 1. Mode A HTTP proxy preserves percent-encoded `%2F` in RawPath and does not mutate caller r.Header.
	var gotRequestURI string
	nodeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			return
		}
		gotRequestURI = r.RequestURI
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer nodeSrv.Close()

	reg := sched.NewNodeRegistry(sched.RegistryConfig{}, nil)
	schedSvc := sched.NewService(reg, nil)
	schedHTTP := httptest.NewServer(schedSvc)
	defer schedHTTP.Close()

	schedClient := NewHTTPSchedulerClient(schedHTTP.URL, "")
	_, err := schedClient.RegisterNode(context.Background(), model.RegisterNodeRequest{
		NodeID:   "mac-enc-1",
		Endpoint: nodeSrv.URL,
		Capacity: model.NodeCapacity{TotalVcpus: 8, TotalMemoryMB: 16384, FreeMemoryMB: 12000},
	})
	if err != nil {
		t.Fatalf("register node: %v", err)
	}
	if err := schedClient.PutPlacement(context.Background(), model.VmPlacement{
		VmID:     "vm-enc-1",
		NodeID:   "mac-enc-1",
		Endpoint: nodeSrv.URL,
	}); err != nil {
		t.Fatalf("put placement: %v", err)
	}

	gw := NewServer(schedClient, ServerConfig{ProxyDomains: []string{"vm.nai.local"}})
	defer gw.Close()

	req := httptest.NewRequest(http.MethodGet, "http://8080-vm-enc-1.vm.nai.local/api/files/foo%2Fbar?x=1", nil)
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 encoded proxy, got %d %s", rec.Code, rec.Body.String())
	}
	if gotRequestURI != "/v1/vms/vm-enc-1/proxy/8080/api/files/foo%2Fbar?x=1" {
		t.Fatalf("expected preserved %%2F in upstream RequestURI, got %q", gotRequestURI)
	}
	if req.Header.Get(HeaderTargetPort) != "" {
		t.Fatalf("expected incoming request headers not to be mutated, got %q", req.Header.Get(HeaderTargetPort))
	}

	// 2. ParseRequestHostRoute on CONNECT prefers r.URL.Host over r.Host.
	cReq := httptest.NewRequest(http.MethodConnect, "22-vm-enc-1.vm.nai.local:443", nil)
	cReq.Host = "proxy.corp.local:8080"
	route, err := ParseRequestHostRoute(cReq, []string{"vm.nai.local"})
	if err != nil || route == nil || route.VmID != "vm-enc-1" || route.TargetPort != 22 {
		t.Fatalf("expected CONNECT route parsed from r.URL.Host, got (%+v, %v)", route, err)
	}

	// 3. HTTP/2 CONNECT returns 501 Not Implemented.
	h2Req := httptest.NewRequest(http.MethodConnect, "22-vm-enc-1.vm.nai.local:443", nil)
	h2Req.ProtoMajor = 2
	h2Req.ProtoMinor = 0
	recH2 := httptest.NewRecorder()
	gw.ServeHTTP(recH2, h2Req)
	if recH2.Code != http.StatusNotImplemented {
		t.Fatalf("expected 501 for HTTP/2 CONNECT, got %d", recH2.Code)
	}

	// 4. HTTPSchedulerClient safely escapes special characters (`/`, `%`) in affinity keys.
	specialKey := "ctx:team/sub%20key"
	if err := schedClient.PutAffinity(context.Background(), specialKey, model.BuildAffinity{
		NodeID:   "mac-enc-1",
		Endpoint: nodeSrv.URL,
	}, 5*time.Minute); err != nil {
		t.Fatalf("PutAffinity special key: %v", err)
	}
	gotAff, ok, err := schedClient.GetAffinity(context.Background(), specialKey)
	if err != nil || !ok || gotAff.NodeID != "mac-enc-1" {
		t.Fatalf("GetAffinity special key failed: (%+v, %v, %v)", gotAff, ok, err)
	}
}
