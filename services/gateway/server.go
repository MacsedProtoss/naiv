package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/naios/nai/services/pkg/model"
	"github.com/naios/nai/services/relay"
	sched "github.com/naios/nai/services/scheduler"
)

const (
	HeaderNodeID               = "X-Nai-Node-Id"
	HeaderPreferRegion         = "X-Nai-Prefer-Region"
	HeaderPreferDC             = "X-Nai-Prefer-DC"
	HeaderPreferNode           = "X-Nai-Prefer-Node"
	HeaderLayerDigests         = "X-Nai-Layer-Digests"
	HeaderTargetPort           = "X-Nai-Target-Port"
	HeaderAPIKey               = "X-API-Key"
	HeaderAllowPartial         = "X-Nai-Allow-Partial"
	HeaderUnreachableNodeCount = "X-Nai-Unreachable-Node-Count"
	HeaderUnreachableNodes     = "X-Nai-Unreachable-Nodes"
	maxHintBodyBytes           = 64 * 1024
	maxAssignmentResponseBytes = 4 * 1024 * 1024
	defaultClusterListTimeout  = 5 * time.Second
	defaultConnectSetupTimeout = 10 * time.Second
)

// ServerConfig configures nai-gateway.
// Like AgentENV, nai-gateway authenticates control-plane API requests with a shared API key and
// intentionally leaves transport encryption and cross-site mesh routing to the network layer
// (VPC, WireGuard, Tailscale, or a TLS-terminating ingress proxy).
type ServerConfig struct {
	ProxyDomains           []string
	APIKey                 string        // Required on control-plane routes when non-empty (X-API-Key or Bearer); also reused for nai-relay CONNECT auth.
	NodeAPIKey             string        // Forwarded to nai-manager nodes on control-plane requests; defaults to APIKey.
	ClusterListNodeTimeout time.Duration // Per-node timeout for scatter-gather GET /v1/vms (default 5s).
	RelayPublicURLs        []string      // Optional public/prod nai-relay URLs advertised to nodes that fail direct reachability probe.
	SkipFleetMetrics       bool          // Omit fleet gauges from /metrics (recommended for N-replica gateways scraping scheduler separately).
	ProbeTimeout           time.Duration // Direct /healthz reachability probe timeout (default 500ms).
	ReverseReprobeInterval time.Duration // Periodic direct-recovery probe interval for reverse nodes (default 60s).
}

// Server implements nai-gateway: 100% stateless control-plane router behind TLB, AgentENV-compatible
// sandbox gateway, real-time scatter-gather VM lister, and Mode A `<port>-<vm_id>.<domain>` proxy.
type Server struct {
	sched                  SchedulerClient
	rawSched               SchedulerClient
	embeddedSched          *sched.Service
	metrics                *gatewayMetrics
	transport              *http.Transport
	probeClient            *http.Client
	proxyDomains           []string
	apiKey                 string
	nodeAPIKey             string
	clusterListNodeTimeout time.Duration
	relayPublicURLs        []string
	skipFleetMetrics       bool
	probeTimeout           time.Duration
	reverseReprobeEvery    time.Duration
	probeMu                sync.Mutex
	lastReverseProbe       map[string]time.Time
}

func NewServer(schedClient SchedulerClient, cfg ServerConfig) *Server {
	apiKey := strings.TrimSpace(cfg.APIKey)
	nodeAPIKey := strings.TrimSpace(cfg.NodeAPIKey)
	if nodeAPIKey == "" {
		nodeAPIKey = apiKey
	}
	listTimeout := cfg.ClusterListNodeTimeout
	if listTimeout <= 0 {
		listTimeout = defaultClusterListTimeout
	}
	probeTimeout := cfg.ProbeTimeout
	if probeTimeout <= 0 {
		probeTimeout = defaultProbeTimeout
	}
	reprobeEvery := cfg.ReverseReprobeInterval
	if reprobeEvery <= 0 {
		reprobeEvery = defaultReverseReprobeEvery
	}

	m := newGatewayMetrics()
	s := &Server{
		sched:                  &instrumentedSchedulerClient{inner: schedClient, metrics: m},
		rawSched:               schedClient,
		embeddedSched:          extractEmbeddedScheduler(schedClient),
		metrics:                m,
		proxyDomains:           NormalizeProxyDomains(cfg.ProxyDomains),
		apiKey:                 apiKey,
		nodeAPIKey:             nodeAPIKey,
		clusterListNodeTimeout: listTimeout,
		relayPublicURLs:        normalizeRelayPublicURLs(cfg.RelayPublicURLs),
		skipFleetMetrics:       cfg.SkipFleetMetrics,
		probeTimeout:           probeTimeout,
		reverseReprobeEvery:    reprobeEvery,
		lastReverseProbe:       make(map[string]time.Time),
	}

	baseDialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	s.transport = &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if host, _, err := net.SplitHostPort(addr); err == nil && strings.HasSuffix(host, reverseHostSuffix) {
				nodeID := strings.TrimSuffix(host, reverseHostSuffix)
				relayAddr := relayAddrFromContext(ctx)
				if relayAddr == "" {
					if n, ok, _ := s.rawSched.GetNode(ctx, nodeID); ok && n.RelayEndpoint != "" {
						relayAddr = n.RelayEndpoint
					}
				}
				return relay.DialViaRelayConnect(ctx, relayAddr, nodeID, s.apiKey)
			}
			return baseDialer.DialContext(ctx, network, addr)
		},
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	s.probeClient = &http.Client{
		Timeout: probeTimeout,
		Transport: &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
			DialContext: (&net.Dialer{
				Timeout: probeTimeout,
			}).DialContext,
		},
	}
	return s
}

func (s *Server) Close() {
	s.transport.CloseIdleConnections()
}

// ServeHTTP dispatches Mode A subdomain traffic and authenticated cluster control-plane routes.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	rec := &statusRecorder{
		ResponseWriter: w,
		routeSource:    routeSourceControlPlane,
	}
	defer func() {
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		s.metrics.observeHTTP(r.Method, r.URL.Path, rec.routeSource, status, start)
	}()

	// 1. Mode A subdomain data-plane proxy: `<port>-<vm_id>.<domain>` (HTTP/WS/SSE/CONNECT).
	// Aligned with AgentENV: data-plane requests bypass gateway API-key auth and are authenticated
	// (if enabled) by the owning node; gateway never injects its management API key here.
	if route, err := ParseRequestHostRoute(r, s.proxyDomains); err != nil {
		rec.routeSource = routeSourceProxyHost
		writeJSONError(rec, http.StatusBadRequest, err.Error())
		return
	} else if route != nil {
		if r.Method == http.MethodConnect {
			rec.routeSource = routeSourceProxyConnect
		} else {
			rec.routeSource = routeSourceProxyHost
		}
		s.handleDataPlaneProxy(rec, r, route)
		return
	}

	// 2. Public health & Prometheus metrics probes (exempt from API-key auth, aligned with AgentENV).
	if r.URL.Path == "/healthz" {
		s.handleHealthz(rec, r)
		return
	}
	if r.URL.Path == "/metrics" {
		s.handleMetrics(rec, r)
		return
	}

	// 3. Node bootstrap/lease routes authenticate with JoinToken / minted NodeToken directly.
	if r.URL.Path == "/v1/nodes/register" || r.URL.Path == "/v1/nodes/heartbeat" {
		s.handleNodes(rec, r)
		return
	}

	// 4. Control-plane API authentication (X-API-Key or Authorization: Bearer <token>).
	if s.apiKey != "" && !s.validControlPlaneKey(r) {
		writeJSONError(rec, http.StatusUnauthorized, "unauthorized: valid X-API-Key or Bearer token required")
		return
	}

	// 5. Cluster system info (`/v1/system/info`).
	if r.URL.Path == "/v1/system/info" && r.Method == http.MethodGet {
		s.handleSystemInfo(rec, r)
		return
	}

	// 6. Node cluster lifecycle APIs (`/v1/nodes*`).
	if r.URL.Path == "/v1/nodes" || strings.HasPrefix(r.URL.Path, "/v1/nodes/") {
		s.handleNodes(rec, r)
		return
	}

	// 7. Snapshots cluster catalog & lifecycle (`/v1/snapshots*`) + async task routing (`/v1/tasks*`).
	if r.URL.Path == "/v1/snapshots" || strings.HasPrefix(r.URL.Path, "/v1/snapshots/") {
		s.handleSnapshots(rec, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/v1/tasks/") {
		s.handleTasks(rec, r)
		return
	}

	// 7b. Image builder APIs (`/v1/build`, `/v1/build/contexts`, `/v1/builds/{id}`, `/v1/builder/prune`).
	if r.URL.Path == "/v1/build" ||
		strings.HasPrefix(r.URL.Path, "/v1/build/") ||
		strings.HasPrefix(r.URL.Path, "/v1/builds/") ||
		strings.HasPrefix(r.URL.Path, "/v1/builder/") {
		s.handleBuild(rec, r)
		return
	}

	// 8. Native VM API (`/v1/vms*`) + AgentENV compatibility aliases (`/sandboxes*`).
	if r.URL.Path == "/v1/vms" || strings.HasPrefix(r.URL.Path, "/v1/vms/") {
		s.handleVms(rec, r, "/v1/vms")
		return
	}
	if r.URL.Path == "/sandboxes" || strings.HasPrefix(r.URL.Path, "/sandboxes/") {
		s.handleVms(rec, r, "/sandboxes")
		return
	}

	writeJSONError(rec, http.StatusNotFound, "unknown gateway route: "+r.URL.Path)
}

func (s *Server) validControlPlaneKey(r *http.Request) bool {
	if keys := r.Header.Values(HeaderAPIKey); len(keys) == 1 {
		if subtle.ConstantTimeCompare([]byte(s.apiKey), []byte(strings.TrimSpace(keys[0]))) == 1 {
			return true
		}
	}
	if tok := extractBearer(r.Header.Get("Authorization")); tok != "" {
		if subtle.ConstantTimeCompare([]byte(s.apiKey), []byte(tok)) == 1 {
			return true
		}
	}
	return false
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.sched.ListNodes(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "scheduler unreachable: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"nodes":  len(nodes),
	})
}

func (s *Server) handleSystemInfo(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.sched.ListNodes(r.Context())
	if err != nil {
		writeSchedulerError(w, err)
		return
	}
	placements, _ := s.sched.ListPlacements(r.Context())
	snaps, _ := s.sched.ListSnapshots(r.Context())

	readyNodes := 0
	totalVcpus := 0
	usedVcpus := 0
	totalMemMB := 0
	freeMemMB := 0
	for _, n := range nodes {
		if n.State == model.NodeStateReady {
			readyNodes++
		}
		totalVcpus += n.Capacity.TotalVcpus
		usedVcpus += n.Capacity.UsedVcpus
		totalMemMB += n.Capacity.TotalMemoryMB
		freeMemMB += n.Capacity.FreeMemoryMB
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":            "cluster",
		"nodes_total":     len(nodes),
		"nodes_ready":     readyNodes,
		"vms_total":       len(placements),
		"snapshots_total": len(snaps),
		"total_vcpus":     totalVcpus,
		"used_vcpus":      usedVcpus,
		"total_memory_mb": totalMemMB,
		"free_memory_mb":  freeMemMB,
	})
}

func (s *Server) handleNodes(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/v1/nodes/register" && r.Method == http.MethodPost:
		var req model.RegisterNodeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
		if req.JoinToken == "" {
			req.JoinToken = extractBearer(r.Header.Get("Authorization"))
		}
		s.applyRegisterProbe(r.Context(), &req)
		resp, err := s.sched.RegisterNode(r.Context(), req)
		if err != nil {
			writeSchedulerError(w, err)
			return
		}
		if resp.Connectivity == model.ConnectivityReverse && len(s.relayPublicURLs) > 0 {
			resp.RelayURLs = append([]string(nil), s.relayPublicURLs...)
		}
		writeJSON(w, http.StatusOK, resp)

	case r.URL.Path == "/v1/nodes/heartbeat" && r.Method == http.MethodPost:
		var req model.HeartbeatRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
		if req.NodeToken == "" {
			req.NodeToken = extractBearer(r.Header.Get("Authorization"))
		}
		s.applyHeartbeatProbe(r.Context(), &req)
		resp, err := s.sched.Heartbeat(r.Context(), req)
		if err != nil {
			writeSchedulerError(w, err)
			return
		}
		if resp.Connectivity == model.ConnectivityReverse && len(s.relayPublicURLs) > 0 {
			resp.RelayURLs = append([]string(nil), s.relayPublicURLs...)
		}
		writeJSON(w, http.StatusOK, resp)

	case r.URL.Path == "/v1/nodes" && r.Method == http.MethodGet:
		nodes, err := s.sched.ListNodes(r.Context())
		if err != nil {
			writeSchedulerError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes})

	case strings.HasPrefix(r.URL.Path, "/v1/nodes/"):
		tail := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/nodes/"), "/")
		parts := strings.Split(tail, "/")
		nodeID := parts[0]
		if len(parts) == 1 && r.Method == http.MethodGet {
			node, ok, err := s.sched.GetNode(r.Context(), nodeID)
			if err != nil {
				writeSchedulerError(w, err)
				return
			}
			if !ok {
				writeJSONError(w, http.StatusNotFound, "node not found")
				return
			}
			writeJSON(w, http.StatusOK, node)
			return
		}
		if len(parts) == 2 && parts[1] == "drain" && r.Method == http.MethodPost {
			var req model.DrainNodeRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				req.Draining = true
			}
			node, err := s.sched.SetDraining(r.Context(), nodeID, req.Draining)
			if err != nil {
				writeSchedulerError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, node)
			return
		}
		if len(parts) == 3 && parts[1] == "storage" && parts[2] == "cached" {
			s.proxyNodeStorageCached(w, r, nodeID)
			return
		}
		writeJSONError(w, http.StatusNotFound, "unknown node operation")

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleForkSnapshot(w http.ResponseWriter, r *http.Request, snapshotID string) {
	hintBody, err := captureRequestBody(r)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "read snapshot fork body: "+err.Error())
		return
	}

	schedReq := parseCreateScheduleHint(r, hintBody)
	schedReq.SnapshotID = snapshotID
	if schedReq.PreferNodeID == "" {
		if aff, ok, aErr := s.sched.GetAffinity(r.Context(), snapshotAffinityPrefix+snapshotID); aErr == nil && ok {
			schedReq.PreferNodeID = aff.NodeID
		}
	}

	decision, err := s.sched.Schedule(r.Context(), schedReq)
	if err != nil {
		writeSchedulerError(w, err)
		return
	}

	targetBase, relayAddr, err := s.nodeTargetURL(decision.NodeID, decision.Endpoint, decision.Connectivity, decision.RelayEndpoint)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}

	s.proxyToNode(w, r, targetBase, "/v1/snapshots/"+snapshotID+"/fork", decision.NodeID, proxyOpts{
		injectNodeAuth: true,
		relayAddr:      relayAddr,
		recordCreation: &creationRecordHint{
			decision: decision,
			schedReq: schedReq,
		},
	})
}

func (s *Server) handleVms(w http.ResponseWriter, r *http.Request, prefix string) {
	tail := strings.TrimPrefix(r.URL.Path, prefix)
	tail = strings.TrimPrefix(tail, "/")

	// Collection routes: `/v1/vms` or `/sandboxes`.
	if tail == "" {
		switch r.Method {
		case http.MethodGet:
			s.handleListVms(w, r)
		case http.MethodPost:
			s.handleCreateVm(w, r, prefix)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
		return
	}

	// Batch multi-VM metrics aggregation: `GET /v1/vms/metrics?vm_ids=...` or `/sandboxes/metrics?sandbox_ids=...`
	if tail == "metrics" {
		s.handleBatchVmMetrics(w, r, prefix)
		return
	}

	parts := strings.Split(tail, "/")
	vmID := parts[0]

	// Intra-node COW fork: `POST /v1/vms/{id}/fork`
	if len(parts) == 2 && parts[1] == "fork" && r.Method == http.MethodPost {
		s.handleForkVm(w, r, vmID)
		return
	}

	// Single-VM targeted operations (`GET/DELETE /v1/vms/{id}`, `POST /v1/vms/{id}/exec`,
	// `/exec/stream`, `/stop`, `/start`, `/pause`, `/resume`, `/snapshot`, `/files/*`, `/gui/*`, `/proxy/*`, etc.).
	placement, err := s.sched.GetPlacement(r.Context(), vmID)
	if err != nil {
		writeSchedulerError(w, err)
		return
	}

	targetBase, relayAddr, err := s.nodeTargetURL(placement.NodeID, placement.Endpoint, placement.Connectivity, placement.RelayEndpoint)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}

	// Translate `/sandboxes/{id}...` compatibility path to `/v1/vms/{id}...` on nai-manager,
	// preserving percent-encoded path segments via RawPath.
	upstreamPath := r.URL.Path
	upstreamRawPath := r.URL.RawPath
	if prefix == "/sandboxes" {
		upstreamPath = "/v1/vms/" + tail
		if r.URL.RawPath != "" && strings.HasPrefix(r.URL.RawPath, "/sandboxes/") {
			upstreamRawPath = "/v1/vms/" + strings.TrimPrefix(r.URL.RawPath, "/sandboxes/")
		}
	}

	deleteAfterSuccess := len(parts) == 1 && r.Method == http.MethodDelete
	var nextState string
	if len(parts) == 2 && r.Method == http.MethodPost {
		switch parts[1] {
		case "start", "resume":
			nextState = "running"
		case "stop":
			nextState = "stopped"
		case "pause":
			nextState = "paused"
		}
	}

	var snapshotAffinity *affinityRecordHint
	if len(parts) == 2 && parts[1] == "snapshots" && r.Method == http.MethodPost {
		snapshotAffinity = &affinityRecordHint{
			keyPrefix: snapshotAffinityPrefix,
			jsonField: "snapshot_id",
			ttl:       snapshotAffinityTTL,
			entry: model.BuildAffinity{
				NodeID:        placement.NodeID,
				Endpoint:      placement.Endpoint,
				Connectivity:  placement.Connectivity,
				RelayEndpoint: placement.RelayEndpoint,
			},
		}
	}

	s.proxyToNode(w, r, targetBase, upstreamPath, placement.NodeID, proxyOpts{
		injectNodeAuth:  true,
		relayAddr:       relayAddr,
		upstreamRawPath: upstreamRawPath,
		recordAffinity:  snapshotAffinity,
		onStatus: func(status int) {
			if deleteAfterSuccess && (status < 300 || status == http.StatusNotFound) {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_ = s.sched.DeletePlacement(ctx, vmID)
				return
			}
			if nextState != "" && status >= 200 && status < 300 {
				updated := placement
				updated.State = nextState
				updated.UpdatedAt = time.Now().UTC()
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_ = s.sched.PutPlacement(ctx, updated)
			}
		},
	})
}

// handleListVms performs real-time scatter-gather fan-out across live nodes (aligned with AgentENV's
// cluster_list.go) so callers always see up-to-date VM lifecycle state rather than stale scheduler caches.
func (s *Server) handleListVms(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.sched.ListNodes(r.Context())
	if err != nil {
		writeSchedulerError(w, err)
		return
	}

	filterNode := strings.TrimSpace(r.URL.Query().Get("node_id"))
	allowPartial := true
	if raw := strings.TrimSpace(r.Header.Get(HeaderAllowPartial)); raw != "" {
		if parsed, parseErr := strconv.ParseBool(raw); parseErr == nil {
			allowPartial = parsed
		}
	}

	targets := make([]model.NodeInfo, 0, len(nodes))
	for _, n := range nodes {
		if !nodeReachableForRouting(n) {
			continue
		}
		if filterNode != "" && n.NodeID != filterNode {
			continue
		}
		targets = append(targets, n)
	}

	if len(targets) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"vms": []any{}})
		return
	}

	type nodeListResult struct {
		nodeID string
		vms    []map[string]any
		err    error
	}

	results := make([]nodeListResult, len(targets))
	var wg sync.WaitGroup
	for i, n := range targets {
		wg.Add(1)
		go func(idx int, node model.NodeInfo) {
			defer wg.Done()
			vms, fetchErr := s.fetchNodeVmList(r.Context(), node)
			results[idx] = nodeListResult{nodeID: node.NodeID, vms: vms, err: fetchErr}
		}(i, n)
	}
	wg.Wait()

	var unreachable []string
	byID := make(map[string]map[string]any)
	var anonymous []map[string]any
	for _, res := range results {
		if res.err != nil {
			unreachable = append(unreachable, res.nodeID)
			s.metrics.unreachableNodes.Inc("list_vms")
			continue
		}
		for _, vm := range res.vms {
			if _, ok := vm["node_id"]; !ok {
				vm["node_id"] = res.nodeID
			}
			id := vmIDFromMap(vm)
			if id == "" {
				anonymous = append(anonymous, vm)
				continue
			}
			byID[id] = vm
		}
	}

	sort.Strings(unreachable)
	if len(unreachable) > 0 && !allowPartial {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("unreachable nodes during cluster list: %s", strings.Join(unreachable, ", ")))
		return
	}
	if len(unreachable) == len(targets) {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("all nodes unreachable during cluster list: %s", strings.Join(unreachable, ", ")))
		return
	}

	merged := make([]map[string]any, 0, len(byID)+len(anonymous))
	for _, vm := range byID {
		merged = append(merged, vm)
	}
	sort.Slice(merged, func(i, j int) bool {
		return vmIDFromMap(merged[i]) < vmIDFromMap(merged[j])
	})
	merged = append(merged, anonymous...)

	if len(unreachable) > 0 {
		w.Header().Set(HeaderUnreachableNodeCount, strconv.Itoa(len(unreachable)))
		w.Header().Set(HeaderUnreachableNodes, strings.Join(unreachable, ","))
	}
	writeJSON(w, http.StatusOK, map[string]any{"vms": merged})
}

func (s *Server) fetchNodeVmList(ctx context.Context, node model.NodeInfo) ([]map[string]any, error) {
	nodeCtx, cancel := context.WithTimeout(ctx, s.clusterListNodeTimeout)
	defer cancel()

	targetBase, relayAddr, err := s.nodeTargetURL(node.NodeID, node.Endpoint, node.EffectiveConnectivity(), node.RelayEndpoint)
	if err != nil {
		return nil, err
	}
	targetURL := *targetBase
	targetURL.Path = "/v1/vms"

	req, err := http.NewRequestWithContext(withRelayAddr(nodeCtx, relayAddr), http.MethodGet, targetURL.String(), nil)
	if err != nil {
		return nil, err
	}
	s.applyNodeAuth(req)

	resp, err := s.transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("node %s returned HTTP %d", node.NodeID, resp.StatusCode)
	}

	body, err := readBodyWithLimit(resp.Body, maxAssignmentResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("read node %s VM list: %w", node.NodeID, err)
	}

	// Accept either `{"vms": [...]}` or a bare JSON array `[...]`.
	var arr []map[string]any
	if err := json.Unmarshal(body, &arr); err == nil {
		return arr, nil
	}
	var wrap struct {
		Vms []map[string]any `json:"vms"`
	}
	if err := json.Unmarshal(body, &wrap); err == nil && wrap.Vms != nil {
		return wrap.Vms, nil
	}
	return nil, fmt.Errorf("unexpected VM list payload from node %s", node.NodeID)
}

func (s *Server) handleCreateVm(w http.ResponseWriter, r *http.Request, prefix string) {
	hintBody, err := captureRequestBody(r)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "read request body: "+err.Error())
		return
	}

	schedReq := parseCreateScheduleHint(r, hintBody)
	decision, err := s.sched.Schedule(r.Context(), schedReq)
	if err != nil {
		writeSchedulerError(w, err)
		return
	}

	targetBase, relayAddr, err := s.nodeTargetURL(decision.NodeID, decision.Endpoint, decision.Connectivity, decision.RelayEndpoint)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}

	upstreamPath := "/v1/vms"
	if prefix == "/v1/vms" {
		upstreamPath = r.URL.Path
	}

	s.proxyToNode(w, r, targetBase, upstreamPath, decision.NodeID, proxyOpts{
		injectNodeAuth: true,
		relayAddr:      relayAddr,
		recordCreation: &creationRecordHint{
			decision: decision,
			schedReq: schedReq,
		},
	})
}

func (s *Server) handleForkVm(w http.ResponseWriter, r *http.Request, sourceVmID string) {
	hintBody, err := captureRequestBody(r)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "read fork request body: "+err.Error())
		return
	}

	schedReq := parseCreateScheduleHint(r, hintBody)
	schedReq.SourceVmID = sourceVmID

	decision, err := s.sched.Schedule(r.Context(), schedReq)
	if err != nil {
		writeSchedulerError(w, err)
		return
	}

	targetBase, relayAddr, err := s.nodeTargetURL(decision.NodeID, decision.Endpoint, decision.Connectivity, decision.RelayEndpoint)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}

	s.proxyToNode(w, r, targetBase, "/v1/vms/"+sourceVmID+"/fork", decision.NodeID, proxyOpts{
		injectNodeAuth: true,
		relayAddr:      relayAddr,
		recordCreation: &creationRecordHint{
			decision: decision,
			schedReq: schedReq,
		},
	})
}

func (s *Server) handleDataPlaneProxy(w http.ResponseWriter, r *http.Request, route *HostRoute) {
	placement, err := s.sched.GetPlacement(r.Context(), route.VmID)
	if err != nil {
		writeSchedulerError(w, err)
		return
	}

	if r.Method == http.MethodConnect {
		s.handleDataPlaneConnect(w, r, placement, route)
		return
	}

	targetBase, relayAddr, err := s.nodeTargetURL(placement.NodeID, placement.Endpoint, placement.Connectivity, placement.RelayEndpoint)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}

	prefix := fmt.Sprintf("/v1/vms/%s/proxy/%d", route.VmID, route.TargetPort)
	upstreamPath := prefix + r.URL.Path
	upstreamRawPath := ""
	if r.URL.RawPath != "" {
		upstreamRawPath = prefix + r.URL.RawPath
	}
	extraHeaders := map[string]string{
		HeaderTargetPort: fmt.Sprintf("%d", route.TargetPort),
	}
	if r.Header.Get("X-Forwarded-Host") == "" && strings.TrimSpace(r.Host) != "" {
		extraHeaders["X-Forwarded-Host"] = r.Host
	}
	s.proxyToNode(w, r, targetBase, upstreamPath, placement.NodeID, proxyOpts{
		injectNodeAuth:  false, // Data-plane requests never receive gateway management credentials.
		relayAddr:       relayAddr,
		upstreamRawPath: upstreamRawPath,
		extraHeaders:    extraHeaders,
	})
}

func (s *Server) handleDataPlaneConnect(w http.ResponseWriter, r *http.Request, placement model.VmPlacement, route *HostRoute) {
	if r.ProtoMajor != 1 || r.ProtoMinor != 1 {
		writeJSONError(w, http.StatusNotImplemented, "CONNECT requires HTTP/1.1")
		return
	}

	proxyStart := time.Now()
	proxyStatus := http.StatusOK
	defer func() {
		s.metrics.observeUpstreamProxy(fmt.Sprintf("/v1/vms/%s/proxy/%d", route.VmID, route.TargetPort), proxyStatus, proxyStart)
	}()

	setupCtx, cancel := context.WithTimeout(r.Context(), defaultConnectSetupTimeout)
	defer cancel()

	nodeConn, err := s.dialNodeRaw(setupCtx, placement)
	if err != nil {
		proxyStatus = http.StatusBadGateway
		writeJSONError(w, http.StatusBadGateway, "dial node for CONNECT: "+err.Error())
		return
	}
	if deadline, ok := setupCtx.Deadline(); ok {
		_ = nodeConn.SetDeadline(deadline)
	}

	// Replay the client's CONNECT request to the node's nai-manager for `<vm_id>:<port>`,
	// preserving all custom client headers while stripping hop-by-hop headers (aligned with AgentENV connect.go).
	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n",
		route.VmID, route.TargetPort, route.VmID, route.TargetPort)
	hdr := r.Header.Clone()
	removeConnectHopByHopHeaders(hdr)
	hdr.Del("Host")
	hdr.Set(HeaderTargetPort, strconv.Itoa(route.TargetPort))
	if hdr.Get("X-Forwarded-Host") == "" && strings.TrimSpace(r.Host) != "" {
		hdr.Set("X-Forwarded-Host", r.Host)
	}
	if err := hdr.Write(&reqBuf); err != nil {
		_ = nodeConn.Close()
		proxyStatus = http.StatusBadGateway
		writeJSONError(w, http.StatusBadGateway, "encode upstream CONNECT headers: "+err.Error())
		return
	}
	reqBuf.WriteString("\r\n")
	if _, err := nodeConn.Write(reqBuf.Bytes()); err != nil {
		_ = nodeConn.Close()
		proxyStatus = http.StatusBadGateway
		writeJSONError(w, http.StatusBadGateway, "write upstream CONNECT: "+err.Error())
		return
	}

	br := bufio.NewReader(nodeConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = nodeConn.Close()
		proxyStatus = http.StatusBadGateway
		writeJSONError(w, http.StatusBadGateway, "read upstream CONNECT response: "+err.Error())
		return
	}
	proxyStatus = resp.StatusCode
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Preserve upstream node rejection status, headers, and bounded body verbatim (aligned with AgentENV connect.go).
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()
		_ = nodeConn.Close()
		removeConnectHopByHopHeaders(resp.Header)
		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(body)
		return
	}

	// Lift setup deadline now that the tunnel is established (aligned with AgentENV connect.go).
	_ = nodeConn.SetDeadline(time.Time{})

	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = nodeConn.Close()
		writeJSONError(w, http.StatusInternalServerError, "hijacking unsupported")
		return
	}
	clientConn, clientRW, err := hj.Hijack()
	if err != nil {
		_ = nodeConn.Close()
		return
	}
	defer func() {
		_ = clientConn.Close()
		_ = nodeConn.Close()
	}()
	_ = clientConn.SetDeadline(time.Time{})

	// Strip hop-by-hop / framing headers per RFC 9110 §9.3.6 before confirming establishment,
	// while preserving any custom upstream response headers.
	removeConnectHopByHopHeaders(resp.Header)
	statusLine := strings.TrimSpace(resp.Status)
	if statusLine == "" {
		statusLine = "200 Connection Established"
	}
	_, err = fmt.Fprintf(clientRW, "HTTP/1.1 %s\r\n", statusLine)
	if err == nil {
		err = resp.Header.Write(clientRW)
	}
	if err == nil {
		_, err = clientRW.WriteString("\r\n")
	}
	if err == nil {
		err = clientRW.Flush()
	}
	if err != nil {
		return
	}

	var upstreamReader io.Reader = nodeConn
	if br.Buffered() > 0 {
		upstreamReader = io.MultiReader(br, nodeConn)
	}
	var clientReader io.Reader = clientConn
	if clientRW.Reader.Buffered() > 0 {
		clientReader = io.MultiReader(clientRW.Reader, clientConn)
	}

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(nodeConn, clientReader)
		if cw, ok := nodeConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, upstreamReader)
		if cw, ok := clientConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

// removeConnectHopByHopHeaders strips connection-scoped headers (including Connection-nominated
// ones) before replaying CONNECT requests or responses, aligned with AgentENV connect.go.
func removeConnectHopByHopHeaders(header http.Header) {
	for _, value := range header.Values("Connection") {
		for _, token := range strings.Split(value, ",") {
			if token = strings.TrimSpace(token); token != "" {
				header.Del(token)
			}
		}
	}
	for _, name := range []string{
		"Connection",
		"Proxy-Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Te",
		"Trailer",
		"Transfer-Encoding",
		"Content-Length",
		"Upgrade",
	} {
		header.Del(name)
	}
}

func (s *Server) dialNodeRaw(ctx context.Context, p model.VmPlacement) (net.Conn, error) {
	if p.Connectivity == model.ConnectivityReverse && strings.TrimSpace(p.RelayEndpoint) != "" {
		return relay.DialViaRelayConnect(ctx, p.RelayEndpoint, p.NodeID, s.apiKey)
	}
	u, err := url.Parse(p.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("invalid node endpoint %q: %w", p.Endpoint, err)
	}
	host := u.Host
	if _, _, err := net.SplitHostPort(host); err != nil {
		if u.Scheme == "https" {
			host += ":443"
		} else {
			host += ":80"
		}
	}
	d := net.Dialer{Timeout: defaultConnectSetupTimeout}
	return d.DialContext(ctx, "tcp", host)
}

func (s *Server) nodeBaseURL(nodeID, endpoint string) (*url.URL, error) {
	u, _, err := s.nodeTargetURL(nodeID, endpoint, model.ConnectivityDirect, "")
	return u, err
}

func (s *Server) applyNodeAuth(req *http.Request) {
	if s.nodeAPIKey == "" {
		return
	}
	req.Header.Set(HeaderAPIKey, s.nodeAPIKey)
	req.Header.Set("Authorization", "Bearer "+s.nodeAPIKey)
}

type creationRecordHint struct {
	decision model.ScheduleResponse
	schedReq model.ScheduleRequest
}

type proxyOpts struct {
	injectNodeAuth  bool
	relayAddr       string
	upstreamRawPath string
	extraHeaders    map[string]string
	recordCreation  *creationRecordHint
	recordAffinity  *affinityRecordHint
	onStatus        func(status int)
}

func (s *Server) proxyToNode(
	w http.ResponseWriter,
	r *http.Request,
	targetBase *url.URL,
	upstreamPath string,
	nodeID string,
	opts proxyOpts,
) {
	if opts.relayAddr != "" {
		r = r.WithContext(withRelayAddr(r.Context(), opts.relayAddr))
	}
	proxyStart := time.Now()
	proxyStatus := http.StatusOK
	rp := &httputil.ReverseProxy{
		Transport:     s.transport,
		FlushInterval: -1, // Zero-latency flush for SSE / streaming exec / logs.
		Director: func(out *http.Request) {
			out.URL.Scheme = targetBase.Scheme
			out.URL.Host = targetBase.Host
			out.URL.Path = upstreamPath
			if opts.upstreamRawPath != "" {
				out.URL.RawPath = opts.upstreamRawPath
			} else if upstreamPath == r.URL.Path {
				out.URL.RawPath = r.URL.RawPath
			} else {
				out.URL.RawPath = ""
			}
			out.URL.RawQuery = r.URL.RawQuery
			out.Host = targetBase.Host
			for k, v := range opts.extraHeaders {
				out.Header.Set(k, v)
			}
			if opts.injectNodeAuth {
				s.applyNodeAuth(out)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			proxyStatus = resp.StatusCode
			resp.Header.Set(HeaderNodeID, nodeID)
			if opts.recordCreation != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
				if err := s.recordCreationFromResponse(resp, opts.recordCreation); err != nil {
					return err
				}
			}
			if opts.recordAffinity != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
				if err := s.recordAffinityFromResponse(resp, opts.recordAffinity); err != nil {
					return err
				}
			}
			if opts.onStatus != nil {
				opts.onStatus(resp.StatusCode)
			}
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, err error) {
			proxyStatus = http.StatusBadGateway
			writeJSONError(rw, http.StatusBadGateway, fmt.Sprintf("proxy to node %s failed: %v", nodeID, err))
		},
	}
	rp.ServeHTTP(w, r)
	s.metrics.observeUpstreamProxy(upstreamPath, proxyStatus, proxyStart)
}

// recordCreationFromResponse reads a bounded create/fork response body, restores it for the client,
// and records the resulting VM placement(s) in nai-scheduler (aligned with AgentENV's ModifyResponse).
func (s *Server) recordCreationFromResponse(resp *http.Response, hint *creationRecordHint) error {
	body, err := readBodyWithLimit(resp.Body, maxAssignmentResponseBytes)
	_ = resp.Body.Close()
	if err != nil {
		return fmt.Errorf("read create/fork response body: %w", err)
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))

	ids := extractVmIDsFromJSON(body)
	if len(ids) == 0 && hint.schedReq.VmID != "" {
		ids = []string{hint.schedReq.VmID}
	}
	state := extractVmStateFromJSON(body, "running")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for _, vmID := range ids {
		_ = s.sched.PutPlacement(ctx, model.VmPlacement{
			VmID:         vmID,
			NodeID:       hint.decision.NodeID,
			Endpoint:     hint.decision.Endpoint,
			State:        state,
			Image:        hint.schedReq.Image,
			Vcpus:        hint.schedReq.Vcpus,
			MemoryMB:     hint.schedReq.MemoryMB,
			GuiEnabled:   hint.schedReq.GuiEnabled,
			WorkloadKind: hint.schedReq.WorkloadKind,
			UpdatedAt:    time.Now().UTC(),
		})
	}
	return nil
}

// captureRequestBody buffers up to maxHintBodyBytes to extract scheduling hints without ever
// truncating larger request bodies (aligned with AgentENV's schedule_hint.go).
func captureRequestBody(r *http.Request) ([]byte, error) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, nil
	}
	orig := r.Body
	buf, err := io.ReadAll(io.LimitReader(orig, maxHintBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(buf)) > maxHintBodyBytes {
		r.Body = &prefixedBody{
			Reader: io.MultiReader(bytes.NewReader(buf), orig),
			closer: orig,
		}
		return nil, nil
	}
	_ = orig.Close()
	r.Body = io.NopCloser(bytes.NewReader(buf))
	r.ContentLength = int64(len(buf))
	return buf, nil
}

type prefixedBody struct {
	io.Reader
	closer io.Closer
}

func (b *prefixedBody) Close() error { return b.closer.Close() }

// readBodyWithLimit reads up to limit bytes and returns an error if the body exceeds limit.
func readBodyWithLimit(src io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(src, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("response body exceeds %d byte limit", limit)
	}
	return data, nil
}

func parseCreateScheduleHint(r *http.Request, body []byte) model.ScheduleRequest {
	type device struct {
		Type string `json:"type"`
	}
	hasDisplay := func(devices []device) bool {
		for _, d := range devices {
			if d.Type == "display" {
				return true
			}
		}
		return false
	}
	var payload struct {
		ID            string            `json:"id"`
		VmID          string            `json:"vm_id"`
		Name          string            `json:"name"`
		Image         string            `json:"image"`
		ImageID       string            `json:"image_id"`
		LayerDigests  []string          `json:"layer_digests"`
		SnapshotID    string            `json:"snapshot_id"`
		Snapshot      string            `json:"snapshot"`
		Vcpus         int               `json:"vcpus"`
		CPU           int               `json:"cpu"`
		CPUs          int               `json:"cpus"`
		MemoryMB      int               `json:"memory_mb"`
		MemoryMiB     int               `json:"memory_mib"`
		DiskGB        int               `json:"disk_gb"`
		Gui           bool              `json:"gui"`
		GuiEnabled    bool              `json:"gui_enabled"`
		Devices       []device          `json:"devices"`
		WorkloadKind  string            `json:"workload_kind"`
		PreferRegion  string            `json:"prefer_region"`
		PreferDC      string            `json:"prefer_dc"`
		PreferNodeID  string            `json:"prefer_node_id"`
		RequireLabels map[string]string `json:"require_labels"`
		Config        *struct {
			VmID             string   `json:"vm_id"`
			ImageID          string   `json:"image_id"`
			SnapshotParentID string   `json:"snapshot_parent_id"`
			CPUs             int      `json:"cpus"`
			Vcpus            int      `json:"vcpus"`
			MemoryMiB        int      `json:"memory_mib"`
			MemoryMB         int      `json:"memory_mb"`
			Devices          []device `json:"devices"`
		} `json:"config"`
	}
	if len(body) > 0 {
		_ = json.Unmarshal(body, &payload)
	}

	vmID := firstNonEmpty(payload.VmID, payload.ID)
	image := firstNonEmpty(payload.Image, payload.ImageID)
	snapID := firstNonEmpty(payload.SnapshotID, payload.Snapshot)
	vcpus := payload.Vcpus
	if vcpus == 0 {
		vcpus = payload.CPU
	}
	if vcpus == 0 {
		vcpus = payload.CPUs
	}
	memMB := payload.MemoryMB
	if memMB == 0 {
		memMB = payload.MemoryMiB
	}
	guiEnabled := payload.Gui || payload.GuiEnabled || hasDisplay(payload.Devices)

	if payload.Config != nil {
		if vmID == "" {
			vmID = payload.Config.VmID
		}
		if image == "" {
			image = payload.Config.ImageID
		}
		if snapID == "" {
			snapID = payload.Config.SnapshotParentID
		}
		if vcpus == 0 {
			vcpus = payload.Config.CPUs
			if vcpus == 0 {
				vcpus = payload.Config.Vcpus
			}
		}
		if memMB == 0 {
			memMB = payload.Config.MemoryMiB
			if memMB == 0 {
				memMB = payload.Config.MemoryMB
			}
		}
		if hasDisplay(payload.Config.Devices) {
			guiEnabled = true
		}
	}

	req := model.ScheduleRequest{
		VmID:          vmID,
		Image:         image,
		LayerDigests:  payload.LayerDigests,
		SnapshotID:    snapID,
		Vcpus:         vcpus,
		MemoryMB:      memMB,
		DiskGB:        payload.DiskGB,
		GuiEnabled:    guiEnabled,
		WorkloadKind:  model.WorkloadKind(payload.WorkloadKind),
		PreferRegion:  firstNonEmpty(payload.PreferRegion, r.Header.Get(HeaderPreferRegion)),
		PreferDC:      firstNonEmpty(payload.PreferDC, r.Header.Get(HeaderPreferDC)),
		PreferNodeID:  firstNonEmpty(payload.PreferNodeID, r.Header.Get(HeaderPreferNode)),
		RequireLabels: payload.RequireLabels,
	}
	if hdrDigests := strings.TrimSpace(r.Header.Get(HeaderLayerDigests)); hdrDigests != "" {
		for _, d := range strings.Split(hdrDigests, ",") {
			if t := strings.TrimSpace(d); t != "" {
				req.LayerDigests = append(req.LayerDigests, t)
			}
		}
	}
	return req
}

func vmIDFromMap(m map[string]any) string {
	for _, k := range []string{"vm_id", "id", "sandboxID", "sandbox_id"} {
		if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func extractVmIDFromJSON(body []byte) string {
	ids := extractVmIDsFromJSON(body)
	if len(ids) > 0 {
		return ids[0]
	}
	return ""
}

func extractVmIDsFromJSON(body []byte) []string {
	var raw any
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil
	}
	var out []string
	var collect func(v any)
	collect = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if id := vmIDFromMap(x); id != "" {
				out = append(out, id)
				return
			}
			for _, k := range []string{"vms", "items", "data"} {
				if sub, ok := x[k]; ok {
					collect(sub)
				}
			}
		case []any:
			for _, item := range x {
				collect(item)
			}
		}
	}
	collect(raw)
	return out
}

func extractVmStateFromJSON(body []byte, fallback string) string {
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return fallback
	}
	if s, ok := m["state"].(string); ok && strings.TrimSpace(s) != "" {
		return strings.TrimSpace(s)
	}
	return fallback
}

func writeSchedulerError(w http.ResponseWriter, err error) {
	var httpErr *SchedulerHTTPError
	if errors.As(err, &httpErr) && httpErr.StatusCode >= 400 && httpErr.StatusCode < 600 {
		writeJSONError(w, httpErr.StatusCode, httpErr.Message)
		return
	}
	switch {
	case errors.Is(err, sched.ErrInvalidJoinToken), errors.Is(err, sched.ErrInvalidNodeToken):
		writeJSONError(w, http.StatusUnauthorized, err.Error())
	case errors.Is(err, sched.ErrInvalidNodeID), errors.Is(err, sched.ErrMissingEndpoint):
		writeJSONError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, sched.ErrNodeNotFound), errors.Is(err, sched.ErrSourceVmNotFound), errors.Is(err, ErrPlacementNotFound):
		writeJSONError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, sched.ErrNoEligibleNode), errors.Is(err, sched.ErrSourceNodeNotReady):
		writeJSONError(w, http.StatusServiceUnavailable, err.Error())
	default:
		writeJSONError(w, http.StatusBadGateway, err.Error())
	}
}

func extractBearer(authHeader string) string {
	fields := strings.Fields(authHeader)
	if len(fields) == 2 && strings.EqualFold(fields[0], "Bearer") {
		return fields[1]
	}
	return ""
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return strings.TrimSpace(b)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, model.APIError{Error: msg})
}
