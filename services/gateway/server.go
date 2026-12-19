package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/naios/nai/services/pkg/model"
	"github.com/naios/nai/services/pkg/tunnel"
	sched "github.com/naios/nai/services/scheduler"
)

const (
	HeaderNodeID         = "X-Nai-Node-Id"
	HeaderPreferRegion   = "X-Nai-Prefer-Region"
	HeaderPreferDC       = "X-Nai-Prefer-DC"
	HeaderPreferNode     = "X-Nai-Prefer-Node"
	HeaderLayerDigests   = "X-Nai-Layer-Digests"
	HeaderTargetPort     = "X-Nai-Target-Port"
	maxCreateBodyInspect = 4 * 1024 * 1024
)

// ServerConfig configures nai-gateway.
type ServerConfig struct {
	ProxyDomains []string
}

// Server implements nai-gateway: unified control-plane router, AgentENV-compatible sandbox gateway,
// outbound yamux reverse-tunnel hub, and Mode A `<port>-<vm_id>.<domain>` data-plane proxy.
type Server struct {
	sched        SchedulerClient
	hub          *tunnel.Hub
	transport    *http.Transport
	proxyDomains []string
}

func NewServer(schedClient SchedulerClient, cfg ServerConfig) *Server {
	var srv *Server
	hub := tunnel.NewHub(
		func(nodeID, token string) bool {
			return schedClient.ValidateNodeToken(nodeID, token)
		},
		func(nodeID string, connected bool) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = schedClient.SetTunnelConnected(ctx, nodeID, connected)
		},
	)
	srv = &Server{
		sched:        schedClient,
		hub:          hub,
		transport:    hub.NewHTTPTransport(),
		proxyDomains: NormalizeProxyDomains(cfg.ProxyDomains),
	}
	return srv
}

func (s *Server) TunnelHub() *tunnel.Hub { return s.hub }

func (s *Server) Close() {
	s.hub.Close()
	s.transport.CloseIdleConnections()
}

// ServeHTTP dispatches Mode A subdomain traffic, reverse-tunnel upgrades, and cluster API routes.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 1. Reverse tunnel upgrade endpoint (cross-DC / NAT Mac nodes dial outbound here).
	if r.URL.Path == "/internal/v1/tunnel/connect" {
		s.hub.HandleUpgrade(w, r)
		return
	}

	// 2. Mode A subdomain data-plane proxy: `<port>-<vm_id>.<domain>` (HTTP/WS/SSE/CONNECT).
	if route, err := ParseRequestHostRoute(r, s.proxyDomains); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	} else if route != nil {
		s.handleDataPlaneProxy(w, r, route)
		return
	}

	// 3. Health & tunnel observability.
	switch r.URL.Path {
	case "/healthz":
		s.handleHealthz(w, r)
		return
	case "/internal/v1/tunnels":
		writeJSON(w, http.StatusOK, map[string]any{"tunnels": s.hub.ListSessions()})
		return
	}

	// 3b. Cluster system info (`/v1/system/info`).
	if r.URL.Path == "/v1/system/info" && r.Method == http.MethodGet {
		s.handleSystemInfo(w, r)
		return
	}

	// 4. Node cluster lifecycle APIs (`/v1/nodes*`).
	if r.URL.Path == "/v1/nodes" || strings.HasPrefix(r.URL.Path, "/v1/nodes/") {
		s.handleNodes(w, r)
		return
	}

	// 5. Snapshots cluster catalog (`/v1/snapshots*`).
	if r.URL.Path == "/v1/snapshots" || strings.HasPrefix(r.URL.Path, "/v1/snapshots/") {
		s.handleSnapshots(w, r)
		return
	}

	// 6. Native VM API (`/v1/vms*`) + AgentENV compatibility aliases (`/sandboxes*`).
	if r.URL.Path == "/v1/vms" || strings.HasPrefix(r.URL.Path, "/v1/vms/") {
		s.handleVms(w, r, "/v1/vms")
		return
	}
	if r.URL.Path == "/sandboxes" || strings.HasPrefix(r.URL.Path, "/sandboxes/") {
		s.handleVms(w, r, "/sandboxes")
		return
	}

	writeJSONError(w, http.StatusNotFound, "unknown gateway route: "+r.URL.Path)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.sched.ListNodes(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "scheduler unreachable: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"nodes":          len(nodes),
		"active_tunnels": len(s.hub.ListSessions()),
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
		"active_tunnels":  len(s.hub.ListSessions()),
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
		resp, err := s.sched.RegisterNode(r.Context(), req)
		if err != nil {
			writeSchedulerError(w, err)
			return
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
		if s.hub.Connected(req.NodeID) {
			req.TunnelConnected = true
		}
		resp, err := s.sched.Heartbeat(r.Context(), req)
		if err != nil {
			writeSchedulerError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, resp)

	case r.URL.Path == "/v1/nodes" && r.Method == http.MethodGet:
		nodes, err := s.sched.ListNodes(r.Context())
		if err != nil {
			writeSchedulerError(w, err)
			return
		}
		for i := range nodes {
			if s.hub.Connected(nodes[i].NodeID) {
				nodes[i].TunnelConnected = true
			}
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
			if s.hub.Connected(nodeID) {
				node.TunnelConnected = true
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
		writeJSONError(w, http.StatusNotFound, "unknown node operation")

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleSnapshots(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/v1/snapshots" && r.Method == http.MethodGet {
		snaps, err := s.sched.ListSnapshots(r.Context())
		if err != nil {
			writeSchedulerError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"snapshots": snaps})
		return
	}
	if strings.HasPrefix(r.URL.Path, "/v1/snapshots/") {
		tail := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/snapshots/"), "/")
		parts := strings.Split(tail, "/")
		if len(parts) == 2 && parts[1] == "fork" && r.Method == http.MethodPost {
			s.handleForkSnapshot(w, r, parts[0])
			return
		}
	}
	writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
}

func (s *Server) handleForkSnapshot(w http.ResponseWriter, r *http.Request, snapshotID string) {
	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, maxCreateBodyInspect))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "read snapshot fork body: "+err.Error())
		return
	}
	_ = r.Body.Close()

	schedReq := parseCreateScheduleHint(r, bodyBytes)
	schedReq.SnapshotID = snapshotID

	decision, err := s.sched.Schedule(r.Context(), schedReq)
	if err != nil {
		writeSchedulerError(w, err)
		return
	}

	targetBase, err := s.nodeBaseURL(decision.NodeID, decision.Endpoint, decision.Transport)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}

	respStatus, respHeader, respBody, err := s.roundTripToNode(
		r.Context(),
		http.MethodPost,
		targetBase,
		"/v1/snapshots/"+snapshotID+"/fork",
		r.URL.RawQuery,
		r.Header,
		bodyBytes,
	)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "upstream node snapshot fork failed: "+err.Error())
		return
	}

	if respStatus >= 200 && respStatus < 300 {
		for _, childID := range extractVmIDsFromJSON(respBody) {
			_ = s.sched.PutPlacement(r.Context(), model.VmPlacement{
				VmID:         childID,
				NodeID:       decision.NodeID,
				Endpoint:     decision.Endpoint,
				Transport:    decision.Transport,
				State:        "running",
				Image:        schedReq.Image,
				WorkloadKind: schedReq.WorkloadKind,
				UpdatedAt:    time.Now().UTC(),
			})
		}
	}

	copyHeaders(w.Header(), respHeader)
	w.Header().Set(HeaderNodeID, decision.NodeID)
	w.WriteHeader(respStatus)
	_, _ = w.Write(respBody)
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

	parts := strings.Split(tail, "/")
	vmID := parts[0]

	// Intra-node COW fork: `POST /v1/vms/{id}/fork`
	if len(parts) == 2 && parts[1] == "fork" && r.Method == http.MethodPost {
		s.handleForkVm(w, r, vmID)
		return
	}

	// Single-VM targeted operations (`GET/DELETE /v1/vms/{id}`, `POST /v1/vms/{id}/exec`,
	// `/exec/stream`, `/stop`, `/start`, `/snapshot`, `/files/*`, `/gui/*`, `/proxy/*`, etc.).
	placement, err := s.sched.GetPlacement(r.Context(), vmID)
	if err != nil {
		writeSchedulerError(w, err)
		return
	}

	targetBase, err := s.nodeBaseURL(placement.NodeID, placement.Endpoint, placement.Transport)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}

	// Translate `/sandboxes/{id}...` compatibility path to `/v1/vms/{id}...` on nai-manager.
	upstreamPath := r.URL.Path
	if prefix == "/sandboxes" {
		upstreamPath = "/v1/vms/" + tail
	}

	var deleteAfterSuccess bool
	if len(parts) == 1 && r.Method == http.MethodDelete {
		deleteAfterSuccess = true
	}

	s.proxyToNode(w, r, targetBase, upstreamPath, placement.NodeID, func(status int) {
		if deleteAfterSuccess && (status < 300 || status == http.StatusNotFound) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = s.sched.DeletePlacement(ctx, vmID)
		}
	})
}

func (s *Server) handleListVms(w http.ResponseWriter, r *http.Request) {
	placements, err := s.sched.ListPlacements(r.Context())
	if err != nil {
		writeSchedulerError(w, err)
		return
	}
	filterNode := strings.TrimSpace(r.URL.Query().Get("node_id"))
	filtered := make([]model.VmPlacement, 0, len(placements))
	for _, p := range placements {
		if filterNode != "" && p.NodeID != filterNode {
			continue
		}
		filtered = append(filtered, p)
	}
	writeJSON(w, http.StatusOK, map[string]any{"vms": filtered})
}

func (s *Server) handleCreateVm(w http.ResponseWriter, r *http.Request, prefix string) {
	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, maxCreateBodyInspect))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "read request body: "+err.Error())
		return
	}
	_ = r.Body.Close()

	schedReq := parseCreateScheduleHint(r, bodyBytes)
	decision, err := s.sched.Schedule(r.Context(), schedReq)
	if err != nil {
		writeSchedulerError(w, err)
		return
	}

	targetBase, err := s.nodeBaseURL(decision.NodeID, decision.Endpoint, decision.Transport)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}

	upstreamPath := "/v1/vms"
	if prefix == "/v1/vms" {
		upstreamPath = r.URL.Path
	}

	respStatus, respHeader, respBody, err := s.roundTripToNode(r.Context(), r.Method, targetBase, upstreamPath, r.URL.RawQuery, r.Header, bodyBytes)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "upstream node create failed: "+err.Error())
		return
	}

	if respStatus >= 200 && respStatus < 300 {
		ids := extractVmIDsFromJSON(respBody)
		if len(ids) == 0 && schedReq.VmID != "" {
			ids = []string{schedReq.VmID}
		}
		state := extractVmStateFromJSON(respBody, "running")
		for _, vmID := range ids {
			_ = s.sched.PutPlacement(r.Context(), model.VmPlacement{
				VmID:         vmID,
				NodeID:       decision.NodeID,
				Endpoint:     decision.Endpoint,
				Transport:    decision.Transport,
				State:        state,
				Image:        schedReq.Image,
				Vcpus:        schedReq.Vcpus,
				MemoryMB:     schedReq.MemoryMB,
				GuiEnabled:   schedReq.GuiEnabled,
				WorkloadKind: schedReq.WorkloadKind,
				UpdatedAt:    time.Now().UTC(),
			})
		}
	}

	copyHeaders(w.Header(), respHeader)
	w.Header().Set(HeaderNodeID, decision.NodeID)
	w.WriteHeader(respStatus)
	_, _ = w.Write(respBody)
}

func (s *Server) handleForkVm(w http.ResponseWriter, r *http.Request, sourceVmID string) {
	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, maxCreateBodyInspect))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "read fork request body: "+err.Error())
		return
	}
	_ = r.Body.Close()

	schedReq := parseCreateScheduleHint(r, bodyBytes)
	schedReq.SourceVmID = sourceVmID

	decision, err := s.sched.Schedule(r.Context(), schedReq)
	if err != nil {
		writeSchedulerError(w, err)
		return
	}

	targetBase, err := s.nodeBaseURL(decision.NodeID, decision.Endpoint, decision.Transport)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}

	respStatus, respHeader, respBody, err := s.roundTripToNode(r.Context(), http.MethodPost, targetBase, "/v1/vms/"+sourceVmID+"/fork", r.URL.RawQuery, r.Header, bodyBytes)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "upstream node fork failed: "+err.Error())
		return
	}

	if respStatus >= 200 && respStatus < 300 {
		for _, childID := range extractVmIDsFromJSON(respBody) {
			_ = s.sched.PutPlacement(r.Context(), model.VmPlacement{
				VmID:         childID,
				NodeID:       decision.NodeID,
				Endpoint:     decision.Endpoint,
				Transport:    decision.Transport,
				State:        "running",
				Image:        schedReq.Image,
				WorkloadKind: schedReq.WorkloadKind,
				UpdatedAt:    time.Now().UTC(),
			})
		}
	}

	copyHeaders(w.Header(), respHeader)
	w.Header().Set(HeaderNodeID, decision.NodeID)
	w.WriteHeader(respStatus)
	_, _ = w.Write(respBody)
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

	targetBase, err := s.nodeBaseURL(placement.NodeID, placement.Endpoint, placement.Transport)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}

	upstreamPath := fmt.Sprintf("/v1/vms/%s/proxy/%d%s", route.VmID, route.TargetPort, r.URL.Path)
	r.Header.Set(HeaderTargetPort, fmt.Sprintf("%d", route.TargetPort))
	if r.Header.Get("X-Forwarded-Host") == "" {
		r.Header.Set("X-Forwarded-Host", r.Host)
	}
	s.proxyToNode(w, r, targetBase, upstreamPath, placement.NodeID, nil)
}

func (s *Server) handleDataPlaneConnect(w http.ResponseWriter, r *http.Request, placement model.VmPlacement, route *HostRoute) {
	nodeConn, err := s.dialNodeRaw(r.Context(), placement)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "dial node for CONNECT: "+err.Error())
		return
	}

	// Send an HTTP CONNECT request to the node's nai-manager for `<vm_id>:<port>`.
	connectReq := fmt.Sprintf("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n%s: %d\r\n\r\n",
		route.VmID, route.TargetPort, route.VmID, route.TargetPort, HeaderTargetPort, route.TargetPort)
	if _, err := io.WriteString(nodeConn, connectReq); err != nil {
		_ = nodeConn.Close()
		writeJSONError(w, http.StatusBadGateway, "write upstream CONNECT: "+err.Error())
		return
	}

	br := bufio.NewReader(nodeConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		_ = nodeConn.Close()
		msg := "upstream CONNECT rejected"
		if err != nil {
			msg = err.Error()
		} else {
			msg = fmt.Sprintf("upstream CONNECT status %d", resp.StatusCode)
		}
		writeJSONError(w, http.StatusBadGateway, msg)
		return
	}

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

	_, _ = clientRW.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
	if err := clientRW.Flush(); err != nil {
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

func (s *Server) dialNodeRaw(ctx context.Context, p model.VmPlacement) (net.Conn, error) {
	if p.Transport == model.TransportReverseTunnel || s.hub.Connected(p.NodeID) {
		return s.hub.DialNodeContext(ctx, p.NodeID)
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
	d := net.Dialer{Timeout: 10 * time.Second}
	return d.DialContext(ctx, "tcp", host)
}

func (s *Server) nodeBaseURL(nodeID, endpoint string, transport model.TransportMode) (*url.URL, error) {
	if transport == model.TransportReverseTunnel || s.hub.Connected(nodeID) {
		if !s.hub.Connected(nodeID) {
			return nil, fmt.Errorf("node %s reverse tunnel is disconnected", nodeID)
		}
		return url.Parse(tunnel.TunnelURL(nodeID))
	}
	if strings.TrimSpace(endpoint) == "" {
		return nil, fmt.Errorf("node %s has no direct endpoint and no active tunnel", nodeID)
	}
	return url.Parse(endpoint)
}

func (s *Server) roundTripToNode(
	ctx context.Context,
	method string,
	targetBase *url.URL,
	upstreamPath string,
	rawQuery string,
	reqHeaders http.Header,
	body []byte,
) (int, http.Header, []byte, error) {
	targetURL := *targetBase
	targetURL.Path = upstreamPath
	targetURL.RawQuery = rawQuery

	outReq, err := http.NewRequestWithContext(ctx, method, targetURL.String(), bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, err
	}
	copyHeaders(outReq.Header, reqHeaders)
	outReq.Header.Del("Host")

	resp, err := s.transport.RoundTrip(outReq)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	if err != nil {
		return 0, nil, nil, err
	}
	return resp.StatusCode, resp.Header, respBody, nil
}

func (s *Server) proxyToNode(
	w http.ResponseWriter,
	r *http.Request,
	targetBase *url.URL,
	upstreamPath string,
	nodeID string,
	onStatus func(status int),
) {
	rp := &httputil.ReverseProxy{
		Transport:     s.transport,
		FlushInterval: -1, // Zero-latency flush for SSE / streaming exec / logs.
		Director: func(out *http.Request) {
			out.URL.Scheme = targetBase.Scheme
			out.URL.Host = targetBase.Host
			out.URL.Path = upstreamPath
			out.URL.RawQuery = r.URL.RawQuery
			out.Host = targetBase.Host
		},
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Set(HeaderNodeID, nodeID)
			if onStatus != nil {
				onStatus(resp.StatusCode)
			}
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, err error) {
			writeJSONError(rw, http.StatusBadGateway, fmt.Sprintf("proxy to node %s failed: %v", nodeID, err))
		},
	}
	rp.ServeHTTP(w, r)
}

func parseCreateScheduleHint(r *http.Request, body []byte) model.ScheduleRequest {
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
		Profile       string            `json:"profile"`
		WorkloadKind  string            `json:"workload_kind"`
		PreferRegion  string            `json:"prefer_region"`
		PreferDC      string            `json:"prefer_dc"`
		PreferNodeID  string            `json:"prefer_node_id"`
		RequireLabels map[string]string `json:"require_labels"`
		Config        *struct {
			VmID             string `json:"vm_id"`
			ImageID          string `json:"image_id"`
			SnapshotParentID string `json:"snapshot_parent_id"`
			CPUs             int    `json:"cpus"`
			Vcpus            int    `json:"vcpus"`
			MemoryMiB        int    `json:"memory_mib"`
			MemoryMB         int    `json:"memory_mb"`
			Profile          string `json:"profile"`
		} `json:"config"`
	}
	_ = json.Unmarshal(body, &payload)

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
	guiEnabled := payload.Gui || payload.GuiEnabled || strings.EqualFold(payload.Profile, "macos-gui")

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
		if strings.EqualFold(payload.Config.Profile, "macos-gui") {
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
	if len(req.LayerDigests) == 0 {
		if hdr := strings.TrimSpace(r.Header.Get(HeaderLayerDigests)); hdr != "" {
			for _, part := range strings.Split(hdr, ",") {
				if p := strings.TrimSpace(part); p != "" {
					req.LayerDigests = append(req.LayerDigests, p)
				}
			}
		}
	}
	return req
}

func extractVmStateFromJSON(body []byte, fallback string) string {
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return fallback
	}
	if s, ok := raw["state"].(string); ok && strings.TrimSpace(s) != "" {
		return strings.TrimSpace(s)
	}
	if data, ok := raw["data"].(map[string]any); ok {
		if s, ok := data["state"].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return fallback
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
	switch v := raw.(type) {
	case map[string]any:
		if id := vmIDFromObject(v); id != "" {
			return []string{id}
		}
		if data, ok := v["data"].(map[string]any); ok {
			if id := vmIDFromObject(data); id != "" {
				return []string{id}
			}
		}
		if list, ok := v["vms"].([]any); ok {
			return vmIDsFromSlice(list)
		}
	case []any:
		return vmIDsFromSlice(v)
	}
	return nil
}

func vmIDsFromSlice(items []any) []string {
	var out []string
	for _, item := range items {
		if obj, ok := item.(map[string]any); ok {
			if id := vmIDFromObject(obj); id != "" {
				out = append(out, id)
			}
		}
	}
	return out
}

func vmIDFromObject(obj map[string]any) string {
	for _, key := range []string{"id", "vm_id", "sandbox_id"} {
		if s, ok := obj[key].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func writeSchedulerError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, sched.ErrInvalidJoinToken), errors.Is(err, sched.ErrInvalidNodeToken):
		writeJSONError(w, http.StatusUnauthorized, err.Error())
	case errors.Is(err, sched.ErrNodeNotFound), errors.Is(err, sched.ErrSourceVmNotFound), errors.Is(err, ErrPlacementNotFound):
		writeJSONError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, sched.ErrNoEligibleNode), errors.Is(err, sched.ErrSourceNodeNotReady):
		writeJSONError(w, http.StatusServiceUnavailable, err.Error())
	case errors.Is(err, sched.ErrInvalidNodeID):
		writeJSONError(w, http.StatusBadRequest, err.Error())
	default:
		writeJSONError(w, http.StatusBadGateway, err.Error())
	}
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		for _, v := range vals {
			dst.Add(k, v)
		}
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
