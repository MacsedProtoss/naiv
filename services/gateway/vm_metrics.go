package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/nai-virt/naiv/services/pkg/model"
)

const maxBatchMetricsIDs = 100

func parseBatchMetricsIDs(r *http.Request) ([]string, error) {
	q := r.URL.Query()
	var values []string
	if v, ok := q["vm_ids"]; ok {
		values = v
	} else if v, ok := q["sandbox_ids"]; ok {
		values = v
	} else {
		return nil, fmt.Errorf("vm_ids (or sandbox_ids) query parameter is required")
	}
	if len(values) != 1 || values[0] == "" {
		return nil, fmt.Errorf("vm_ids must be a single non-empty comma-separated list")
	}
	ids := strings.Split(values[0], ",")
	if len(ids) > maxBatchMetricsIDs {
		return nil, fmt.Errorf("vm_ids must contain at most %d IDs", maxBatchMetricsIDs)
	}
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if strings.TrimSpace(id) == "" || strings.TrimSpace(id) != id {
			return nil, fmt.Errorf("vm_ids must contain non-empty IDs without surrounding whitespace")
		}
		if _, dup := seen[id]; dup {
			return nil, fmt.Errorf("vm_ids must contain distinct IDs (duplicate %q)", id)
		}
		seen[id] = struct{}{}
	}
	return ids, nil
}

// handleBatchVmMetrics implements `GET /v1/vms/metrics?vm_ids=a,b,c` and the AgentENV-compatible
// alias `GET /sandboxes/metrics?sandbox_ids=a,b,c`.
//
// It looks up existing placements without ever allocating nodes, groups VMs by owning node, and
// fans out one bounded request per node (`GET /v1/vms/metrics?vm_ids=...`, with automatic per-VM
// fallback for older nodes).
func (s *Server) handleBatchVmMetrics(w http.ResponseWriter, r *http.Request, prefix string) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	ids, err := parseBatchMetricsIDs(r)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	type nodeGroup struct {
		nodeID        string
		endpoint      string
		connectivity  model.ConnectivityMode
		relayEndpoint string
		vmIDs         []string
	}
	groups := make(map[string]*nodeGroup)
	var groupMu sync.Mutex
	var schedErr error
	var schedErrMu sync.Mutex

	// Bounded concurrent placement lookups (max 16 in flight).
	sem := make(chan struct{}, 16)
	var lookupWG sync.WaitGroup
	for _, id := range ids {
		lookupWG.Add(1)
		sem <- struct{}{}
		go func(vmID string) {
			defer lookupWG.Done()
			defer func() { <-sem }()
			placement, pErr := s.sched.GetPlacement(r.Context(), vmID)
			if pErr != nil {
				if errors.Is(pErr, ErrPlacementNotFound) {
					return
				}
				schedErrMu.Lock()
				if schedErr == nil {
					schedErr = pErr
				}
				schedErrMu.Unlock()
				return
			}
			groupMu.Lock()
			g, ok := groups[placement.NodeID]
			if !ok {
				g = &nodeGroup{
					nodeID:        placement.NodeID,
					endpoint:      placement.Endpoint,
					connectivity:  placement.Connectivity,
					relayEndpoint: placement.RelayEndpoint,
				}
				groups[placement.NodeID] = g
			}
			g.vmIDs = append(g.vmIDs, vmID)
			groupMu.Unlock()
		}(id)
	}
	lookupWG.Wait()

	if schedErr != nil {
		writeSchedulerError(w, schedErr)
		return
	}

	// Preserve optional start_ms / end_ms / limit filters when forwarding to nodes.
	forwardQuery := url.Values{}
	for _, k := range []string{"start_ms", "end_ms", "limit", "start", "end"} {
		if v := r.URL.Query().Get(k); v != "" {
			forwardQuery.Set(k, v)
		}
	}

	requested := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		requested[id] = struct{}{}
	}

	results := make(map[string]json.RawMessage, len(ids))
	var unreachable []string
	var resMu sync.Mutex
	var fetchWG sync.WaitGroup

	for _, g := range groups {
		fetchWG.Add(1)
		go func(grp *nodeGroup) {
			defer fetchWG.Done()
			nodeMetrics, fErr := s.fetchNodeBatchVmMetrics(r.Context(), grp.nodeID, grp.endpoint, grp.connectivity, grp.relayEndpoint, grp.vmIDs, forwardQuery)
			resMu.Lock()
			defer resMu.Unlock()
			if fErr != nil {
				unreachable = append(unreachable, grp.nodeID)
				s.metrics.unreachableNodes.Inc("batch_metrics")
				return
			}
			for vmID, payload := range nodeMetrics {
				if _, want := requested[vmID]; want {
					results[vmID] = payload
				}
			}
		}(g)
	}
	fetchWG.Wait()

	sort.Strings(unreachable)
	allowPartial := false
	if raw := strings.TrimSpace(r.Header.Get(HeaderAllowPartial)); raw != "" {
		if parsed, parseErr := strconv.ParseBool(raw); parseErr == nil {
			allowPartial = parsed
		}
	}
	if len(unreachable) > 0 && !allowPartial {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("unreachable nodes during batch metrics query: %s", strings.Join(unreachable, ", ")))
		return
	}
	if len(groups) > 0 && len(unreachable) == len(groups) {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("all owning nodes unreachable during batch metrics query: %s", strings.Join(unreachable, ", ")))
		return
	}

	if len(unreachable) > 0 {
		w.Header().Set(HeaderUnreachableNodeCount, strconv.Itoa(len(unreachable)))
		w.Header().Set(HeaderUnreachableNodes, strings.Join(unreachable, ","))
	}

	if prefix == "/sandboxes" {
		writeJSON(w, http.StatusOK, map[string]any{"sandboxes": results})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"vms": results})
}

func (s *Server) fetchNodeBatchVmMetrics(
	ctx context.Context,
	nodeID, endpoint string,
	conn model.ConnectivityMode,
	relayEndpoint string,
	vmIDs []string,
	extraQuery url.Values,
) (map[string]json.RawMessage, error) {
	nodeCtx, cancel := context.WithTimeout(ctx, s.clusterListNodeTimeout)
	defer cancel()

	targetBase, relayAddr, err := s.nodeTargetURL(nodeID, endpoint, conn, relayEndpoint)
	if err != nil {
		return nil, err
	}
	nodeCtx = withRelayAddr(nodeCtx, relayAddr)

	// Prefer the node's single-round-trip batch endpoint `GET /v1/vms/metrics?vm_ids=...`.
	q := url.Values{}
	for k, vals := range extraQuery {
		q[k] = append([]string(nil), vals...)
	}
	q.Set("vm_ids", strings.Join(vmIDs, ","))

	targetURL := *targetBase
	targetURL.Path = "/v1/vms/metrics"
	targetURL.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(nodeCtx, http.MethodGet, targetURL.String(), nil)
	if err != nil {
		return nil, err
	}
	s.applyNodeAuth(req)

	resp, err := s.transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	body, readErr := readBodyWithLimit(resp.Body, maxAssignmentResponseBytes)
	_ = resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if readErr != nil {
			return nil, fmt.Errorf("read batch metrics from node %s: %w", nodeID, readErr)
		}
		var envelope struct {
			Vms       map[string]json.RawMessage `json:"vms"`
			Sandboxes map[string]json.RawMessage `json:"sandboxes"`
		}
		if err := json.Unmarshal(body, &envelope); err == nil {
			if envelope.Vms != nil {
				return envelope.Vms, nil
			}
			if envelope.Sandboxes != nil {
				return envelope.Sandboxes, nil
			}
		}
		return nil, fmt.Errorf("unexpected batch metrics payload from node %s", nodeID)
	}

	// Compatibility fallback: if an older node doesn't expose `/v1/vms/metrics` (returns 404),
	// fall back cleanly to parallel per-VM `GET /v1/vms/{id}/metrics` calls on that node.
	if resp.StatusCode != http.StatusNotFound {
		return nil, fmt.Errorf("node %s returned HTTP %d for batch metrics", nodeID, resp.StatusCode)
	}

	out := make(map[string]json.RawMessage, len(vmIDs))
	for _, vmID := range vmIDs {
		singleURL := *targetBase
		singleURL.Path = "/v1/vms/" + vmID + "/metrics"
		singleURL.RawQuery = extraQuery.Encode()
		sReq, sErr := http.NewRequestWithContext(nodeCtx, http.MethodGet, singleURL.String(), nil)
		if sErr != nil {
			return nil, sErr
		}
		s.applyNodeAuth(sReq)
		sResp, sErr := s.transport.RoundTrip(sReq)
		if sErr != nil {
			return nil, sErr
		}
		sBody, sReadErr := readBodyWithLimit(sResp.Body, maxAssignmentResponseBytes)
		_ = sResp.Body.Close()
		if sResp.StatusCode == http.StatusNotFound {
			continue
		}
		if sResp.StatusCode < 200 || sResp.StatusCode >= 300 {
			return nil, fmt.Errorf("node %s returned HTTP %d for vm %s metrics", nodeID, sResp.StatusCode, vmID)
		}
		if sReadErr != nil {
			return nil, sReadErr
		}
		out[vmID] = json.RawMessage(sBody)
	}
	return out, nil
}

// proxyNodeStorageCached forwards `GET /v1/nodes/{id}/storage/cached` to the node's local cache inventory API.
func (s *Server) proxyNodeStorageCached(w http.ResponseWriter, r *http.Request, nodeID string) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	node, ok, err := s.sched.GetNode(r.Context(), nodeID)
	if err != nil {
		writeSchedulerError(w, err)
		return
	}
	if !ok {
		writeJSONError(w, http.StatusNotFound, "node not found")
		return
	}
	if node.State == model.NodeStateDead {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("node %s is dead", nodeID))
		return
	}
	targetBase, relayAddr, err := s.nodeTargetURL(node.NodeID, node.Endpoint, node.EffectiveConnectivity(), node.RelayEndpoint)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	s.proxyToNode(w, r, targetBase, "/v1/storage/cached", node.NodeID, proxyOpts{
		injectNodeAuth: true,
		relayAddr:      relayAddr,
	})
}
