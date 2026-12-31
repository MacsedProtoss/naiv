package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nai-virt/naiv/services/pkg/model"
)

const (
	snapshotAffinityPrefix = "snap:"
	taskAffinityPrefix     = "task:"
	snapshotAffinityTTL    = 30 * time.Minute
	taskAffinityTTL        = 2 * time.Hour
)

type affinityRecordHint struct {
	keyPrefix string
	jsonField string
	ttl       time.Duration
	entry     model.BuildAffinity
}

func (s *Server) recordAffinityFromResponse(resp *http.Response, hint *affinityRecordHint) error {
	body, err := readBodyWithLimit(resp.Body, maxAssignmentResponseBytes)
	_ = resp.Body.Close()
	if err != nil {
		return fmt.Errorf("read response body for affinity: %w", err)
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))

	var raw map[string]any
	if json.Unmarshal(body, &raw) != nil {
		return nil
	}
	id, _ := raw[hint.jsonField].(string)
	id = strings.TrimSpace(id)
	if id == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	entry := hint.entry
	_ = s.sched.PutAffinity(ctx, hint.keyPrefix+id, entry, hint.ttl)
	return nil
}

// resolveSnapshotOwnerNode locates the Mac node owning `snapshotID` (aligned with AgentENV's
// snapshot_route.go local-snapshot owner routing):
// 1. Explicit `X-Nai-Node-Id` header or `?node_id=` query parameter.
// 2. Shared scheduler affinity `snap:<snapshotID>` (eliminates 5s heartbeat blind window after create).
// 3. Scheduler `ListSnapshots` heartbeat catalog (rejects ambiguous multi-node names with 409).
func (s *Server) resolveSnapshotOwnerNode(r *http.Request, snapshotID string) (model.NodeInfo, int, error) {
	ctx := r.Context()
	explicitNode := strings.TrimSpace(r.Header.Get(HeaderNodeID))
	if explicitNode == "" {
		explicitNode = strings.TrimSpace(r.URL.Query().Get("node_id"))
	}
	if explicitNode != "" {
		node, ok, err := s.sched.GetNode(ctx, explicitNode)
		if err != nil {
			return model.NodeInfo{}, http.StatusBadGateway, err
		}
		if !ok {
			return model.NodeInfo{}, http.StatusNotFound, fmt.Errorf("node %q not found", explicitNode)
		}
		if !nodeReachableForRouting(node) {
			return model.NodeInfo{}, http.StatusServiceUnavailable, fmt.Errorf("node %q is not reachable (state=%s)", explicitNode, node.State)
		}
		return node, 0, nil
	}

	if aff, ok, err := s.sched.GetAffinity(ctx, snapshotAffinityPrefix+snapshotID); err == nil && ok {
		if node, exists, nErr := s.sched.GetNode(ctx, aff.NodeID); nErr == nil && exists && nodeReachableForRouting(node) {
			return node, 0, nil
		}
	}

	snaps, err := s.sched.ListSnapshots(ctx)
	if err != nil {
		return model.NodeInfo{}, http.StatusBadGateway, err
	}
	ownerSet := make(map[string]struct{})
	for _, snap := range snaps {
		if snap.ID == snapshotID || (snap.Name != "" && snap.Name == snapshotID) {
			if strings.TrimSpace(snap.NodeID) != "" {
				ownerSet[snap.NodeID] = struct{}{}
			}
		}
	}
	if len(ownerSet) == 0 {
		return model.NodeInfo{}, http.StatusNotFound, fmt.Errorf("snapshot %q not found on any cluster node", snapshotID)
	}
	owners := make([]string, 0, len(ownerSet))
	for id := range ownerSet {
		owners = append(owners, id)
	}
	sort.Strings(owners)
	if len(owners) > 1 {
		return model.NodeInfo{}, http.StatusConflict, fmt.Errorf(
			"snapshot %q exists on multiple nodes (%s); pass --node / ?node_id=<node> to disambiguate",
			snapshotID, strings.Join(owners, ", "),
		)
	}

	node, exists, err := s.sched.GetNode(ctx, owners[0])
	if err != nil {
		return model.NodeInfo{}, http.StatusBadGateway, err
	}
	if !exists || !nodeReachableForRouting(node) {
		return model.NodeInfo{}, http.StatusServiceUnavailable, fmt.Errorf("snapshot %q owner node %q is unavailable", snapshotID, owners[0])
	}
	return node, 0, nil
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
	if r.URL.Path == "/v1/snapshots/prune" && r.Method == http.MethodPost {
		s.handlePruneSnapshots(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/v1/snapshots/") {
		tail := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/snapshots/"), "/")
		parts := strings.Split(tail, "/")
		switch {
		case len(parts) == 1 && parts[0] != "" && (r.Method == http.MethodGet || r.Method == http.MethodDelete):
			s.handleSingleSnapshot(w, r, parts[0])
			return
		case len(parts) == 2 && parts[0] != "" && parts[1] == "fork" && r.Method == http.MethodPost:
			s.handleForkSnapshot(w, r, parts[0])
			return
		case len(parts) == 2 && parts[0] != "" && parts[1] == "promote" && r.Method == http.MethodPost:
			s.handlePromoteSnapshot(w, r, parts[0])
			return
		}
	}
	writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
}

func (s *Server) handleSingleSnapshot(w http.ResponseWriter, r *http.Request, snapshotID string) {
	node, status, err := s.resolveSnapshotOwnerNode(r, snapshotID)
	if err != nil {
		writeJSONError(w, status, err.Error())
		return
	}
	targetBase, relayAddr, err := s.nodeTargetURL(node.NodeID, node.Endpoint, node.EffectiveConnectivity(), node.RelayEndpoint)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	upstreamPath := "/v1/snapshots/" + snapshotID
	upstreamRawPath := "/v1/snapshots/" + url.PathEscape(snapshotID)
	s.proxyToNode(w, r, targetBase, upstreamPath, node.NodeID, proxyOpts{
		injectNodeAuth:  true,
		relayAddr:       relayAddr,
		upstreamRawPath: upstreamRawPath,
	})
}

func (s *Server) handlePromoteSnapshot(w http.ResponseWriter, r *http.Request, snapshotID string) {
	node, status, err := s.resolveSnapshotOwnerNode(r, snapshotID)
	if err != nil {
		writeJSONError(w, status, err.Error())
		return
	}
	targetBase, relayAddr, err := s.nodeTargetURL(node.NodeID, node.Endpoint, node.EffectiveConnectivity(), node.RelayEndpoint)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	upstreamPath := "/v1/snapshots/" + snapshotID + "/promote"
	upstreamRawPath := "/v1/snapshots/" + url.PathEscape(snapshotID) + "/promote"
	s.proxyToNode(w, r, targetBase, upstreamPath, node.NodeID, proxyOpts{
		injectNodeAuth:  true,
		relayAddr:       relayAddr,
		upstreamRawPath: upstreamRawPath,
		recordAffinity: &affinityRecordHint{
			keyPrefix: taskAffinityPrefix,
			jsonField: "task_id",
			ttl:       taskAffinityTTL,
			entry: model.BuildAffinity{
				NodeID:        node.NodeID,
				Endpoint:      node.Endpoint,
				Connectivity:  node.EffectiveConnectivity(),
				RelayEndpoint: node.RelayEndpoint,
			},
		},
	})
}

type gcReport struct {
	DryRun            bool     `json:"dry_run"`
	Scanned           int      `json:"scanned"`
	LiveLeased        []string `json:"live_leased"`
	ReferencedByChild []string `json:"referenced_by_child"`
	Reclaimed         []string `json:"reclaimed"`
	BytesReclaimed    uint64   `json:"bytes_reclaimed"`
}

func (s *Server) handlePruneSnapshots(w http.ResponseWriter, r *http.Request) {
	bodyBytes, err := readBodyWithLimit(r.Body, 1<<20)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "read snapshot prune body: "+err.Error())
		return
	}
	if len(bytes.TrimSpace(bodyBytes)) == 0 {
		bodyBytes = []byte(`{}`)
	}

	explicitNode := strings.TrimSpace(r.Header.Get(HeaderNodeID))
	if explicitNode == "" {
		explicitNode = strings.TrimSpace(r.URL.Query().Get("node_id"))
	}
	if explicitNode != "" {
		node, ok, err := s.sched.GetNode(r.Context(), explicitNode)
		if err != nil {
			writeSchedulerError(w, err)
			return
		}
		if !ok {
			writeJSONError(w, http.StatusNotFound, fmt.Sprintf("node %q not found", explicitNode))
			return
		}
		targetBase, relayAddr, err := s.nodeTargetURL(node.NodeID, node.Endpoint, node.EffectiveConnectivity(), node.RelayEndpoint)
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, err.Error())
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		r.ContentLength = int64(len(bodyBytes))
		s.proxyToNode(w, r, targetBase, "/v1/snapshots/prune", node.NodeID, proxyOpts{
			injectNodeAuth: true,
			relayAddr:      relayAddr,
		})
		return
	}

	nodes, err := s.sched.ListNodes(r.Context())
	if err != nil {
		writeSchedulerError(w, err)
		return
	}

	var reqDryRun struct {
		DryRun bool `json:"dry_run"`
	}
	_ = json.Unmarshal(bodyBytes, &reqDryRun)

	agg := gcReport{
		DryRun:            reqDryRun.DryRun,
		LiveLeased:        []string{},
		ReferencedByChild: []string{},
		Reclaimed:         []string{},
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, n := range nodes {
		if !nodeReachableForRouting(n) {
			continue
		}
		node := n
		wg.Add(1)
		go func() {
			defer wg.Done()
			targetBase, relayAddr, urlErr := s.nodeTargetURL(node.NodeID, node.Endpoint, node.EffectiveConnectivity(), node.RelayEndpoint)
			if urlErr != nil {
				return
			}
			u := *targetBase
			u.Path = "/v1/snapshots/prune"
			ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
			defer cancel()
			outReq, reqErr := http.NewRequestWithContext(withRelayAddr(ctx, relayAddr), http.MethodPost, u.String(), bytes.NewReader(bodyBytes))
			if reqErr != nil {
				return
			}
			outReq.Header.Set("Content-Type", "application/json")
			s.applyNodeAuth(outReq)
			resp, rtErr := s.transport.RoundTrip(outReq)
			if rtErr != nil {
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				return
			}
			var rep gcReport
			if json.NewDecoder(resp.Body).Decode(&rep) == nil {
				mu.Lock()
				agg.DryRun = rep.DryRun
				agg.Scanned += rep.Scanned
				agg.LiveLeased = append(agg.LiveLeased, rep.LiveLeased...)
				agg.ReferencedByChild = append(agg.ReferencedByChild, rep.ReferencedByChild...)
				agg.Reclaimed = append(agg.Reclaimed, rep.Reclaimed...)
				agg.BytesReclaimed += rep.BytesReclaimed
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	sort.Strings(agg.LiveLeased)
	sort.Strings(agg.ReferencedByChild)
	sort.Strings(agg.Reclaimed)
	writeJSON(w, http.StatusOK, agg)
}

// handleTasks routes `/v1/tasks/{id}`, `/v1/tasks/{id}/events` (SSE), and `DELETE /v1/tasks/{id}`
// to the owning Mac node recorded in Scheduler Affinity (`task:{id}`), enabling async progress
// streaming for operations like `POST /v1/snapshots/{id}/promote` across stateless gateway replicas.
func (s *Server) handleTasks(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/v1/tasks/") {
		writeJSONError(w, http.StatusNotFound, "unknown task route: "+r.URL.Path)
		return
	}
	tail := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/tasks/"), "/")
	parts := strings.Split(tail, "/")
	if len(parts) == 0 || parts[0] == "" || len(parts) > 2 {
		writeJSONError(w, http.StatusNotFound, "invalid task path: "+r.URL.Path)
		return
	}
	taskID := parts[0]
	if len(parts) == 2 && (parts[1] != "events" || r.Method != http.MethodGet) {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if len(parts) == 1 && r.Method != http.MethodGet && r.Method != http.MethodDelete {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var nodeID, endpoint, relayEndpoint string
	var conn model.ConnectivityMode

	explicitNode := strings.TrimSpace(r.Header.Get(HeaderNodeID))
	if explicitNode == "" {
		explicitNode = strings.TrimSpace(r.URL.Query().Get("node_id"))
	}
	if explicitNode != "" {
		node, ok, err := s.sched.GetNode(r.Context(), explicitNode)
		if err != nil {
			writeSchedulerError(w, err)
			return
		}
		if !ok {
			writeJSONError(w, http.StatusNotFound, fmt.Sprintf("node %q not found", explicitNode))
			return
		}
		nodeID = node.NodeID
		endpoint = node.Endpoint
		conn = node.EffectiveConnectivity()
		relayEndpoint = node.RelayEndpoint
	} else {
		aff, ok, err := s.sched.GetAffinity(r.Context(), taskAffinityPrefix+taskID)
		if err != nil {
			writeSchedulerError(w, err)
			return
		}
		if !ok {
			writeJSONError(w, http.StatusNotFound, fmt.Sprintf("task %q not found", taskID))
			return
		}
		nodeID = aff.NodeID
		endpoint = aff.Endpoint
		conn = aff.Connectivity
		relayEndpoint = aff.RelayEndpoint
		// Refresh live connectivity/endpoint from registry when available (handles dynamic IP / relay switches).
		if live, exists, nErr := s.sched.GetNode(r.Context(), aff.NodeID); nErr == nil && exists {
			endpoint = live.Endpoint
			conn = live.EffectiveConnectivity()
			relayEndpoint = live.RelayEndpoint
		}
	}

	targetBase, relayAddr, err := s.nodeTargetURL(nodeID, endpoint, conn, relayEndpoint)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	s.proxyToNode(w, r, targetBase, r.URL.Path, nodeID, proxyOpts{
		injectNodeAuth: true,
		relayAddr:      relayAddr,
	})
}
