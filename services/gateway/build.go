package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/naios/nai/services/pkg/model"
)

const (
	HeaderTargetNode = "X-Nai-Target-Node"
	HeaderBuildID    = "X-Nai-Build-Id"
	buildAffinityTTL = 30 * time.Minute
)

type buildAffinityEntry struct {
	NodeID    string
	Endpoint  string
	ExpiresAt time.Time
}

type buildAffinityStore struct {
	mu      sync.Mutex
	entries map[string]buildAffinityEntry
}

func newBuildAffinityStore() *buildAffinityStore {
	return &buildAffinityStore{
		entries: make(map[string]buildAffinityEntry),
	}
}

func (a *buildAffinityStore) Set(key, nodeID, endpoint string) {
	if key == "" || nodeID == "" || endpoint == "" {
		return
	}
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	// Opportunistic expiry cleanup
	for k, v := range a.entries {
		if now.After(v.ExpiresAt) {
			delete(a.entries, k)
		}
	}
	a.entries[key] = buildAffinityEntry{
		NodeID:    nodeID,
		Endpoint:  endpoint,
		ExpiresAt: now.Add(buildAffinityTTL),
	}
}

func (a *buildAffinityStore) Get(key string) (buildAffinityEntry, bool) {
	if key == "" {
		return buildAffinityEntry{}, false
	}
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	entry, ok := a.entries[key]
	if !ok {
		return buildAffinityEntry{}, false
	}
	if now.After(entry.ExpiresAt) {
		delete(a.entries, key)
		return buildAffinityEntry{}, false
	}
	return entry, true
}

func (s *Server) selectBuildNode(r *http.Request, cpus, memMB int, pinnedKey string) (string, string, error) {
	// 1. Affinity key (context_id or build_id) always wins so multi-step build ops hit the exact node.
	if entry, ok := s.buildAffinity.Get(pinnedKey); ok {
		return entry.NodeID, entry.Endpoint, nil
	}

	// 2. Explicit target node header (`X-Nai-Target-Node` or `X-Nai-Node-Id`).
	explicitNode := strings.TrimSpace(r.Header.Get(HeaderTargetNode))
	if explicitNode == "" {
		explicitNode = strings.TrimSpace(r.Header.Get(HeaderNodeID))
	}
	if explicitNode == "" {
		explicitNode = strings.TrimSpace(r.URL.Query().Get("node_id"))
	}
	if explicitNode != "" {
		node, ok, err := s.sched.GetNode(r.Context(), explicitNode)
		if err != nil {
			return "", "", err
		}
		if !ok {
			return "", "", fmt.Errorf("target build node %q not found", explicitNode)
		}
		return node.NodeID, node.Endpoint, nil
	}

	// 3. Scheduler cache-affinity placement honoring X-Nai-Layer-Digests / X-Nai-Prefer-*.
	req := model.ScheduleRequest{
		Vcpus:        cpus,
		MemoryMB:     memMB,
		PreferRegion: strings.TrimSpace(r.Header.Get(HeaderPreferRegion)),
		PreferDC:     strings.TrimSpace(r.Header.Get(HeaderPreferDC)),
		PreferNodeID: strings.TrimSpace(r.Header.Get(HeaderPreferNode)),
		WorkloadKind: "build",
	}
	if req.Vcpus <= 0 {
		req.Vcpus = 4
	}
	if req.MemoryMB <= 0 {
		req.MemoryMB = 4096
	}
	if rawDigests := strings.TrimSpace(r.Header.Get(HeaderLayerDigests)); rawDigests != "" {
		for _, d := range strings.Split(rawDigests, ",") {
			if t := strings.TrimSpace(d); t != "" {
				req.LayerDigests = append(req.LayerDigests, t)
			}
		}
	}

	decision, err := s.sched.Schedule(r.Context(), req)
	if err != nil {
		return "", "", err
	}
	return decision.NodeID, decision.Endpoint, nil
}

// handleBuild routes `/v1/build/contexts`, `/v1/build`, `/v1/builds/{id}`, and `/v1/builder/prune`.
func (s *Server) handleBuild(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/v1/build/contexts" && r.Method == http.MethodPost:
		s.handleBuildContextUpload(w, r)
	case r.URL.Path == "/v1/build" && r.Method == http.MethodPost:
		s.handleBuildStart(w, r)
	case strings.HasPrefix(r.URL.Path, "/v1/builds/") && r.Method == http.MethodDelete:
		s.handleBuildCancel(w, r)
	case r.URL.Path == "/v1/builder/prune" && r.Method == http.MethodPost:
		s.handleBuilderPrune(w, r)
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "unsupported build endpoint or method")
	}
}

func (s *Server) handleBuildContextUpload(w http.ResponseWriter, r *http.Request) {
	nodeID, endpoint, err := s.selectBuildNode(r, 4, 4096, "")
	if err != nil {
		writeSchedulerError(w, err)
		return
	}
	targetBase, err := s.nodeBaseURL(nodeID, endpoint)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}

	// Stream tar body directly to builder node; inspect only the tiny 201 JSON response to pin context_id!
	proxyStart := time.Now()
	proxyStatus := http.StatusCreated
	rp := &httputil.ReverseProxy{
		Transport:     s.transport,
		FlushInterval: -1,
		Director: func(out *http.Request) {
			out.URL.Scheme = targetBase.Scheme
			out.URL.Host = targetBase.Host
			out.URL.Path = "/v1/build/contexts"
			out.URL.RawQuery = r.URL.RawQuery
			out.Host = targetBase.Host
			s.applyNodeAuth(out)
		},
		ModifyResponse: func(resp *http.Response) error {
			proxyStatus = resp.StatusCode
			resp.Header.Set(HeaderNodeID, nodeID)
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				body, readErr := readBodyWithLimit(resp.Body, maxAssignmentResponseBytes)
				_ = resp.Body.Close()
				if readErr != nil {
					return readErr
				}
				resp.Body = io.NopCloser(bytes.NewReader(body))
				resp.ContentLength = int64(len(body))
				resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
				var parsed struct {
					ContextID string `json:"context_id"`
				}
				if json.Unmarshal(body, &parsed) == nil && parsed.ContextID != "" {
					s.buildAffinity.Set("ctx:"+parsed.ContextID, nodeID, endpoint)
				}
			}
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, proxyErr error) {
			proxyStatus = http.StatusBadGateway
			writeJSONError(rw, http.StatusBadGateway, fmt.Sprintf("proxy build context to node %s failed: %v", nodeID, proxyErr))
		},
	}
	rp.ServeHTTP(w, r)
	s.metrics.observeUpstreamProxy("/v1/build/contexts", proxyStatus, proxyStart)
}

func (s *Server) handleBuildStart(w http.ResponseWriter, r *http.Request) {
	hintBody, err := captureRequestBody(r)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "read build request: "+err.Error())
		return
	}
	var hint struct {
		ContextID string `json:"context_id"`
		Cpus      int    `json:"cpus"`
		MemoryMiB int    `json:"memory_mib"`
	}
	_ = json.Unmarshal(hintBody, &hint)

	pinnedKey := ""
	if hint.ContextID != "" {
		pinnedKey = "ctx:" + hint.ContextID
	}
	nodeID, endpoint, err := s.selectBuildNode(r, hint.Cpus, hint.MemoryMiB, pinnedKey)
	if err != nil {
		writeSchedulerError(w, err)
		return
	}
	targetBase, err := s.nodeBaseURL(nodeID, endpoint)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}

	proxyStart := time.Now()
	proxyStatus := http.StatusOK
	rp := &httputil.ReverseProxy{
		Transport:     s.transport,
		FlushInterval: -1, // Zero-latency flush for build SSE stream!
		Director: func(out *http.Request) {
			out.URL.Scheme = targetBase.Scheme
			out.URL.Host = targetBase.Host
			out.URL.Path = "/v1/build"
			out.URL.RawQuery = r.URL.RawQuery
			out.Host = targetBase.Host
			s.applyNodeAuth(out)
		},
		ModifyResponse: func(resp *http.Response) error {
			proxyStatus = resp.StatusCode
			resp.Header.Set(HeaderNodeID, nodeID)
			if buildID := strings.TrimSpace(resp.Header.Get(HeaderBuildID)); buildID != "" {
				s.buildAffinity.Set("bld:"+buildID, nodeID, endpoint)
			}
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, proxyErr error) {
			proxyStatus = http.StatusBadGateway
			writeJSONError(rw, http.StatusBadGateway, fmt.Sprintf("proxy build to node %s failed: %v", nodeID, proxyErr))
		},
	}
	rp.ServeHTTP(w, r)
	s.metrics.observeUpstreamProxy("/v1/build", proxyStatus, proxyStart)
}

func (s *Server) handleBuildCancel(w http.ResponseWriter, r *http.Request) {
	buildID := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/builds/"), "/")
	if buildID == "" || strings.Contains(buildID, "/") {
		writeJSONError(w, http.StatusBadRequest, "invalid build_id")
		return
	}
	nodeID, endpoint, err := s.selectBuildNode(r, 1, 512, "bld:"+buildID)
	if err != nil {
		writeSchedulerError(w, err)
		return
	}
	targetBase, err := s.nodeBaseURL(nodeID, endpoint)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	s.proxyToNode(w, r, targetBase, "/v1/builds/"+buildID, nodeID, proxyOpts{
		injectNodeAuth: true,
	})
}

func (s *Server) handleBuilderPrune(w http.ResponseWriter, r *http.Request) {
	// If a specific node is targeted, proxy directly.
	if target := strings.TrimSpace(r.Header.Get(HeaderTargetNode)); target != "" {
		node, ok, err := s.sched.GetNode(r.Context(), target)
		if err != nil {
			writeSchedulerError(w, err)
			return
		}
		if !ok {
			writeJSONError(w, http.StatusNotFound, "node not found")
			return
		}
		targetBase, err := s.nodeBaseURL(node.NodeID, node.Endpoint)
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, err.Error())
			return
		}
		s.proxyToNode(w, r, targetBase, "/v1/builder/prune", node.NodeID, proxyOpts{
			injectNodeAuth: true,
		})
		return
	}

	// Otherwise scatter-gather prune across all live nodes and aggregate totals!
	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, maxHintBodyBytes))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "read prune body: "+err.Error())
		return
	}
	if len(bytes.TrimSpace(bodyBytes)) == 0 {
		bodyBytes = []byte("{}")
	}

	nodes, err := s.sched.ListNodes(r.Context())
	if err != nil {
		writeSchedulerError(w, err)
		return
	}

	type pruneReport struct {
		DryRun              bool   `json:"dry_run"`
		EntriesRemoved      int    `json:"entries_removed"`
		LayersRemoved       int    `json:"layers_removed"`
		BytesReclaimed      uint64 `json:"bytes_reclaimed"`
		ActiveLeasesSkipped int    `json:"active_leases_skipped"`
	}
	var agg pruneReport
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, n := range nodes {
		if n.State == model.NodeStateDead || strings.TrimSpace(n.Endpoint) == "" {
			continue
		}
		node := n
		wg.Add(1)
		go func() {
			defer wg.Done()
			base, uErr := s.nodeBaseURL(node.NodeID, node.Endpoint)
			if uErr != nil {
				return
			}
			u := *base
			u.Path = "/v1/builder/prune"
			ctx, cancel := context.WithTimeout(r.Context(), s.clusterListNodeTimeout)
			defer cancel()
			outReq, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(bodyBytes))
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
			var rep pruneReport
			if json.NewDecoder(resp.Body).Decode(&rep) == nil {
				mu.Lock()
				agg.DryRun = rep.DryRun
				agg.EntriesRemoved += rep.EntriesRemoved
				agg.LayersRemoved += rep.LayersRemoved
				agg.BytesReclaimed += rep.BytesReclaimed
				agg.ActiveLeasesSkipped += rep.ActiveLeasesSkipped
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, agg)
}
