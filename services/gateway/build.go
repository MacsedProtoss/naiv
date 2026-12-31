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

	"github.com/nai-virt/naiv/services/pkg/model"
)

const (
	HeaderTargetNode = "X-Nai-Target-Node"
	HeaderBuildID    = "X-Nai-Build-Id"
	buildAffinityTTL = 30 * time.Minute
)

type buildNodeChoice struct {
	nodeID        string
	endpoint      string
	connectivity  model.ConnectivityMode
	relayEndpoint string
}

func (s *Server) selectBuildNode(r *http.Request, cpus, memMB int, pinnedKey string) (buildNodeChoice, error) {
	// 1. Shared scheduler affinity key (context_id or build_id) always wins across stateless TLB replicas.
	if pinnedKey != "" {
		if entry, ok, err := s.sched.GetAffinity(r.Context(), pinnedKey); err == nil && ok {
			return buildNodeChoice{
				nodeID:        entry.NodeID,
				endpoint:      entry.Endpoint,
				connectivity:  entry.Connectivity,
				relayEndpoint: entry.RelayEndpoint,
			}, nil
		}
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
			return buildNodeChoice{}, err
		}
		if !ok {
			return buildNodeChoice{}, fmt.Errorf("target build node %q not found", explicitNode)
		}
		return buildNodeChoice{
			nodeID:        node.NodeID,
			endpoint:      node.Endpoint,
			connectivity:  node.EffectiveConnectivity(),
			relayEndpoint: node.RelayEndpoint,
		}, nil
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
		return buildNodeChoice{}, err
	}
	return buildNodeChoice{
		nodeID:        decision.NodeID,
		endpoint:      decision.Endpoint,
		connectivity:  decision.Connectivity,
		relayEndpoint: decision.RelayEndpoint,
	}, nil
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
	choice, err := s.selectBuildNode(r, 4, 4096, "")
	if err != nil {
		writeSchedulerError(w, err)
		return
	}
	targetBase, relayAddr, err := s.nodeTargetURL(choice.nodeID, choice.endpoint, choice.connectivity, choice.relayEndpoint)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	if relayAddr != "" {
		r = r.WithContext(withRelayAddr(r.Context(), relayAddr))
	}

	// Stream tar body directly to builder node; inspect only the tiny 201 JSON response to pin context_id in scheduler!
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
			resp.Header.Set(HeaderNodeID, choice.nodeID)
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
					ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					defer cancel()
					_ = s.sched.PutAffinity(ctx, "ctx:"+parsed.ContextID, model.BuildAffinity{
						NodeID:        choice.nodeID,
						Endpoint:      choice.endpoint,
						Connectivity:  choice.connectivity,
						RelayEndpoint: choice.relayEndpoint,
					}, buildAffinityTTL)
				}
			}
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, proxyErr error) {
			proxyStatus = http.StatusBadGateway
			writeJSONError(rw, http.StatusBadGateway, fmt.Sprintf("proxy build context to node %s failed: %v", choice.nodeID, proxyErr))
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
	choice, err := s.selectBuildNode(r, hint.Cpus, hint.MemoryMiB, pinnedKey)
	if err != nil {
		writeSchedulerError(w, err)
		return
	}
	targetBase, relayAddr, err := s.nodeTargetURL(choice.nodeID, choice.endpoint, choice.connectivity, choice.relayEndpoint)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	if relayAddr != "" {
		r = r.WithContext(withRelayAddr(r.Context(), relayAddr))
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
			resp.Header.Set(HeaderNodeID, choice.nodeID)
			if buildID := strings.TrimSpace(resp.Header.Get(HeaderBuildID)); buildID != "" {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_ = s.sched.PutAffinity(ctx, "bld:"+buildID, model.BuildAffinity{
					NodeID:        choice.nodeID,
					Endpoint:      choice.endpoint,
					Connectivity:  choice.connectivity,
					RelayEndpoint: choice.relayEndpoint,
				}, buildAffinityTTL)
			}
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, proxyErr error) {
			proxyStatus = http.StatusBadGateway
			writeJSONError(rw, http.StatusBadGateway, fmt.Sprintf("proxy build to node %s failed: %v", choice.nodeID, proxyErr))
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
	choice, err := s.selectBuildNode(r, 1, 512, "bld:"+buildID)
	if err != nil {
		writeSchedulerError(w, err)
		return
	}
	targetBase, relayAddr, err := s.nodeTargetURL(choice.nodeID, choice.endpoint, choice.connectivity, choice.relayEndpoint)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	s.proxyToNode(w, r, targetBase, "/v1/builds/"+buildID, choice.nodeID, proxyOpts{
		injectNodeAuth: true,
		relayAddr:      relayAddr,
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
		targetBase, relayAddr, err := s.nodeTargetURL(node.NodeID, node.Endpoint, node.EffectiveConnectivity(), node.RelayEndpoint)
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, err.Error())
			return
		}
		s.proxyToNode(w, r, targetBase, "/v1/builder/prune", node.NodeID, proxyOpts{
			injectNodeAuth: true,
			relayAddr:      relayAddr,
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
		if !nodeReachableForRouting(n) {
			continue
		}
		node := n
		wg.Add(1)
		go func() {
			defer wg.Done()
			base, relayAddr, uErr := s.nodeTargetURL(node.NodeID, node.Endpoint, node.EffectiveConnectivity(), node.RelayEndpoint)
			if uErr != nil {
				return
			}
			u := *base
			u.Path = "/v1/builder/prune"
			ctx, cancel := context.WithTimeout(r.Context(), s.clusterListNodeTimeout)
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
