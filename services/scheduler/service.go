package scheduler

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/nai-virt/naiv/services/pkg/model"
	"github.com/nai-virt/naiv/services/pkg/prom"
)

// Service exposes the nai-scheduler HTTP/JSON control API.
type Service struct {
	registry *NodeRegistry
	engine   *Engine
	metrics  *schedulerMetrics
	apiKey   string
	mux      *http.ServeMux
}

func NewService(registry *NodeRegistry, engine *Engine) *Service {
	if engine == nil {
		engine = NewEngine(registry, NewCacheAffinityStrategy())
	}
	m := newSchedulerMetrics()
	engine.attachMetrics(m)
	s := &Service{
		registry: registry,
		engine:   engine,
		metrics:  m,
		mux:      http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

// SetAPIKey enables constant-time API key auth on internal scheduler control routes.
func (s *Service) SetAPIKey(key string) {
	s.apiKey = strings.TrimSpace(key)
}

func (s *Service) Registry() *NodeRegistry { return s.registry }
func (s *Service) Engine() *Engine         { return s.engine }

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	sw := &statusCaptureWriter{ResponseWriter: w}
	defer func() {
		status := sw.status
		if status == 0 {
			status = http.StatusOK
		}
		s.metrics.observeHTTP(r.Method, r.URL.Path, status, start)
	}()

	if s.apiKey != "" && s.requiresAPIKey(r.URL.Path) {
		if !s.validAPIKey(r) {
			writeError(sw, http.StatusUnauthorized, "unauthorized: valid X-API-Key or Bearer token required")
			return
		}
	}
	s.mux.ServeHTTP(sw, r)
}

func (s *Service) requiresAPIKey(path string) bool {
	switch path {
	case "/healthz", "/metrics", "/internal/v1/nodes/register", "/internal/v1/nodes/heartbeat":
		return false
	default:
		return true
	}
}

func (s *Service) validAPIKey(r *http.Request) bool {
	if key := strings.TrimSpace(r.Header.Get("X-API-Key")); key != "" {
		if subtle.ConstantTimeCompare([]byte(s.apiKey), []byte(key)) == 1 {
			return true
		}
	}
	if tok := bearerFromRequest(r); tok != "" {
		if subtle.ConstantTimeCompare([]byte(s.apiKey), []byte(tok)) == 1 {
			return true
		}
	}
	return false
}

func (s *Service) registerRoutes() {
	s.mux.HandleFunc("/healthz", s.handleHealthz)
	s.mux.HandleFunc("/metrics", s.handleMetrics)
	s.mux.HandleFunc("/internal/v1/nodes/register", s.handleRegisterNode)
	s.mux.HandleFunc("/internal/v1/nodes/heartbeat", s.handleHeartbeat)
	s.mux.HandleFunc("/internal/v1/nodes", s.handleListNodes)
	s.mux.HandleFunc("/internal/v1/nodes/", s.handleNodeSubpath)
	s.mux.HandleFunc("/internal/v1/schedule", s.handleSchedule)
	s.mux.HandleFunc("/internal/v1/placements", s.handlePlacements)
	s.mux.HandleFunc("/internal/v1/placements/", s.handlePlacementByID)
	s.mux.HandleFunc("/internal/v1/affinities/", s.handleAffinityByKey)
	s.mux.HandleFunc("/internal/v1/snapshots", s.handleListSnapshots)
}

func (s *Service) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"nodes":  len(s.registry.ListNodes()),
	})
}

func (s *Service) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", prom.ContentType)
	s.WriteMetrics(w)
}

func (s *Service) handleRegisterNode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req model.RegisterNodeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if req.JoinToken == "" {
		req.JoinToken = bearerFromRequest(r)
	}
	resp, err := s.registry.RegisterNode(req)
	if err != nil {
		switch {
		case errors.Is(err, ErrInvalidJoinToken):
			writeError(w, http.StatusUnauthorized, err.Error())
		case errors.Is(err, ErrInvalidNodeID), errors.Is(err, ErrMissingEndpoint):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, ErrStoreUnavailable):
			writeError(w, http.StatusServiceUnavailable, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Service) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req model.HeartbeatRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if req.NodeToken == "" {
		req.NodeToken = bearerFromRequest(r)
	}
	resp, err := s.registry.Heartbeat(req)
	if err != nil {
		switch {
		case errors.Is(err, ErrInvalidNodeToken):
			writeError(w, http.StatusUnauthorized, err.Error())
		case errors.Is(err, ErrNodeNotFound):
			writeError(w, http.StatusNotFound, err.Error())
		case errors.Is(err, ErrInvalidNodeID):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, ErrStoreUnavailable):
			writeError(w, http.StatusServiceUnavailable, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Service) handleListNodes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	nodes, err := s.registry.ListNodesErr()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes": nodes,
	})
}

func (s *Service) handleNodeSubpath(w http.ResponseWriter, r *http.Request) {
	tail := strings.TrimPrefix(r.URL.EscapedPath(), "/internal/v1/nodes/")
	parts := strings.Split(strings.Trim(tail, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeError(w, http.StatusNotFound, "node id required")
		return
	}
	nodeID, err := url.PathUnescape(parts[0])
	if err != nil || strings.TrimSpace(nodeID) == "" {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}

	if len(parts) == 1 && r.Method == http.MethodGet {
		n, ok, err := s.registry.GetNodeErr(nodeID)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		if !ok {
			writeError(w, http.StatusNotFound, ErrNodeNotFound.Error())
			return
		}
		writeJSON(w, http.StatusOK, n)
		return
	}

	if len(parts) == 2 && parts[1] == "drain" && r.Method == http.MethodPost {
		var req model.DrainNodeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			req.Draining = true
		}
		node, err := s.registry.SetDraining(nodeID, req.Draining)
		if err != nil {
			switch {
			case errors.Is(err, ErrNodeNotFound):
				writeError(w, http.StatusNotFound, err.Error())
			case errors.Is(err, ErrStoreUnavailable):
				writeError(w, http.StatusServiceUnavailable, err.Error())
			default:
				writeError(w, http.StatusInternalServerError, err.Error())
			}
			return
		}
		writeJSON(w, http.StatusOK, node)
		return
	}

	writeError(w, http.StatusNotFound, "unknown node endpoint")
}

func (s *Service) handleSchedule(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req model.ScheduleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	resp, err := s.engine.Schedule(req)
	if err != nil {
		switch {
		case errors.Is(err, ErrSourceVmNotFound):
			writeError(w, http.StatusNotFound, err.Error())
		case errors.Is(err, ErrNoEligibleNode), errors.Is(err, ErrSourceNodeNotReady),
			errors.Is(err, ErrStoreUnavailable), errors.Is(err, ErrScheduleLockTimeout):
			writeError(w, http.StatusServiceUnavailable, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Service) handlePlacements(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list, err := s.registry.Store().ListPlacementsErr()
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		// Refresh live endpoint/connectivity from current node registry records.
		nodes, _ := s.registry.ListNodesErr()
		nodeByID := make(map[string]model.NodeInfo, len(nodes))
		for _, n := range nodes {
			nodeByID[n.NodeID] = n
		}
		for i := range list {
			if n, ok := nodeByID[list[i].NodeID]; ok {
				list[i].Endpoint = n.Endpoint
				list[i].Connectivity = n.EffectiveConnectivity()
				list[i].RelayEndpoint = n.RelayEndpoint
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"placements": list,
		})
	case http.MethodPost, http.MethodPut:
		var p model.VmPlacement
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
		if strings.TrimSpace(p.VmID) == "" || strings.TrimSpace(p.NodeID) == "" {
			writeError(w, http.StatusBadRequest, "vm_id and node_id are required")
			return
		}
		if err := s.registry.Store().PutPlacementErr(p); err != nil {
			writeError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, p)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Service) handlePlacementByID(w http.ResponseWriter, r *http.Request) {
	rawID := strings.Trim(strings.TrimPrefix(r.URL.EscapedPath(), "/internal/v1/placements/"), "/")
	vmID, err := url.PathUnescape(rawID)
	if err != nil || vmID == "" {
		writeError(w, http.StatusBadRequest, "vm_id is required")
		return
	}
	switch r.Method {
	case http.MethodGet:
		p, ok, err := s.registry.Store().GetPlacementErr(vmID)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		if !ok {
			writeError(w, http.StatusNotFound, "vm placement not found")
			return
		}
		// Refresh live endpoint & connectivity from registry if node IP or relay changed.
		if node, exists, nErr := s.registry.GetNodeErr(p.NodeID); nErr == nil && exists {
			p.Endpoint = node.Endpoint
			p.Connectivity = node.EffectiveConnectivity()
			p.RelayEndpoint = node.RelayEndpoint
		}
		writeJSON(w, http.StatusOK, p)
	case http.MethodDelete:
		if err := s.registry.Store().DeletePlacementErr(vmID); err != nil {
			writeError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"deleted": vmID})
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Service) handleAffinityByKey(w http.ResponseWriter, r *http.Request) {
	rawKey := strings.Trim(strings.TrimPrefix(r.URL.EscapedPath(), "/internal/v1/affinities/"), "/")
	key, err := url.PathUnescape(rawKey)
	if err != nil || key == "" {
		writeError(w, http.StatusBadRequest, "affinity key is required")
		return
	}
	switch r.Method {
	case http.MethodGet:
		entry, ok, err := s.registry.GetAffinity(key)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		if !ok {
			writeError(w, http.StatusNotFound, "affinity not found")
			return
		}
		writeJSON(w, http.StatusOK, entry)
	case http.MethodPost, http.MethodPut:
		var entry model.BuildAffinity
		if err := json.NewDecoder(r.Body).Decode(&entry); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
		if strings.TrimSpace(entry.NodeID) == "" {
			writeError(w, http.StatusBadRequest, "node_id is required")
			return
		}
		ttl := 30 * time.Minute
		if entry.TTLSeconds > 0 {
			ttl = time.Duration(entry.TTLSeconds) * time.Second
		}
		entry.Key = key
		if err := s.registry.PutAffinity(key, entry, ttl); err != nil {
			writeError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, entry)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Service) handleListSnapshots(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"snapshots": s.registry.ListSnapshots(),
	})
}

func bearerFromRequest(r *http.Request) string {
	fields := strings.Fields(r.Header.Get("Authorization"))
	if len(fields) == 2 && strings.EqualFold(fields[0], "Bearer") {
		return fields[1]
	}
	return ""
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, model.APIError{Error: msg})
}
