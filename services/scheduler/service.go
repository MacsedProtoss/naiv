package scheduler

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/naios/nai/services/pkg/model"
)

// Service exposes the nai-scheduler HTTP/JSON control API.
type Service struct {
	registry *NodeRegistry
	engine   *Engine
	mux      *http.ServeMux
}

func NewService(registry *NodeRegistry, engine *Engine) *Service {
	if engine == nil {
		engine = NewEngine(registry, NewCacheAffinityStrategy())
	}
	s := &Service{
		registry: registry,
		engine:   engine,
		mux:      http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Service) Registry() *NodeRegistry { return s.registry }
func (s *Service) Engine() *Engine         { return s.engine }

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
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
	s.mux.HandleFunc("/internal/v1/snapshots", s.handleListSnapshots)
}

func (s *Service) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"nodes":  len(s.registry.ListNodes()),
	})
}

func (s *Service) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	nodes := s.registry.ListNodes()
	var ready, draining, suspect, dead, runningVms, startingVms, tunnels int
	for _, n := range nodes {
		switch n.State {
		case model.NodeStateReady:
			ready++
		case model.NodeStateDraining:
			draining++
		case model.NodeStateSuspect:
			suspect++
		case model.NodeStateDead:
			dead++
		}
		runningVms += n.Capacity.RunningVms
		startingVms += n.Capacity.VmStartingCount
		if n.TunnelConnected {
			tunnels++
		}
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = fmt.Fprintf(w,
		"# HELP nai_cluster_nodes Number of Mac nodes by state\n"+
			"# TYPE nai_cluster_nodes gauge\n"+
			"nai_cluster_nodes{state=\"ready\"} %d\n"+
			"nai_cluster_nodes{state=\"draining\"} %d\n"+
			"nai_cluster_nodes{state=\"suspect\"} %d\n"+
			"nai_cluster_nodes{state=\"dead\"} %d\n"+
			"# HELP nai_cluster_tunnels_connected Active reverse tunnels\n"+
			"# TYPE nai_cluster_tunnels_connected gauge\n"+
			"nai_cluster_tunnels_connected %d\n"+
			"# HELP nai_cluster_running_vms Total running VMs reported across fleet\n"+
			"# TYPE nai_cluster_running_vms gauge\n"+
			"nai_cluster_running_vms %d\n"+
			"# HELP nai_cluster_starting_vms Total VMs currently booting across fleet\n"+
			"# TYPE nai_cluster_starting_vms gauge\n"+
			"nai_cluster_starting_vms %d\n"+
			"# HELP nai_cluster_placements Tracked VM placements\n"+
			"# TYPE nai_cluster_placements gauge\n"+
			"nai_cluster_placements %d\n",
		ready, draining, suspect, dead, tunnels, runningVms, startingVms, len(s.registry.Placements().List()),
	)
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
		case errors.Is(err, ErrInvalidNodeID):
			writeError(w, http.StatusBadRequest, err.Error())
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
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes": s.registry.ListNodes(),
	})
}

func (s *Service) handleNodeSubpath(w http.ResponseWriter, r *http.Request) {
	tail := strings.TrimPrefix(r.URL.Path, "/internal/v1/nodes/")
	parts := strings.Split(strings.Trim(tail, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeError(w, http.StatusNotFound, "node id required")
		return
	}
	nodeID := parts[0]

	if len(parts) == 1 && r.Method == http.MethodGet {
		n, ok := s.registry.GetNode(nodeID)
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
			if errors.Is(err, ErrNodeNotFound) {
				writeError(w, http.StatusNotFound, err.Error())
				return
			}
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, node)
		return
	}

	if len(parts) == 2 && parts[1] == "tunnel" && r.Method == http.MethodPost {
		var payload struct {
			Connected bool `json:"connected"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
		s.registry.SetTunnelConnected(nodeID, payload.Connected)
		writeJSON(w, http.StatusOK, map[string]any{"node_id": nodeID, "tunnel_connected": payload.Connected})
		return
	}

	if len(parts) == 2 && parts[1] == "verify-token" && r.Method == http.MethodPost {
		var payload struct {
			Token string `json:"token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
		valid := s.registry.ValidateNodeToken(nodeID, payload.Token)
		writeJSON(w, http.StatusOK, map[string]any{"valid": valid})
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
		case errors.Is(err, ErrNoEligibleNode), errors.Is(err, ErrSourceNodeNotReady):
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
		writeJSON(w, http.StatusOK, map[string]any{
			"placements": s.registry.Placements().List(),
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
		s.registry.Placements().Put(p)
		writeJSON(w, http.StatusOK, p)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Service) handlePlacementByID(w http.ResponseWriter, r *http.Request) {
	vmID := strings.Trim(strings.TrimPrefix(r.URL.Path, "/internal/v1/placements/"), "/")
	if vmID == "" {
		writeError(w, http.StatusBadRequest, "vm_id is required")
		return
	}
	switch r.Method {
	case http.MethodGet:
		p, ok := s.registry.Placements().Get(vmID)
		if !ok {
			writeError(w, http.StatusNotFound, "vm placement not found")
			return
		}
		// Refresh live endpoint/transport from registry if node re-registered.
		if node, exists := s.registry.GetNode(p.NodeID); exists {
			p.Endpoint = node.Endpoint
			p.Transport = node.Transport
		}
		writeJSON(w, http.StatusOK, p)
	case http.MethodDelete:
		s.registry.Placements().Delete(vmID)
		writeJSON(w, http.StatusOK, map[string]any{"deleted": vmID})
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
