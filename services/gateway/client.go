package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/nai-virt/naiv/services/pkg/model"
	sched "github.com/nai-virt/naiv/services/scheduler"
)

var (
	ErrPlacementNotFound = errors.New("vm placement not found")
	ErrSchedulerRejected = errors.New("scheduler rejected request")
)

// SchedulerHTTPError preserves the exact HTTP status code returned by a standalone nai-scheduler
// so gateway callers see accurate 400/401/404/503 responses rather than collapsed 502s.
type SchedulerHTTPError struct {
	StatusCode int
	Message    string
}

func (e *SchedulerHTTPError) Error() string {
	return e.Message
}

func (e *SchedulerHTTPError) Unwrap() error {
	if e.StatusCode == http.StatusNotFound {
		return ErrPlacementNotFound
	}
	return ErrSchedulerRejected
}

// SchedulerClient abstracts nai-scheduler calls so nai-gateway can either embed nai-scheduler
// in-process (--embedded-scheduler) or talk to an external nai-scheduler over HTTP.
type SchedulerClient interface {
	RegisterNode(ctx context.Context, req model.RegisterNodeRequest) (model.RegisterNodeResponse, error)
	Heartbeat(ctx context.Context, req model.HeartbeatRequest) (model.HeartbeatResponse, error)
	ListNodes(ctx context.Context) ([]model.NodeInfo, error)
	GetNode(ctx context.Context, nodeID string) (model.NodeInfo, bool, error)
	SetDraining(ctx context.Context, nodeID string, draining bool) (model.NodeInfo, error)
	Schedule(ctx context.Context, req model.ScheduleRequest) (model.ScheduleResponse, error)
	PutPlacement(ctx context.Context, p model.VmPlacement) error
	GetPlacement(ctx context.Context, vmID string) (model.VmPlacement, error)
	DeletePlacement(ctx context.Context, vmID string) error
	ListPlacements(ctx context.Context) ([]model.VmPlacement, error)
	ListSnapshots(ctx context.Context) ([]model.SnapshotSummary, error)
	GetAffinity(ctx context.Context, key string) (model.BuildAffinity, bool, error)
	PutAffinity(ctx context.Context, key string, entry model.BuildAffinity, ttl time.Duration) error
}

// DirectSchedulerClient runs against an in-process *sched.Service (zero network hop).
type DirectSchedulerClient struct {
	svc *sched.Service
}

func NewDirectSchedulerClient(svc *sched.Service) *DirectSchedulerClient {
	return &DirectSchedulerClient{svc: svc}
}

func (c *DirectSchedulerClient) RegisterNode(_ context.Context, req model.RegisterNodeRequest) (model.RegisterNodeResponse, error) {
	return c.svc.Registry().RegisterNode(req)
}

func (c *DirectSchedulerClient) Heartbeat(_ context.Context, req model.HeartbeatRequest) (model.HeartbeatResponse, error) {
	return c.svc.Registry().Heartbeat(req)
}

func (c *DirectSchedulerClient) ListNodes(_ context.Context) ([]model.NodeInfo, error) {
	return c.svc.Registry().ListNodes(), nil
}

func (c *DirectSchedulerClient) GetNode(_ context.Context, nodeID string) (model.NodeInfo, bool, error) {
	n, ok := c.svc.Registry().GetNode(nodeID)
	return n, ok, nil
}

func (c *DirectSchedulerClient) SetDraining(_ context.Context, nodeID string, draining bool) (model.NodeInfo, error) {
	return c.svc.Registry().SetDraining(nodeID, draining)
}

func (c *DirectSchedulerClient) Schedule(_ context.Context, req model.ScheduleRequest) (model.ScheduleResponse, error) {
	return c.svc.Engine().Schedule(req)
}

func (c *DirectSchedulerClient) PutPlacement(_ context.Context, p model.VmPlacement) error {
	c.svc.Registry().Placements().Put(p)
	return nil
}

func (c *DirectSchedulerClient) GetPlacement(_ context.Context, vmID string) (model.VmPlacement, error) {
	p, ok := c.svc.Registry().Placements().Get(vmID)
	if !ok {
		return model.VmPlacement{}, ErrPlacementNotFound
	}
	if n, exists := c.svc.Registry().GetNode(p.NodeID); exists {
		p.Endpoint = n.Endpoint
		p.Connectivity = n.EffectiveConnectivity()
		p.RelayEndpoint = n.RelayEndpoint
	}
	return p, nil
}

func (c *DirectSchedulerClient) DeletePlacement(_ context.Context, vmID string) error {
	c.svc.Registry().Placements().Delete(vmID)
	return nil
}

func (c *DirectSchedulerClient) ListPlacements(_ context.Context) ([]model.VmPlacement, error) {
	list := c.svc.Registry().Placements().List()
	nodes := c.svc.Registry().ListNodes()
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
	return list, nil
}

func (c *DirectSchedulerClient) ListSnapshots(_ context.Context) ([]model.SnapshotSummary, error) {
	return c.svc.Registry().ListSnapshots(), nil
}

func (c *DirectSchedulerClient) GetAffinity(_ context.Context, key string) (model.BuildAffinity, bool, error) {
	return c.svc.Registry().GetAffinity(key)
}

func (c *DirectSchedulerClient) PutAffinity(_ context.Context, key string, entry model.BuildAffinity, ttl time.Duration) error {
	return c.svc.Registry().PutAffinity(key, entry, ttl)
}

// HTTPSchedulerClient talks to a standalone nai-scheduler over HTTP/JSON.
type HTTPSchedulerClient struct {
	baseURL    string
	apiKey     string
	httpClient *http.Client
}

func NewHTTPSchedulerClient(baseURL, apiKey string) *HTTPSchedulerClient {
	return &HTTPSchedulerClient{
		baseURL: strings.TrimRight(baseURL, "/"),
		apiKey:  strings.TrimSpace(apiKey),
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

func (c *HTTPSchedulerClient) doJSON(ctx context.Context, method, path string, in any, out any) (int, error) {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return 0, err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.apiKey != "" {
		req.Header.Set("X-API-Key", c.apiKey)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		var apiErr model.APIError
		_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&apiErr)
		msg := apiErr.Error
		if msg == "" {
			msg = resp.Status
		}
		return resp.StatusCode, &SchedulerHTTPError{
			StatusCode: resp.StatusCode,
			Message:    msg,
		}
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}

func (c *HTTPSchedulerClient) RegisterNode(ctx context.Context, req model.RegisterNodeRequest) (model.RegisterNodeResponse, error) {
	var out model.RegisterNodeResponse
	_, err := c.doJSON(ctx, http.MethodPost, "/internal/v1/nodes/register", req, &out)
	return out, err
}

func (c *HTTPSchedulerClient) Heartbeat(ctx context.Context, req model.HeartbeatRequest) (model.HeartbeatResponse, error) {
	var out model.HeartbeatResponse
	_, err := c.doJSON(ctx, http.MethodPost, "/internal/v1/nodes/heartbeat", req, &out)
	return out, err
}

func (c *HTTPSchedulerClient) ListNodes(ctx context.Context) ([]model.NodeInfo, error) {
	var wrap struct {
		Nodes []model.NodeInfo `json:"nodes"`
	}
	_, err := c.doJSON(ctx, http.MethodGet, "/internal/v1/nodes", nil, &wrap)
	return wrap.Nodes, err
}

func (c *HTTPSchedulerClient) GetNode(ctx context.Context, nodeID string) (model.NodeInfo, bool, error) {
	var out model.NodeInfo
	code, err := c.doJSON(ctx, http.MethodGet, "/internal/v1/nodes/"+url.PathEscape(nodeID), nil, &out)
	if code == http.StatusNotFound {
		return model.NodeInfo{}, false, nil
	}
	return out, err == nil, err
}

func (c *HTTPSchedulerClient) SetDraining(ctx context.Context, nodeID string, draining bool) (model.NodeInfo, error) {
	var out model.NodeInfo
	_, err := c.doJSON(ctx, http.MethodPost, "/internal/v1/nodes/"+url.PathEscape(nodeID)+"/drain", model.DrainNodeRequest{Draining: draining}, &out)
	return out, err
}

func (c *HTTPSchedulerClient) Schedule(ctx context.Context, req model.ScheduleRequest) (model.ScheduleResponse, error) {
	var out model.ScheduleResponse
	_, err := c.doJSON(ctx, http.MethodPost, "/internal/v1/schedule", req, &out)
	return out, err
}

func (c *HTTPSchedulerClient) PutPlacement(ctx context.Context, p model.VmPlacement) error {
	_, err := c.doJSON(ctx, http.MethodPut, "/internal/v1/placements", p, nil)
	return err
}

func (c *HTTPSchedulerClient) GetPlacement(ctx context.Context, vmID string) (model.VmPlacement, error) {
	var out model.VmPlacement
	_, err := c.doJSON(ctx, http.MethodGet, "/internal/v1/placements/"+url.PathEscape(vmID), nil, &out)
	return out, err
}

func (c *HTTPSchedulerClient) DeletePlacement(ctx context.Context, vmID string) error {
	_, err := c.doJSON(ctx, http.MethodDelete, "/internal/v1/placements/"+url.PathEscape(vmID), nil, nil)
	return err
}

func (c *HTTPSchedulerClient) ListPlacements(ctx context.Context) ([]model.VmPlacement, error) {
	var wrap struct {
		Placements []model.VmPlacement `json:"placements"`
	}
	_, err := c.doJSON(ctx, http.MethodGet, "/internal/v1/placements", nil, &wrap)
	return wrap.Placements, err
}

func (c *HTTPSchedulerClient) ListSnapshots(ctx context.Context) ([]model.SnapshotSummary, error) {
	var wrap struct {
		Snapshots []model.SnapshotSummary `json:"snapshots"`
	}
	_, err := c.doJSON(ctx, http.MethodGet, "/internal/v1/snapshots", nil, &wrap)
	return wrap.Snapshots, err
}

func (c *HTTPSchedulerClient) GetAffinity(ctx context.Context, key string) (model.BuildAffinity, bool, error) {
	var out model.BuildAffinity
	code, err := c.doJSON(ctx, http.MethodGet, "/internal/v1/affinities/"+url.PathEscape(key), nil, &out)
	if code == http.StatusNotFound {
		return model.BuildAffinity{}, false, nil
	}
	return out, err == nil, err
}

func (c *HTTPSchedulerClient) PutAffinity(ctx context.Context, key string, entry model.BuildAffinity, ttl time.Duration) error {
	entry.Key = key
	if ttl > 0 {
		entry.TTLSeconds = int(ttl.Seconds())
	}
	_, err := c.doJSON(ctx, http.MethodPut, "/internal/v1/affinities/"+url.PathEscape(key), entry, nil)
	return err
}
