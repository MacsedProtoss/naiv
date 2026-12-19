package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/naios/nai/services/pkg/model"
	sched "github.com/naios/nai/services/scheduler"
)

var (
	ErrPlacementNotFound = errors.New("vm placement not found")
	ErrSchedulerRejected = errors.New("scheduler rejected request")
)

// SchedulerClient abstracts nai-scheduler calls so nai-gateway can either embed nai-scheduler
// in-process (--embedded-scheduler) or talk to an external nai-scheduler over HTTP.
type SchedulerClient interface {
	RegisterNode(ctx context.Context, req model.RegisterNodeRequest) (model.RegisterNodeResponse, error)
	Heartbeat(ctx context.Context, req model.HeartbeatRequest) (model.HeartbeatResponse, error)
	ValidateNodeToken(nodeID, token string) bool
	SetTunnelConnected(ctx context.Context, nodeID string, connected bool) error
	ListNodes(ctx context.Context) ([]model.NodeInfo, error)
	GetNode(ctx context.Context, nodeID string) (model.NodeInfo, bool, error)
	SetDraining(ctx context.Context, nodeID string, draining bool) (model.NodeInfo, error)
	Schedule(ctx context.Context, req model.ScheduleRequest) (model.ScheduleResponse, error)
	PutPlacement(ctx context.Context, p model.VmPlacement) error
	GetPlacement(ctx context.Context, vmID string) (model.VmPlacement, error)
	DeletePlacement(ctx context.Context, vmID string) error
	ListPlacements(ctx context.Context) ([]model.VmPlacement, error)
	ListSnapshots(ctx context.Context) ([]model.SnapshotSummary, error)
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

func (c *DirectSchedulerClient) ValidateNodeToken(nodeID, token string) bool {
	return c.svc.Registry().ValidateNodeToken(nodeID, token)
}

func (c *DirectSchedulerClient) SetTunnelConnected(_ context.Context, nodeID string, connected bool) error {
	c.svc.Registry().SetTunnelConnected(nodeID, connected)
	return nil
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
		p.Transport = n.Transport
	}
	return p, nil
}

func (c *DirectSchedulerClient) DeletePlacement(_ context.Context, vmID string) error {
	c.svc.Registry().Placements().Delete(vmID)
	return nil
}

func (c *DirectSchedulerClient) ListPlacements(_ context.Context) ([]model.VmPlacement, error) {
	return c.svc.Registry().Placements().List(), nil
}

func (c *DirectSchedulerClient) ListSnapshots(_ context.Context) ([]model.SnapshotSummary, error) {
	return c.svc.Registry().ListSnapshots(), nil
}

// HTTPSchedulerClient talks to a standalone nai-scheduler over HTTP/JSON.
type HTTPSchedulerClient struct {
	baseURL    string
	joinToken  string
	httpClient *http.Client
}

func NewHTTPSchedulerClient(baseURL, joinToken string) *HTTPSchedulerClient {
	return &HTTPSchedulerClient{
		baseURL:   strings.TrimRight(baseURL, "/"),
		joinToken: joinToken,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

func (c *HTTPSchedulerClient) ValidateNodeToken(nodeID, token string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var resp struct {
		Valid bool `json:"valid"`
	}
	_, err := c.doJSON(ctx, http.MethodPost, "/internal/v1/nodes/"+nodeID+"/verify-token", map[string]string{"token": token}, &resp)
	return err == nil && resp.Valid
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
		if resp.StatusCode == http.StatusNotFound {
			return resp.StatusCode, fmt.Errorf("%w: %s", ErrPlacementNotFound, msg)
		}
		return resp.StatusCode, fmt.Errorf("%w (%d): %s", ErrSchedulerRejected, resp.StatusCode, msg)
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

func (c *HTTPSchedulerClient) SetTunnelConnected(ctx context.Context, nodeID string, connected bool) error {
	_, err := c.doJSON(ctx, http.MethodPost, "/internal/v1/nodes/"+nodeID+"/tunnel", map[string]bool{"connected": connected}, nil)
	return err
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
	code, err := c.doJSON(ctx, http.MethodGet, "/internal/v1/nodes/"+nodeID, nil, &out)
	if code == http.StatusNotFound {
		return model.NodeInfo{}, false, nil
	}
	return out, err == nil, err
}

func (c *HTTPSchedulerClient) SetDraining(ctx context.Context, nodeID string, draining bool) (model.NodeInfo, error) {
	var out model.NodeInfo
	_, err := c.doJSON(ctx, http.MethodPost, "/internal/v1/nodes/"+nodeID+"/drain", model.DrainNodeRequest{Draining: draining}, &out)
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
	_, err := c.doJSON(ctx, http.MethodGet, "/internal/v1/placements/"+vmID, nil, &out)
	return out, err
}

func (c *HTTPSchedulerClient) DeletePlacement(ctx context.Context, vmID string) error {
	_, err := c.doJSON(ctx, http.MethodDelete, "/internal/v1/placements/"+vmID, nil, nil)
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
