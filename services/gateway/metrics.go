package gateway

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/nai-virt/naiv/services/pkg/model"
	"github.com/nai-virt/naiv/services/pkg/prom"
	sched "github.com/nai-virt/naiv/services/scheduler"
)

type routeSource string

const (
	routeSourceControlPlane routeSource = "control_plane"
	routeSourceProxyHost    routeSource = "proxy_host"
	routeSourceProxyConnect routeSource = "proxy_connect"
)

type gatewayMetrics struct {
	httpDuration          *prom.HistogramVec
	upstreamProxyDuration *prom.HistogramVec
	schedulerCallDuration *prom.HistogramVec
	unreachableNodes      *prom.CounterVec
}

func newGatewayMetrics() *gatewayMetrics {
	return &gatewayMetrics{
		httpDuration: prom.NewHistogramVec(
			"nai_gateway_http_request_duration_seconds",
			"Gateway HTTP request duration by method, route, route source, and status.",
			prom.DurationBuckets,
			"method", "route", "route_source", "status",
		),
		upstreamProxyDuration: prom.NewHistogramVec(
			"nai_gateway_upstream_proxy_duration_seconds",
			"Gateway upstream reverse proxy duration by route and status.",
			prom.DurationBuckets,
			"route", "status",
		),
		schedulerCallDuration: prom.NewHistogramVec(
			"nai_gateway_scheduler_call_duration_seconds",
			"Gateway scheduler client call duration by operation and status.",
			prom.DurationBuckets,
			"op", "status",
		),
		unreachableNodes: prom.NewCounterVec(
			"nai_gateway_scatter_gather_unreachable_nodes_total",
			"Total unreachable node attempts observed during gateway scatter-gather requests.",
			"operation",
		),
	}
}

func (m *gatewayMetrics) observeHTTP(method, path string, source routeSource, status int, start time.Time) {
	if m == nil || path == "/metrics" {
		return
	}
	route := normalizeGatewayRoute(path)
	if source == routeSourceProxyHost {
		route = "/proxy_host"
	} else if source == routeSourceProxyConnect {
		route = "/proxy_connect"
	}
	m.httpDuration.Observe(
		time.Since(start).Seconds(),
		method,
		route,
		string(source),
		strconv.Itoa(status),
	)
}

func (m *gatewayMetrics) observeUpstreamProxy(upstreamPath string, status int, start time.Time) {
	if m == nil {
		return
	}
	m.upstreamProxyDuration.Observe(
		time.Since(start).Seconds(),
		normalizeGatewayRoute(upstreamPath),
		strconv.Itoa(status),
	)
}

func (m *gatewayMetrics) observeSchedulerCall(op string, start time.Time, err error) {
	if m == nil {
		return
	}
	status := "ok"
	if err != nil {
		if errors.Is(err, ErrPlacementNotFound) {
			status = "not_found"
		} else {
			status = "error"
		}
	}
	m.schedulerCallDuration.Observe(time.Since(start).Seconds(), op, status)
}

func (m *gatewayMetrics) writeTo(buf *bytes.Buffer) {
	if m == nil {
		return
	}
	m.httpDuration.WriteTo(buf)
	m.upstreamProxyDuration.WriteTo(buf)
	m.schedulerCallDuration.WriteTo(buf)
	m.unreachableNodes.WriteTo(buf)
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	routeSource routeSource
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

func (r *statusRecorder) Flush() {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	if flusher, ok := r.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (r *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := r.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("response writer does not support hijack")
	}
	conn, brw, err := hijacker.Hijack()
	if err == nil && r.status == 0 {
		r.status = http.StatusSwitchingProtocols
	}
	return conn, brw, err
}

func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

func normalizeGatewayRoute(path string) string {
	trimmed := strings.TrimRight(path, "/")
	if trimmed == "" {
		trimmed = "/"
	}
	switch {
	case trimmed == "/healthz",
		trimmed == "/metrics",
		trimmed == "/v1/system/info",
		trimmed == "/v1/nodes",
		trimmed == "/v1/nodes/register",
		trimmed == "/v1/nodes/heartbeat",
		trimmed == "/v1/storage/cached",
		trimmed == "/v1/snapshots",
		trimmed == "/v1/vms",
		trimmed == "/v1/vms/metrics",
		trimmed == "/sandboxes",
		trimmed == "/sandboxes/metrics":
		return trimmed
	case strings.HasPrefix(trimmed, "/v1/nodes/"):
		tail := strings.TrimPrefix(trimmed, "/v1/nodes/")
		parts := strings.Split(tail, "/")
		if len(parts) == 1 {
			return "/v1/nodes/{id}"
		}
		if len(parts) == 2 && parts[1] == "drain" {
			return "/v1/nodes/{id}/drain"
		}
		if len(parts) == 3 && parts[1] == "storage" && parts[2] == "cached" {
			return "/v1/nodes/{id}/storage/cached"
		}
		return "/v1/nodes/{id}/*"
	case strings.HasPrefix(trimmed, "/v1/snapshots/"):
		tail := strings.TrimPrefix(trimmed, "/v1/snapshots/")
		if tail == "prune" {
			return "/v1/snapshots/prune"
		}
		parts := strings.Split(tail, "/")
		if len(parts) == 2 && (parts[1] == "fork" || parts[1] == "promote") {
			return "/v1/snapshots/{id}/" + parts[1]
		}
		return "/v1/snapshots/{id}"
	case strings.HasPrefix(trimmed, "/v1/tasks/"):
		tail := strings.TrimPrefix(trimmed, "/v1/tasks/")
		parts := strings.Split(tail, "/")
		if len(parts) == 2 && parts[1] == "events" {
			return "/v1/tasks/{id}/events"
		}
		return "/v1/tasks/{id}"
	case strings.HasPrefix(trimmed, "/v1/vms/"):
		return normalizeVmSubpath("/v1/vms", strings.TrimPrefix(trimmed, "/v1/vms/"))
	case strings.HasPrefix(trimmed, "/sandboxes/"):
		return normalizeVmSubpath("/sandboxes", strings.TrimPrefix(trimmed, "/sandboxes/"))
	default:
		return "other"
	}
}

func normalizeVmSubpath(prefix, tail string) string {
	parts := strings.Split(tail, "/")
	if len(parts) == 1 {
		return prefix + "/{id}"
	}
	switch parts[1] {
	case "start", "stop", "pause", "resume", "fork", "metrics", "stats",
		"snapshots", "logs", "exec", "console", "tunnel", "cp", "display",
		"screenshot", "input", "recording", "camera", "ports", "mounts", "proxy":
		return prefix + "/{id}/" + parts[1]
	default:
		return prefix + "/{id}/*"
	}
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	var buf bytes.Buffer

	if s.embeddedSched != nil {
		// In embedded-scheduler mode, expose both scheduler fleet/decision metrics and gateway metrics
		// from a single scrape target without duplicating fleet gauges.
		s.embeddedSched.WriteMetrics(&buf)
	} else if !s.skipFleetMetrics {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		nodes, err := s.rawSched.ListNodes(ctx)
		if err == nil {
			placements, _ := s.rawSched.ListPlacements(ctx)
			prom.WriteFleetMetrics(&buf, nodes, len(placements))
		}
	}

	s.metrics.writeTo(&buf)
	w.Header().Set("Content-Type", prom.ContentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

// MetricsHandler returns a standalone http.Handler suitable for a dedicated --metrics-listen port.
func (s *Server) MetricsHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", s.handleMetrics)
	mux.HandleFunc("/healthz", s.handleHealthz)
	return mux
}

// instrumentedSchedulerClient wraps any SchedulerClient to measure call latency and status.
type instrumentedSchedulerClient struct {
	inner   SchedulerClient
	metrics *gatewayMetrics
}

func (c *instrumentedSchedulerClient) RegisterNode(ctx context.Context, req model.RegisterNodeRequest) (model.RegisterNodeResponse, error) {
	start := time.Now()
	resp, err := c.inner.RegisterNode(ctx, req)
	c.metrics.observeSchedulerCall("register_node", start, err)
	return resp, err
}

func (c *instrumentedSchedulerClient) Heartbeat(ctx context.Context, req model.HeartbeatRequest) (model.HeartbeatResponse, error) {
	start := time.Now()
	resp, err := c.inner.Heartbeat(ctx, req)
	c.metrics.observeSchedulerCall("heartbeat", start, err)
	return resp, err
}

func (c *instrumentedSchedulerClient) ListNodes(ctx context.Context) ([]model.NodeInfo, error) {
	start := time.Now()
	resp, err := c.inner.ListNodes(ctx)
	c.metrics.observeSchedulerCall("list_nodes", start, err)
	return resp, err
}

func (c *instrumentedSchedulerClient) GetNode(ctx context.Context, nodeID string) (model.NodeInfo, bool, error) {
	start := time.Now()
	node, ok, err := c.inner.GetNode(ctx, nodeID)
	c.metrics.observeSchedulerCall("get_node", start, err)
	return node, ok, err
}

func (c *instrumentedSchedulerClient) SetDraining(ctx context.Context, nodeID string, draining bool) (model.NodeInfo, error) {
	start := time.Now()
	node, err := c.inner.SetDraining(ctx, nodeID, draining)
	c.metrics.observeSchedulerCall("set_draining", start, err)
	return node, err
}

func (c *instrumentedSchedulerClient) Schedule(ctx context.Context, req model.ScheduleRequest) (model.ScheduleResponse, error) {
	start := time.Now()
	resp, err := c.inner.Schedule(ctx, req)
	c.metrics.observeSchedulerCall("schedule", start, err)
	return resp, err
}

func (c *instrumentedSchedulerClient) PutPlacement(ctx context.Context, p model.VmPlacement) error {
	start := time.Now()
	err := c.inner.PutPlacement(ctx, p)
	c.metrics.observeSchedulerCall("put_placement", start, err)
	return err
}

func (c *instrumentedSchedulerClient) GetPlacement(ctx context.Context, vmID string) (model.VmPlacement, error) {
	start := time.Now()
	p, err := c.inner.GetPlacement(ctx, vmID)
	c.metrics.observeSchedulerCall("get_placement", start, err)
	return p, err
}

func (c *instrumentedSchedulerClient) DeletePlacement(ctx context.Context, vmID string) error {
	start := time.Now()
	err := c.inner.DeletePlacement(ctx, vmID)
	c.metrics.observeSchedulerCall("delete_placement", start, err)
	return err
}

func (c *instrumentedSchedulerClient) ListPlacements(ctx context.Context) ([]model.VmPlacement, error) {
	start := time.Now()
	resp, err := c.inner.ListPlacements(ctx)
	c.metrics.observeSchedulerCall("list_placements", start, err)
	return resp, err
}

func (c *instrumentedSchedulerClient) ListSnapshots(ctx context.Context) ([]model.SnapshotSummary, error) {
	start := time.Now()
	resp, err := c.inner.ListSnapshots(ctx)
	c.metrics.observeSchedulerCall("list_snapshots", start, err)
	return resp, err
}

func (c *instrumentedSchedulerClient) GetAffinity(ctx context.Context, key string) (model.BuildAffinity, bool, error) {
	start := time.Now()
	entry, ok, err := c.inner.GetAffinity(ctx, key)
	c.metrics.observeSchedulerCall("get_affinity", start, err)
	return entry, ok, err
}

func (c *instrumentedSchedulerClient) PutAffinity(ctx context.Context, key string, entry model.BuildAffinity, ttl time.Duration) error {
	start := time.Now()
	err := c.inner.PutAffinity(ctx, key, entry, ttl)
	c.metrics.observeSchedulerCall("put_affinity", start, err)
	return err
}

func extractEmbeddedScheduler(c SchedulerClient) *sched.Service {
	if direct, ok := c.(*DirectSchedulerClient); ok {
		return direct.svc
	}
	return nil
}
