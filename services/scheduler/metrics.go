package scheduler

import (
	"bytes"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/nai-virt/naiv/services/pkg/prom"
)

type schedulerMetrics struct {
	httpDuration        *prom.HistogramVec
	scheduleDuration    *prom.HistogramVec
	scheduleAssignments *prom.CounterVec
}

func newSchedulerMetrics() *schedulerMetrics {
	return &schedulerMetrics{
		httpDuration: prom.NewHistogramVec(
			"nai_scheduler_http_request_duration_seconds",
			"Scheduler HTTP request duration by method, route, and status.",
			prom.DurationBuckets,
			"method", "route", "status",
		),
		scheduleDuration: prom.NewHistogramVec(
			"nai_scheduler_schedule_duration_seconds",
			"Scheduler placement decision duration by strategy and status.",
			prom.DurationBuckets,
			"strategy", "status",
		),
		scheduleAssignments: prom.NewCounterVec(
			"nai_scheduler_schedule_assignments_total",
			"Scheduler placement decisions by strategy and status.",
			"strategy", "status",
		),
	}
}

func (m *schedulerMetrics) observeSchedule(strategy string, start time.Time, err error) {
	if m == nil {
		return
	}
	if strings.TrimSpace(strategy) == "" {
		strategy = "unknown"
	}
	status := "ok"
	if err != nil {
		status = "error"
	}
	m.scheduleDuration.Observe(time.Since(start).Seconds(), strategy, status)
	m.scheduleAssignments.Inc(strategy, status)
}

func (m *schedulerMetrics) observeHTTP(method, path string, status int, start time.Time) {
	if m == nil || path == "/metrics" {
		return
	}
	m.httpDuration.Observe(
		time.Since(start).Seconds(),
		method,
		normalizeSchedulerRoute(path),
		strconv.Itoa(status),
	)
}

func (m *schedulerMetrics) writeTo(w io.Writer) {
	if m == nil {
		return
	}
	m.httpDuration.WriteTo(w)
	m.scheduleDuration.WriteTo(w)
	m.scheduleAssignments.WriteTo(w)
}

func normalizeSchedulerRoute(path string) string {
	switch {
	case path == "/healthz":
		return "/healthz"
	case path == "/internal/v1/nodes/register":
		return "/internal/v1/nodes/register"
	case path == "/internal/v1/nodes/heartbeat":
		return "/internal/v1/nodes/heartbeat"
	case path == "/internal/v1/nodes":
		return "/internal/v1/nodes"
	case strings.HasPrefix(path, "/internal/v1/nodes/"):
		if strings.HasSuffix(path, "/drain") {
			return "/internal/v1/nodes/{id}/drain"
		}
		return "/internal/v1/nodes/{id}"
	case path == "/internal/v1/schedule":
		return "/internal/v1/schedule"
	case path == "/internal/v1/placements":
		return "/internal/v1/placements"
	case strings.HasPrefix(path, "/internal/v1/placements/"):
		return "/internal/v1/placements/{id}"
	case strings.HasPrefix(path, "/internal/v1/affinities/"):
		return "/internal/v1/affinities/{key}"
	case path == "/internal/v1/snapshots":
		return "/internal/v1/snapshots"
	default:
		return "other"
	}
}

type statusCaptureWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusCaptureWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCaptureWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// WriteMetrics renders scheduler fleet gauges and latency/assignment metrics in Prometheus text format.
func (s *Service) WriteMetrics(w io.Writer) {
	var buf bytes.Buffer
	prom.WriteFleetMetrics(&buf, s.registry.ListNodes(), len(s.registry.Placements().List()))
	s.metrics.writeTo(&buf)
	_, _ = w.Write(buf.Bytes())
}

// MetricsHandler returns a standalone http.Handler suitable for a dedicated --metrics-listen port.
func (s *Service) MetricsHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", s.handleMetrics)
	mux.HandleFunc("/healthz", s.handleHealthz)
	return mux
}
