package prom

import (
	"bytes"
	"strings"
	"testing"

	"github.com/nai-virt/naiv/services/pkg/model"
)

func TestCounterAndHistogramExposition(t *testing.T) {
	c := NewCounterVec("nai_test_requests_total", "Test counter", "method", "status")
	c.Inc("GET", "200")
	c.Add(2, "GET", "200")
	c.Inc("POST", `500"err\line`)

	h := NewHistogramVec("nai_test_duration_seconds", "Test histogram", []float64{0.01, 0.1, 1.0}, "route")
	h.Observe(0.005, "/v1/vms")
	h.Observe(0.05, "/v1/vms")
	h.Observe(2.0, "/v1/vms")

	var buf bytes.Buffer
	c.WriteTo(&buf)
	h.WriteTo(&buf)
	out := buf.String()

	for _, want := range []string{
		`# TYPE nai_test_requests_total counter`,
		`nai_test_requests_total{method="GET",status="200"} 3`,
		`nai_test_requests_total{method="POST",status="500\"err\\line"} 1`,
		`# TYPE nai_test_duration_seconds histogram`,
		`nai_test_duration_seconds_bucket{route="/v1/vms",le="0.01"} 1`,
		`nai_test_duration_seconds_bucket{route="/v1/vms",le="0.1"} 2`,
		`nai_test_duration_seconds_bucket{route="/v1/vms",le="1"} 2`,
		`nai_test_duration_seconds_bucket{route="/v1/vms",le="+Inf"} 3`,
		`nai_test_duration_seconds_count{route="/v1/vms"} 3`,
		`nai_test_duration_seconds_sum{route="/v1/vms"} 2.055`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing expected line %q in:\n%s", want, out)
		}
	}
}

func TestWriteFleetMetrics(t *testing.T) {
	var buf bytes.Buffer
	WriteFleetMetrics(&buf, []model.NodeInfo{
		{
			NodeID: "mac-b",
			Region: "us-west",
			DC:     "dc1",
			State:  model.NodeStateReady,
			Capacity: model.NodeCapacity{
				TotalVcpus:       16,
				UsedVcpus:        4,
				TotalMemoryMB:    32768,
				FreeMemoryMB:     24576,
				MemoryPressure:   model.MemoryPressureNormal,
				DiskFreeGB:       100,
				RunningVms:       2,
				VmStartingCount:  1,
				StoragedUsedGB:   4.0,
				StoragedHitRatio: 0.875,
			},
		},
	}, 2)
	out := buf.String()
	for _, want := range []string{
		`nai_cluster_nodes{state="ready"} 1`,
		`nai_cluster_running_vms 2`,
		`nai_cluster_starting_vms 1`,
		`nai_cluster_vcpus_total 16`,
		`nai_cluster_vcpus_used 4`,
		`nai_node_running_vms{node_id="mac-b",region="us-west",dc="dc1"} 2`,
		`nai_node_storaged_hit_ratio{node_id="mac-b"} 0.875`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
}
