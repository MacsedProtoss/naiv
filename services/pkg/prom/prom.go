package prom

import (
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/nai-virt/naiv/services/pkg/model"
)

// ContentType is the standard Prometheus text exposition format media type.
const ContentType = "text/plain; version=0.0.4; charset=utf-8"

// DurationBuckets matches AgentENV's HTTP/RPC/scheduling latency histogram buckets (seconds).
var DurationBuckets = []float64{
	0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60,
}

// EscapeLabel escapes a Prometheus label value per the text exposition format spec.
func EscapeLabel(v string) string {
	var b strings.Builder
	b.Grow(len(v))
	for i := 0; i < len(v); i++ {
		switch v[i] {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		default:
			b.WriteByte(v[i])
		}
	}
	return b.String()
}

func formatLabels(names, values []string) string {
	if len(names) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteByte('{')
	for i, name := range names {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(name)
		b.WriteString(`="`)
		if i < len(values) {
			b.WriteString(EscapeLabel(values[i]))
		}
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return b.String()
}

func formatLabelsWithLe(names, values []string, le string) string {
	var b strings.Builder
	b.WriteByte('{')
	for i, name := range names {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(name)
		b.WriteString(`="`)
		if i < len(values) {
			b.WriteString(EscapeLabel(values[i]))
		}
		b.WriteByte('"')
	}
	if len(names) > 0 {
		b.WriteByte(',')
	}
	b.WriteString(`le="`)
	b.WriteString(le)
	b.WriteString(`"}`)
	return b.String()
}

func labelKey(values []string) string {
	return strings.Join(values, "\x00")
}

// CounterVec is a concurrency-safe labeled Prometheus counter backed purely by the Go stdlib.
type CounterVec struct {
	name   string
	help   string
	labels []string

	mu     sync.RWMutex
	series map[string]*counterEntry
}

type counterEntry struct {
	values []string
	count  uint64
}

func NewCounterVec(name, help string, labels ...string) *CounterVec {
	cp := append([]string(nil), labels...)
	return &CounterVec{
		name:   name,
		help:   help,
		labels: cp,
		series: make(map[string]*counterEntry),
	}
}

func (c *CounterVec) Inc(labelValues ...string) {
	c.Add(1, labelValues...)
}

func (c *CounterVec) Add(delta uint64, labelValues ...string) {
	vals := normalizeValues(labelValues, len(c.labels))
	key := labelKey(vals)

	c.mu.Lock()
	entry, ok := c.series[key]
	if !ok {
		entry = &counterEntry{values: vals}
		c.series[key] = entry
	}
	entry.count += delta
	c.mu.Unlock()
}

func (c *CounterVec) WriteTo(w io.Writer) {
	c.mu.RLock()
	entries := make([]counterEntry, 0, len(c.series))
	for _, e := range c.series {
		entries = append(entries, counterEntry{
			values: e.values,
			count:  e.count,
		})
	}
	c.mu.RUnlock()

	sort.Slice(entries, func(i, j int) bool {
		return labelKey(entries[i].values) < labelKey(entries[j].values)
	})

	_, _ = fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n", c.name, c.help, c.name)
	for _, e := range entries {
		_, _ = fmt.Fprintf(w, "%s%s %d\n", c.name, formatLabels(c.labels, e.values), e.count)
	}
}

// HistogramVec is a concurrency-safe labeled Prometheus histogram backed purely by the Go stdlib.
type HistogramVec struct {
	name    string
	help    string
	labels  []string
	buckets []float64

	mu     sync.RWMutex
	series map[string]*histogramEntry
}

type histogramEntry struct {
	values  []string
	counts  []uint64 // non-cumulative bucket counts; len == len(buckets)
	total   uint64
	sumSecs float64
}

func NewHistogramVec(name, help string, buckets []float64, labels ...string) *HistogramVec {
	b := append([]float64(nil), buckets...)
	if len(b) == 0 {
		b = append([]float64(nil), DurationBuckets...)
	}
	sort.Float64s(b)
	cp := append([]string(nil), labels...)
	return &HistogramVec{
		name:    name,
		help:    help,
		labels:  cp,
		buckets: b,
		series:  make(map[string]*histogramEntry),
	}
}

func (h *HistogramVec) Observe(v float64, labelValues ...string) {
	if math.IsNaN(v) || v < 0 {
		v = 0
	}
	vals := normalizeValues(labelValues, len(h.labels))
	key := labelKey(vals)

	h.mu.Lock()
	entry, ok := h.series[key]
	if !ok {
		entry = &histogramEntry{
			values: vals,
			counts: make([]uint64, len(h.buckets)),
		}
		h.series[key] = entry
	}
	idx := sort.SearchFloat64s(h.buckets, v)
	if idx < len(h.buckets) {
		entry.counts[idx]++
	}
	entry.total++
	entry.sumSecs += v
	h.mu.Unlock()
}

func (h *HistogramVec) WriteTo(w io.Writer) {
	type snapshot struct {
		values  []string
		counts  []uint64
		total   uint64
		sumSecs float64
	}

	h.mu.RLock()
	snaps := make([]snapshot, 0, len(h.series))
	for _, e := range h.series {
		cp := make([]uint64, len(e.counts))
		copy(cp, e.counts)
		snaps = append(snaps, snapshot{
			values:  e.values,
			counts:  cp,
			total:   e.total,
			sumSecs: e.sumSecs,
		})
	}
	h.mu.RUnlock()

	sort.Slice(snaps, func(i, j int) bool {
		return labelKey(snaps[i].values) < labelKey(snaps[j].values)
	})

	_, _ = fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s histogram\n", h.name, h.help, h.name)
	for _, s := range snaps {
		var cum uint64
		for i, bound := range h.buckets {
			cum += s.counts[i]
			le := strconv.FormatFloat(bound, 'g', -1, 64)
			_, _ = fmt.Fprintf(w, "%s_bucket%s %d\n", h.name, formatLabelsWithLe(h.labels, s.values, le), cum)
		}
		_, _ = fmt.Fprintf(w, "%s_bucket%s %d\n", h.name, formatLabelsWithLe(h.labels, s.values, "+Inf"), s.total)
		lbls := formatLabels(h.labels, s.values)
		_, _ = fmt.Fprintf(w, "%s_sum%s %s\n", h.name, lbls, strconv.FormatFloat(s.sumSecs, 'g', -1, 64))
		_, _ = fmt.Fprintf(w, "%s_count%s %d\n", h.name, lbls, s.total)
	}
}

func normalizeValues(in []string, want int) []string {
	out := make([]string, want)
	for i := 0; i < want && i < len(in); i++ {
		out[i] = in[i]
	}
	return out
}

// WriteFleetMetrics writes cluster-wide and per-node capacity/health/storaged Prometheus gauges.
// Shared by both nai-scheduler (/metrics) and nai-gateway (/metrics) so dashboards get identical series.
func WriteFleetMetrics(w io.Writer, nodes []model.NodeInfo, placements int) {
	sortedNodes := append([]model.NodeInfo(nil), nodes...)
	sort.Slice(sortedNodes, func(i, j int) bool {
		return sortedNodes[i].NodeID < sortedNodes[j].NodeID
	})

	var (
		ready, draining, suspect, dead int
		runningVms, startingVms        int
		totalVcpus, usedVcpus          int
		totalMemMB, freeMemMB          int64
	)
	for _, n := range sortedNodes {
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
		totalVcpus += n.Capacity.TotalVcpus
		usedVcpus += n.Capacity.UsedVcpus
		totalMemMB += int64(n.Capacity.TotalMemoryMB)
		freeMemMB += int64(n.Capacity.FreeMemoryMB)
	}

	const mb = 1024 * 1024
	_, _ = fmt.Fprintf(w,
		"# HELP nai_cluster_nodes Number of Mac nodes by state\n"+
			"# TYPE nai_cluster_nodes gauge\n"+
			"nai_cluster_nodes{state=\"ready\"} %d\n"+
			"nai_cluster_nodes{state=\"draining\"} %d\n"+
			"nai_cluster_nodes{state=\"suspect\"} %d\n"+
			"nai_cluster_nodes{state=\"dead\"} %d\n"+
			"# HELP nai_cluster_running_vms Total running VMs reported across fleet\n"+
			"# TYPE nai_cluster_running_vms gauge\n"+
			"nai_cluster_running_vms %d\n"+
			"# HELP nai_cluster_starting_vms Total VMs currently booting across fleet\n"+
			"# TYPE nai_cluster_starting_vms gauge\n"+
			"nai_cluster_starting_vms %d\n"+
			"# HELP nai_cluster_placements Tracked VM placements\n"+
			"# TYPE nai_cluster_placements gauge\n"+
			"nai_cluster_placements %d\n"+
			"# HELP nai_cluster_vcpus_total Total physical vCPUs across registered nodes\n"+
			"# TYPE nai_cluster_vcpus_total gauge\n"+
			"nai_cluster_vcpus_total %d\n"+
			"# HELP nai_cluster_vcpus_used Allocated vCPUs across registered nodes\n"+
			"# TYPE nai_cluster_vcpus_used gauge\n"+
			"nai_cluster_vcpus_used %d\n"+
			"# HELP nai_cluster_memory_bytes_total Total host memory in bytes across registered nodes\n"+
			"# TYPE nai_cluster_memory_bytes_total gauge\n"+
			"nai_cluster_memory_bytes_total %d\n"+
			"# HELP nai_cluster_memory_bytes_free Available host memory in bytes across registered nodes\n"+
			"# TYPE nai_cluster_memory_bytes_free gauge\n"+
			"nai_cluster_memory_bytes_free %d\n",
		ready, draining, suspect, dead,
		runningVms, startingVms, placements,
		totalVcpus, usedVcpus,
		totalMemMB*mb, freeMemMB*mb,
	)

	if len(sortedNodes) == 0 {
		return
	}

	_, _ = io.WriteString(w, "# HELP nai_node_info Mac node state indicator (1 for current state)\n# TYPE nai_node_info gauge\n")
	for _, n := range sortedNodes {
		_, _ = fmt.Fprintf(w, "nai_node_info{node_id=\"%s\",region=\"%s\",dc=\"%s\",state=\"%s\",pressure=\"%s\"} 1\n",
			EscapeLabel(n.NodeID), EscapeLabel(n.Region), EscapeLabel(n.DC), EscapeLabel(string(n.State)), EscapeLabel(string(n.Capacity.MemoryPressure)))
	}

	_, _ = io.WriteString(w, "# HELP nai_node_running_vms Running VMs on each Mac node\n# TYPE nai_node_running_vms gauge\n")
	for _, n := range sortedNodes {
		_, _ = fmt.Fprintf(w, "nai_node_running_vms{node_id=\"%s\",region=\"%s\",dc=\"%s\"} %d\n",
			EscapeLabel(n.NodeID), EscapeLabel(n.Region), EscapeLabel(n.DC), n.Capacity.RunningVms)
	}

	_, _ = io.WriteString(w, "# HELP nai_node_starting_vms VMs currently booting on each Mac node\n# TYPE nai_node_starting_vms gauge\n")
	for _, n := range sortedNodes {
		_, _ = fmt.Fprintf(w, "nai_node_starting_vms{node_id=\"%s\",region=\"%s\",dc=\"%s\"} %d\n",
			EscapeLabel(n.NodeID), EscapeLabel(n.Region), EscapeLabel(n.DC), n.Capacity.VmStartingCount)
	}

	_, _ = io.WriteString(w, "# HELP nai_node_vcpus_total Physical vCPUs on each Mac node\n# TYPE nai_node_vcpus_total gauge\n")
	for _, n := range sortedNodes {
		_, _ = fmt.Fprintf(w, "nai_node_vcpus_total{node_id=\"%s\"} %d\n", EscapeLabel(n.NodeID), n.Capacity.TotalVcpus)
	}

	_, _ = io.WriteString(w, "# HELP nai_node_vcpus_used Used vCPUs on each Mac node\n# TYPE nai_node_vcpus_used gauge\n")
	for _, n := range sortedNodes {
		_, _ = fmt.Fprintf(w, "nai_node_vcpus_used{node_id=\"%s\"} %d\n", EscapeLabel(n.NodeID), n.Capacity.UsedVcpus)
	}

	_, _ = io.WriteString(w, "# HELP nai_node_memory_bytes_total Total RAM in bytes on each Mac node\n# TYPE nai_node_memory_bytes_total gauge\n")
	for _, n := range sortedNodes {
		_, _ = fmt.Fprintf(w, "nai_node_memory_bytes_total{node_id=\"%s\"} %d\n", EscapeLabel(n.NodeID), int64(n.Capacity.TotalMemoryMB)*mb)
	}

	_, _ = io.WriteString(w, "# HELP nai_node_memory_bytes_free Free RAM in bytes on each Mac node\n# TYPE nai_node_memory_bytes_free gauge\n")
	for _, n := range sortedNodes {
		_, _ = fmt.Fprintf(w, "nai_node_memory_bytes_free{node_id=\"%s\"} %d\n", EscapeLabel(n.NodeID), int64(n.Capacity.FreeMemoryMB)*mb)
	}

	_, _ = io.WriteString(w, "# HELP nai_node_disk_free_bytes Free disk space in bytes on each Mac node\n# TYPE nai_node_disk_free_bytes gauge\n")
	for _, n := range sortedNodes {
		_, _ = fmt.Fprintf(w, "nai_node_disk_free_bytes{node_id=\"%s\"} %d\n", EscapeLabel(n.NodeID), int64(n.Capacity.DiskFreeGB)*1024*1024*1024)
	}

	_, _ = io.WriteString(w, "# HELP nai_node_storaged_hit_ratio OverlayBD shared cache hit ratio (0..1) reported by node\n# TYPE nai_node_storaged_hit_ratio gauge\n")
	for _, n := range sortedNodes {
		_, _ = fmt.Fprintf(w, "nai_node_storaged_hit_ratio{node_id=\"%s\"} %s\n",
			EscapeLabel(n.NodeID), strconv.FormatFloat(n.Capacity.StoragedHitRatio, 'g', -1, 64))
	}

	_, _ = io.WriteString(w, "# HELP nai_node_storaged_used_bytes OverlayBD shared cache used bytes reported by node\n# TYPE nai_node_storaged_used_bytes gauge\n")
	for _, n := range sortedNodes {
		usedBytes := uint64(math.Max(0, n.Capacity.StoragedUsedGB*1024*1024*1024))
		_, _ = fmt.Fprintf(w, "nai_node_storaged_used_bytes{node_id=\"%s\"} %d\n", EscapeLabel(n.NodeID), usedBytes)
	}
}
