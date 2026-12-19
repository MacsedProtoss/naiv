package scheduler

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/naios/nai/services/pkg/model"
)

var (
	ErrNoEligibleNode      = errors.New("no eligible mac node satisfies scheduling constraints")
	ErrSourceVmNotFound    = errors.New("source vm placement not found for fork")
	ErrSourceNodeNotReady  = errors.New("source vm node is unavailable for local fork")
)

// Strategy selects the winning Mac node from the filtered eligible candidates.
type Strategy interface {
	Name() string
	Score(node model.NodeInfo, req model.ScheduleRequest) (float64, string)
}

// Engine executes two-stage Filter -> Score placement over NodeRegistry.
type Engine struct {
	registry       *NodeRegistry
	strategy       Strategy
	vcpuOvercommit float64
	metrics        *schedulerMetrics
}

func NewEngine(registry *NodeRegistry, strategy Strategy) *Engine {
	if strategy == nil {
		strategy = NewCacheAffinityStrategy()
	}
	return &Engine{
		registry:       registry,
		strategy:       strategy,
		vcpuOvercommit: 2.0,
	}
}

func (e *Engine) attachMetrics(m *schedulerMetrics) {
	e.metrics = m
}

func (e *Engine) SetVcpuOvercommit(factor float64) {
	if factor >= 1.0 {
		e.vcpuOvercommit = factor
	}
}

// Schedule evaluates all registered nodes under the distributed schedule lock, deducts active
// tentative reservations, and returns the best eligible Mac node for req.
func (e *Engine) Schedule(req model.ScheduleRequest) (resp model.ScheduleResponse, err error) {
	start := time.Now()
	defer func() {
		if e.metrics != nil {
			e.metrics.observeSchedule(e.strategy.Name(), start, err)
		}
	}()

	err = e.registry.Store().WithScheduleLock(context.Background(), 3*time.Second, func() error {
		now := e.registry.cfg.Now()
		nodes, listErr := e.registry.ListNodesErr()
		if listErr != nil {
			return listErr
		}
		pendingByNode, _ := e.registry.Store().ListPendingReservations(now)
		applyPending := func(n model.NodeInfo) model.NodeInfo {
			resList := pendingByNode[n.NodeID]
			if len(resList) == 0 {
				return n
			}
			for _, res := range resList {
				n.Capacity.VmStartingCount++
				n.Capacity.UsedVcpus += res.Vcpus
				n.Capacity.FreeMemoryMB -= res.MemoryMB
				if n.Capacity.FreeMemoryMB < 0 {
					n.Capacity.FreeMemoryMB = 0
				}
				if res.GuiSlot {
					n.Capacity.GuiUsedSlots++
				}
			}
			return n
		}

		// Fork path: bind strictly to the node hosting SourceVmID for local APFS/Mach COW.
		if srcID := strings.TrimSpace(req.SourceVmID); srcID != "" {
			placement, ok, pErr := e.registry.Store().GetPlacementErr(srcID)
			if pErr != nil {
				return pErr
			}
			if !ok {
				return fmt.Errorf("%w: %s", ErrSourceVmNotFound, srcID)
			}
			node, exists, nErr := e.registry.GetNodeErr(placement.NodeID)
			if nErr != nil {
				return nErr
			}
			if !exists || node.State != model.NodeStateReady {
				return fmt.Errorf("%w: vm=%s node=%s", ErrSourceNodeNotReady, srcID, placement.NodeID)
			}
			eff := applyPending(node)
			if reason := e.rejectReason(eff, req); reason != "" {
				return fmt.Errorf("%w: vm=%s node=%s (%s)", ErrSourceNodeNotReady, srcID, placement.NodeID, reason)
			}
			score, breakdown := e.strategy.Score(eff, req)
			e.recordReservation(node.NodeID, req, now)
			resp = model.ScheduleResponse{
				NodeID:        node.NodeID,
				Endpoint:      node.Endpoint,
				Connectivity:  node.EffectiveConnectivity(),
				RelayEndpoint: node.RelayEndpoint,
				Region:        node.Region,
				DC:            node.DC,
				Score:         round2(score),
				Reason:        "fork-pinned(" + breakdown + ")",
				Candidates:    1,
			}
			return nil
		}

		excluded := make(map[string]struct{}, len(req.ExcludeNodeIDs))
		for _, id := range req.ExcludeNodeIDs {
			excluded[id] = struct{}{}
		}

		type scoredCandidate struct {
			node   model.NodeInfo
			score  float64
			reason string
		}

		eligible := make([]scoredCandidate, 0, len(nodes))
		reasons := make([]string, 0, len(nodes))
		for _, rawNode := range nodes {
			n := applyPending(rawNode)
			if _, skip := excluded[n.NodeID]; skip {
				reasons = append(reasons, n.NodeID+":excluded")
				continue
			}
			if rej := e.rejectReason(n, req); rej != "" {
				reasons = append(reasons, n.NodeID+":"+rej)
				continue
			}
			sc, detail := e.strategy.Score(n, req)
			eligible = append(eligible, scoredCandidate{node: n, score: sc, reason: detail})
		}

		if len(eligible) == 0 {
			detail := "cluster has 0 registered nodes"
			if len(reasons) > 0 {
				detail = strings.Join(reasons, ", ")
			}
			return fmt.Errorf("%w (%s)", ErrNoEligibleNode, detail)
		}

		sort.Slice(eligible, func(i, j int) bool {
			if math.Abs(eligible[i].score-eligible[j].score) > 1e-6 {
				return eligible[i].score > eligible[j].score
			}
			if eligible[i].node.Capacity.RunningVms != eligible[j].node.Capacity.RunningVms {
				return eligible[i].node.Capacity.RunningVms < eligible[j].node.Capacity.RunningVms
			}
			return eligible[i].node.NodeID < eligible[j].node.NodeID
		})

		win := eligible[0]
		e.recordReservation(win.node.NodeID, req, now)
		resp = model.ScheduleResponse{
			NodeID:        win.node.NodeID,
			Endpoint:      win.node.Endpoint,
			Connectivity:  win.node.EffectiveConnectivity(),
			RelayEndpoint: win.node.RelayEndpoint,
			Region:        win.node.Region,
			DC:            win.node.DC,
			Score:         round2(win.score),
			Reason:        win.reason,
			Candidates:    len(eligible),
		}
		return nil
	})
	return resp, err
}

func (e *Engine) recordReservation(nodeID string, req model.ScheduleRequest, now time.Time) {
	if req.Vcpus <= 0 && req.MemoryMB <= 0 && !req.GuiEnabled {
		return
	}
	_ = e.registry.Store().AddPendingReservation(model.PendingReservation{
		ID:        randomHex(8),
		NodeID:    nodeID,
		VmID:      strings.TrimSpace(req.VmID),
		Vcpus:     req.Vcpus,
		MemoryMB:  req.MemoryMB,
		GuiSlot:   req.GuiEnabled,
		ExpiresAt: now.Add(e.registry.cfg.PlacementGrace),
	}, now)
}

func (e *Engine) rejectReason(n model.NodeInfo, req model.ScheduleRequest) string {
	if n.State != model.NodeStateReady {
		return "state=" + string(n.State)
	}
	if n.Connectivity == model.ConnectivityReverse {
		if strings.TrimSpace(n.RelayEndpoint) == "" {
			return "relay-pending"
		}
	} else if strings.TrimSpace(n.Endpoint) == "" {
		return "missing-endpoint"
	}
	if n.Capacity.MemoryPressure == model.MemoryPressureCritical {
		return "memory-pressure-critical"
	}
	for k, want := range req.RequireLabels {
		if got, ok := n.Labels[k]; !ok || got != want {
			return fmt.Sprintf("label-mismatch(%s!=%s)", k, want)
		}
	}
	if n.Capacity.MaxVms > 0 && n.Capacity.RunningVms >= n.Capacity.MaxVms {
		return "max-vms-reached"
	}
	if req.MemoryMB > 0 && n.Capacity.TotalMemoryMB > 0 && n.Capacity.FreeMemoryMB < req.MemoryMB {
		return fmt.Sprintf("insufficient-mem(%d<%dMB)", n.Capacity.FreeMemoryMB, req.MemoryMB)
	}
	if req.Vcpus > 0 && n.Capacity.TotalVcpus > 0 {
		maxAlloc := int(math.Floor(float64(n.Capacity.TotalVcpus) * e.vcpuOvercommit))
		if n.Capacity.UsedVcpus+req.Vcpus > maxAlloc {
			return fmt.Sprintf("insufficient-vcpu(%d+%d>%d)", n.Capacity.UsedVcpus, req.Vcpus, maxAlloc)
		}
	}
	if req.DiskGB > 0 && n.Capacity.DiskFreeGB > 0 && n.Capacity.DiskFreeGB < req.DiskGB {
		return fmt.Sprintf("insufficient-disk(%d<%dGB)", n.Capacity.DiskFreeGB, req.DiskGB)
	}
	if req.GuiEnabled {
		if n.Capacity.GuiMaxSlots <= 0 || n.Capacity.GuiUsedSlots >= n.Capacity.GuiMaxSlots {
			return "no-gui-slot"
		}
	}
	return ""
}

// CacheAffinityStrategy is nai's default cluster placement strategy.
//
// Weights:
//   +40 : local snapshot hit (instant APFS COW clone)
//   +35 : average nai-storaged layer cache fill ratio across requested layer digests / image
//   +15 : DC match (+10 for region match)
//   +20 : soft prefer_node_id affinity
//   +10 : Apple Silicon memory + VM slot headroom
//   -25 : UMA memory_pressure == "warn"
//   -5 * vm_starting_count : cold-boot concurrency throttle
type CacheAffinityStrategy struct{}

func NewCacheAffinityStrategy() *CacheAffinityStrategy { return &CacheAffinityStrategy{} }

func (s *CacheAffinityStrategy) Name() string { return "cache-affinity" }

func (s *CacheAffinityStrategy) Score(node model.NodeInfo, req model.ScheduleRequest) (float64, string) {
	score := 0.0
	parts := make([]string, 0, 6)

	// 1. Snapshot locality (+40)
	if req.SnapshotID != "" && hasSnapshot(node.LocalSnapshots, req.SnapshotID) {
		score += 40.0
		parts = append(parts, "snapshot+40")
	}

	// 2. OverlayBD / nai-storaged layer cache fill ratio (+0..35)
	if ratio := layerCacheRatio(node.CachedLayers, req.LayerDigests, req.Image); ratio > 0 {
		bonus := 35.0 * ratio
		score += bonus
		parts = append(parts, fmt.Sprintf("cache+%.1f", bonus))
	}

	// 3. Region / DC locality (+15 DC, +10 Region)
	if req.PreferDC != "" && strings.EqualFold(node.DC, req.PreferDC) {
		score += 15.0
		parts = append(parts, "dc+15")
	} else if req.PreferRegion != "" && strings.EqualFold(node.Region, req.PreferRegion) {
		score += 10.0
		parts = append(parts, "region+10")
	}

	// 4. Soft node preference (+20)
	if req.PreferNodeID != "" && node.NodeID == req.PreferNodeID {
		score += 20.0
		parts = append(parts, "prefer_node+20")
	}

	// 5. Resource headroom (+0..10)
	headroom := resourceHeadroom(node.Capacity) * 10.0
	if headroom > 0 {
		score += headroom
		parts = append(parts, fmt.Sprintf("headroom+%.1f", headroom))
	}

	// 6. Apple Silicon UMA pressure penalty (-25 on warn)
	if node.Capacity.MemoryPressure == model.MemoryPressureWarn {
		score -= 25.0
		parts = append(parts, "uma_warn-25")
	}

	// 7. Concurrent cold-boot throttle (-5 per starting VM)
	if node.Capacity.VmStartingCount > 0 {
		pen := 5.0 * float64(node.Capacity.VmStartingCount)
		score -= pen
		parts = append(parts, fmt.Sprintf("starting-%.0f", pen))
	}

	return score, strings.Join(parts, ",")
}

// LeastLoadedStrategy maximizes free memory and VM slot headroom (for uniform warm fleets).
type LeastLoadedStrategy struct{}

func NewLeastLoadedStrategy() *LeastLoadedStrategy { return &LeastLoadedStrategy{} }

func (s *LeastLoadedStrategy) Name() string { return "least-loaded" }

func (s *LeastLoadedStrategy) Score(node model.NodeInfo, _ model.ScheduleRequest) (float64, string) {
	sc := resourceHeadroom(node.Capacity) * 100.0
	if node.Capacity.MemoryPressure == model.MemoryPressureWarn {
		sc -= 30.0
	}
	sc -= 5.0 * float64(node.Capacity.VmStartingCount)
	return sc, fmt.Sprintf("least_loaded=%.1f", sc)
}

func hasSnapshot(snaps []model.SnapshotSummary, target string) bool {
	for _, s := range snaps {
		if s.ID == target || (s.Name != "" && s.Name == target) {
			return true
		}
	}
	return false
}

func layerCacheRatio(cached []model.CachedLayer, wantDigests []string, image string) float64 {
	if len(cached) == 0 {
		return 0
	}
	index := make(map[string]float64, len(cached)*2)
	for _, c := range cached {
		r := c.FillRatio()
		if c.Digest != "" {
			if prev, ok := index[c.Digest]; !ok || r > prev {
				index[c.Digest] = r
			}
		}
		if c.Key != "" {
			if prev, ok := index[c.Key]; !ok || r > prev {
				index[c.Key] = r
			}
		}
	}

	targets := wantDigests
	if len(targets) == 0 && strings.TrimSpace(image) != "" {
		targets = []string{strings.TrimSpace(image)}
	}
	if len(targets) == 0 {
		return 0
	}

	sum := 0.0
	for _, t := range targets {
		if r, ok := index[t]; ok {
			sum += r
		}
	}
	return sum / float64(len(targets))
}

func resourceHeadroom(c model.NodeCapacity) float64 {
	memFrac := 0.5
	if c.TotalMemoryMB > 0 {
		memFrac = clamp01(float64(c.FreeMemoryMB) / float64(c.TotalMemoryMB))
	}
	slotFrac := 0.5
	if c.MaxVms > 0 {
		slotFrac = clamp01(float64(c.MaxVms-c.RunningVms) / float64(c.MaxVms))
	}
	return 0.6*memFrac + 0.4*slotFrac
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
