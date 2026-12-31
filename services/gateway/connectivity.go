package gateway

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/nai-virt/naiv/services/pkg/model"
)

const (
	reverseHostSuffix          = ".rev.nai"
	defaultProbeTimeout        = 500 * time.Millisecond
	defaultReverseReprobeEvery = 60 * time.Second
)

type relayAddrCtxKey struct{}

func withRelayAddr(ctx context.Context, relayAddr string) context.Context {
	relayAddr = strings.TrimSpace(relayAddr)
	if relayAddr == "" {
		return ctx
	}
	return context.WithValue(ctx, relayAddrCtxKey{}, relayAddr)
}

func relayAddrFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(relayAddrCtxKey{}).(string)
	return strings.TrimSpace(v)
}

func nodeReachableForRouting(n model.NodeInfo) bool {
	if n.State == model.NodeStateDead {
		return false
	}
	if n.EffectiveConnectivity() == model.ConnectivityReverse {
		return true
	}
	return strings.TrimSpace(n.Endpoint) != ""
}

// nodeTargetURL returns the direct HTTP URL for reachable nodes, or a synthetic per-node
// `http://<nodeID>.rev.nai` pool key plus relay internal host:port for reverse-mode nodes.
func (s *Server) nodeTargetURL(
	nodeID string,
	endpoint string,
	conn model.ConnectivityMode,
	relayEndpoint string,
) (*url.URL, string, error) {
	if conn == model.ConnectivityReverse && strings.TrimSpace(relayEndpoint) != "" {
		return &url.URL{
			Scheme: "http",
			Host:   nodeID + reverseHostSuffix,
		}, strings.TrimSpace(relayEndpoint), nil
	}
	if strings.TrimSpace(endpoint) == "" {
		return nil, "", fmt.Errorf("node %s has no direct endpoint or live relay configured", nodeID)
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, "", err
	}
	return u, "", nil
}

// probeDirectReachability performs a fast 500ms direct GET <endpoint>/healthz check from
// the gateway network zone to decide whether a Mac node can stay pure direct-TCP.
func (s *Server) probeDirectReachability(ctx context.Context, endpoint string) bool {
	ep := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if ep == "" {
		return false
	}
	probeCtx, cancel := context.WithTimeout(ctx, s.probeTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, ep+"/healthz", nil)
	if err != nil {
		return false
	}
	resp, err := s.probeClient.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func (s *Server) applyRegisterProbe(ctx context.Context, req *model.RegisterNodeRequest) {
	pref := strings.ToLower(strings.TrimSpace(req.ConnectivityPreference))
	if pref == "reverse" {
		directOK := false
		req.ProbeDirectOK = &directOK
		req.ProbeConnectivity = model.ConnectivityReverse
		return
	}
	if pref == "direct" {
		if strings.TrimSpace(req.Endpoint) != "" {
			ok := s.probeDirectReachability(ctx, req.Endpoint)
			req.ProbeDirectOK = &ok
		}
		req.ProbeConnectivity = model.ConnectivityDirect
		return
	}
	// Auto (direct-first): probe direct /healthz; fall back to reverse only when probe fails AND relay is configured.
	directOK := strings.TrimSpace(req.Endpoint) != "" && s.probeDirectReachability(ctx, req.Endpoint)
	req.ProbeDirectOK = &directOK
	if directOK || len(s.relayPublicURLs) == 0 {
		req.ProbeConnectivity = model.ConnectivityDirect
	} else {
		req.ProbeConnectivity = model.ConnectivityReverse
	}
}

func (s *Server) applyHeartbeatProbe(ctx context.Context, req *model.HeartbeatRequest) {
	pref := strings.ToLower(strings.TrimSpace(req.ConnectivityPreference))
	if pref == "reverse" {
		directOK := false
		req.ProbeDirectOK = &directOK
		req.ProbeConnectivity = model.ConnectivityReverse
		return
	}
	if pref == "direct" {
		req.ProbeConnectivity = model.ConnectivityDirect
		return
	}

	prev, exists, err := s.sched.GetNode(ctx, req.NodeID)
	if err != nil || !exists {
		return
	}

	newEP := strings.TrimRight(strings.TrimSpace(req.Endpoint), "/")
	endpointChanged := newEP != "" && newEP != strings.TrimRight(strings.TrimSpace(prev.Endpoint), "/")
	needPeriodicReprobe := prev.Connectivity == model.ConnectivityReverse &&
		len(s.relayPublicURLs) > 0 &&
		(newEP != "" || prev.Endpoint != "") &&
		s.shouldReprobeReverse(req.NodeID)

	if !endpointChanged && !needPeriodicReprobe {
		return
	}

	targetEP := newEP
	if targetEP == "" {
		targetEP = prev.Endpoint
	}
	directOK := targetEP != "" && s.probeDirectReachability(ctx, targetEP)
	req.ProbeDirectOK = &directOK
	if directOK || len(s.relayPublicURLs) == 0 {
		req.ProbeConnectivity = model.ConnectivityDirect
	} else {
		req.ProbeConnectivity = model.ConnectivityReverse
	}
}

func (s *Server) shouldReprobeReverse(nodeID string) bool {
	now := time.Now()
	s.probeMu.Lock()
	defer s.probeMu.Unlock()
	if last, ok := s.lastReverseProbe[nodeID]; ok && now.Sub(last) < s.reverseReprobeEvery {
		return false
	}
	s.lastReverseProbe[nodeID] = now
	return true
}

func normalizeRelayPublicURLs(raw []string) []string {
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, u := range raw {
		trimmed := strings.TrimRight(strings.TrimSpace(u), "/")
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}
