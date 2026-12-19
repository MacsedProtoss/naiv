package tunnel

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestReverseTunnelAuthHTTPAndStreaming(t *testing.T) {
	// Simulated local nai-manager behind a NAT Mac (only binds loopback; gateway never knows its address).
	localMgr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/vms":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"node":"mac-nat-01","vms":3}`))
		case "/v1/vms/vm-1/exec/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			flusher := w.(http.Flusher)
			for i := 1; i <= 3; i++ {
				_, _ = fmt.Fprintf(w, "data: chunk-%d\n\n", i)
				flusher.Flush()
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer localMgr.Close()

	var connectedEvents atomic.Int32
	hub := NewHub(
		func(nodeID, token string) bool {
			return nodeID == "mac-nat-01" && token == "secret-node-token"
		},
		func(nodeID string, connected bool) {
			if connected {
				connectedEvents.Add(1)
			}
		},
	)
	defer hub.Close()

	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/v1/tunnel/connect" {
			hub.HandleUpgrade(w, r)
			return
		}
		http.NotFound(w, r)
	}))
	defer gw.Close()
	gwAddr := strings.TrimPrefix(gw.URL, "http://")
	localAddr := strings.TrimPrefix(localMgr.URL, "http://")

	// Unauthorized token must be rejected cleanly.
	err := RunAgent(context.Background(), AgentConfig{
		GatewayAddr:     gwAddr,
		NodeID:          "mac-nat-01",
		Token:           "wrong-token",
		LocalTargetAddr: localAddr,
	})
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 auth rejection, got: %v", err)
	}

	// Valid agent connects outbound and registers a live yamux session.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	agentDone := make(chan error, 1)
	go func() {
		agentDone <- RunAgent(ctx, AgentConfig{
			GatewayAddr:     gwAddr,
			NodeID:          "mac-nat-01",
			Token:           "secret-node-token",
			LocalTargetAddr: localAddr,
		})
	}()

	deadline := time.Now().Add(3 * time.Second)
	for !hub.Connected("mac-nat-01") {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for tunnel connection")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if connectedEvents.Load() != 1 {
		t.Fatalf("expected 1 connect callback, got %d", connectedEvents.Load())
	}

	// Issue 16 concurrent HTTP + SSE requests over the single outbound yamux tunnel.
	client := &http.Client{Transport: hub.NewHTTPTransport(), Timeout: 5 * time.Second}
	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			resp, err := client.Get(TunnelURL("mac-nat-01") + "/v1/vms")
			if err != nil {
				errCh <- err
				return
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != 200 || !strings.Contains(string(body), "mac-nat-01") {
				errCh <- fmt.Errorf("unexpected response: %d %s", resp.StatusCode, string(body))
			}
		}()
		go func() {
			defer wg.Done()
			resp, err := client.Get(TunnelURL("mac-nat-01") + "/v1/vms/vm-1/exec/stream")
			if err != nil {
				errCh <- err
				return
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			if !strings.Contains(string(body), "chunk-1") || !strings.Contains(string(body), "chunk-3") {
				errCh <- fmt.Errorf("missing SSE chunks: %s", string(body))
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatalf("tunnel request failed: %v", e)
	}

	// Canceling the agent disconnects cleanly and evicts the session from Hub.
	cancel()
	<-agentDone
	deadline = time.Now().Add(3 * time.Second)
	for hub.Connected("mac-nat-01") {
		if time.Now().After(deadline) {
			t.Fatalf("expected hub to evict disconnected tunnel session")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
