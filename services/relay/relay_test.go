package relay

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// startMockRevDialNode simulates a Mac nai-manager connecting outbound to relayAddr and
// bridging each DIAL <conn_id> pickup to localTargetAddr.
func startMockRevDialNode(t *testing.T, ctx context.Context, relayAddr, nodeID, token, localTargetAddr string, dialCount *atomic.Int32) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", normalizeRelayAddr(relayAddr), 3*time.Second)
	if err != nil {
		t.Fatalf("dial relay control: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	req := fmt.Sprintf("GET /v1/relay/control?node_id=%s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: %s\r\n%s: %s\r\n\r\n",
		nodeID, normalizeRelayAddr(relayAddr), UpgradeRevCtl, HeaderAPIKey, token)
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatalf("write control upgrade: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read control 101: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 Switching Protocols, got %d", resp.StatusCode)
	}
	internalAddr := resp.Header.Get(HeaderRelayInternalAddr)

	go func() {
		defer conn.Close()
		go func() {
			<-ctx.Done()
			_ = conn.Close()
		}()
		for {
			line, rErr := br.ReadString('\n')
			if rErr != nil {
				return
			}
			fields := strings.Fields(strings.TrimSpace(line))
			if len(fields) == 0 {
				continue
			}
			switch fields[0] {
			case "PING":
				_, _ = io.WriteString(conn, "PONG\n")
			case "DIAL":
				if len(fields) < 2 {
					continue
				}
				connID := fields[1]
				if dialCount != nil {
					dialCount.Add(1)
				}
				go handleMockPickup(relayAddr, nodeID, connID, token, localTargetAddr)
			}
		}
	}()
	return internalAddr
}

func handleMockPickup(relayAddr, nodeID, connID, token, localTargetAddr string) {
	rc, err := net.DialTimeout("tcp", normalizeRelayAddr(relayAddr), 3*time.Second)
	if err != nil {
		return
	}
	req := fmt.Sprintf("POST /v1/relay/pickup?node_id=%s&conn_id=%s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: %s\r\n%s: %s\r\n\r\n",
		nodeID, connID, normalizeRelayAddr(relayAddr), UpgradeRevConn, HeaderAPIKey, token)
	if _, err := io.WriteString(rc, req); err != nil {
		_ = rc.Close()
		return
	}
	br := bufio.NewReader(rc)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		_ = rc.Close()
		return
	}
	lc, err := net.DialTimeout("tcp", localTargetAddr, 3*time.Second)
	if err != nil {
		_ = rc.Close()
		return
	}
	wrappedRC := wrapBufferedConn(rc, br)
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(lc, wrappedRC)
		_ = closeWrite(lc)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(wrappedRC, lc)
		_ = closeWrite(wrappedRC)
		done <- struct{}{}
	}()
	<-done
	<-done
	_ = wrappedRC.Close()
	_ = lc.Close()
}

func TestRelayEndToEndKeepAliveSSEConnectAuthAndMetrics(t *testing.T) {
	// Simulated local Mac nai-manager HTTP + SSE + CONNECT backend.
	localBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "no hijack", http.StatusInternalServerError)
				return
			}
			c, brw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer c.Close()
			_, _ = io.WriteString(brw, "HTTP/1.1 200 Connection Established\r\n\r\n")
			_ = brw.Flush()
			buf, _ := io.ReadAll(brw)
			_, _ = c.Write([]byte("echo:" + string(buf)))
			return
		}
		if r.URL.Path == "/v1/vms/vm-1/stats" {
			w.Header().Set("Content-Type", "text/event-stream")
			fl, _ := w.(http.Flusher)
			_, _ = io.WriteString(w, "event: stats\ndata: {\"cpu\":12}\n\n")
			if fl != nil {
				fl.Flush()
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"path":%q,"key":%q}`, r.URL.Path, r.Header.Get(HeaderAPIKey))
	}))
	defer localBackend.Close()
	localAddr := strings.TrimPrefix(localBackend.URL, "http://")

	relaySrv := NewServer(Config{
		APIKey:                "relay-secret",
		AdvertiseInternalAddr: "127.0.0.1:0",
		PingInterval:          200 * time.Millisecond,
		PongTimeout:           2 * time.Second,
	})
	defer relaySrv.Close()

	httpSrv := httptest.NewServer(relaySrv)
	defer httpSrv.Close()
	relayAddr := strings.TrimPrefix(httpSrv.URL, "http://")
	relaySrv.SetAdvertiseInternalAddr(relayAddr)

	// 1. Offline node returns 503 on CONNECT.
	if _, err := DialViaRelayConnect(context.Background(), relayAddr, "mac-off-1", "relay-secret"); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("expected 503 for offline node, got %v", err)
	}

	// 2. Unauthorized CONNECT rejected with 401.
	if _, err := DialViaRelayConnect(context.Background(), relayAddr, "mac-off-1", "wrong-key"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 for wrong key, got %v", err)
	}

	// 3. Connect mock office Mac node via outbound control stream.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var dialCount atomic.Int32
	advertised := startMockRevDialNode(t, ctx, relayAddr, "mac-office-1", "relay-secret", localAddr, &dialCount)
	if advertised != relayAddr {
		t.Fatalf("expected advertised internal addr %q, got %q", relayAddr, advertised)
	}

	// 4. Multiple sequential REST requests over http.Transport reuse ONE Keep-Alive relayed socket!
	tr := &http.Transport{
		DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
			return DialViaRelayConnect(dctx, relayAddr, "mac-office-1", "relay-secret")
		},
		MaxIdleConnsPerHost: 4,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}

	for i := 0; i < 5; i++ {
		req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://mac-office-1.rev.nai/v1/test/%d", i), nil)
		req.Header.Set(HeaderAPIKey, "inner-node-key")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("REST req %d failed: %v", i, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "inner-node-key") {
			t.Fatalf("unexpected REST resp %d: %d %s", i, resp.StatusCode, string(body))
		}
	}
	if got := dialCount.Load(); got != 1 {
		t.Fatalf("expected HTTP/1.1 Keep-Alive to reuse 1 single relayed TCP dial for 5 requests, got %d dials", got)
	}

	// 5. SSE streaming works cleanly through relay.
	sseResp, err := client.Get("http://mac-office-1.rev.nai/v1/vms/vm-1/stats")
	if err != nil {
		t.Fatalf("SSE failed: %v", err)
	}
	sseBody, _ := io.ReadAll(sseResp.Body)
	_ = sseResp.Body.Close()
	if !strings.Contains(string(sseBody), `event: stats`) {
		t.Fatalf("unexpected SSE body: %s", string(sseBody))
	}

	// 6. Nested raw HTTP CONNECT (simulating Gateway -> Relay -> Mac -> Guest TCP tunnel) with half-close!
	rawConn, err := DialViaRelayConnect(context.Background(), relayAddr, "mac-office-1", "relay-secret")
	if err != nil {
		t.Fatalf("DialViaRelayConnect for nested CONNECT: %v", err)
	}
	defer rawConn.Close()
	_, _ = io.WriteString(rawConn, "CONNECT vm-1:22 HTTP/1.1\r\nHost: vm-1:22\r\n\r\n")
	br := bufio.NewReader(rawConn)
	cResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || cResp.StatusCode != http.StatusOK {
		t.Fatalf("nested CONNECT failed: resp=%+v err=%v", cResp, err)
	}
	_, _ = io.WriteString(rawConn, "hello-ssh-over-relay")
	_ = closeWrite(rawConn)
	echoed, _ := io.ReadAll(br)
	if string(echoed) != "echo:hello-ssh-over-relay" {
		t.Fatalf("expected half-close echoed payload, got %q", string(echoed))
	}

	// 7. Public /metrics (no API key) exposes relay gauges, counters & transferred bytes!
	mResp, err := http.Get(httpSrv.URL + "/metrics")
	if err != nil || mResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 /metrics without auth, got resp=%+v err=%v", mResp, err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	for _, want := range []string{
		"nai_relay_connected_nodes 1",
		`nai_relay_dials_total{status="ok"} `,
		`nai_relay_dials_total{status="offline"} 1`,
		`nai_relay_bytes_transferred_total{direction="tx"} `,
	} {
		if !strings.Contains(string(mBody), want) {
			t.Fatalf("missing expected relay metric %q in:\n%s", want, string(mBody))
		}
	}
}
