package tunnel

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
)

const (
	// UpgradeProtocol is the HTTP Upgrade token used to establish an outbound yamux reverse tunnel.
	UpgradeProtocol = "nai-yamux/1"
	// HeaderNodeID identifies the Mac node opening the reverse tunnel.
	HeaderNodeID = "X-Nai-Node-Id"
	// TunnelHostPrefix and TunnelHostSuffix encode a node ID inside an HTTP URL host so standard
	// net/http ReverseProxy and http.Client automatically dial through Hub.
	TunnelHostPrefix = "node-"
	TunnelHostSuffix = ".tunnel.nai.internal"
)

var (
	ErrNoActiveTunnel = errors.New("no active reverse tunnel for node")
	ErrUnauthorized   = errors.New("reverse tunnel authentication failed")
)

// AuthFunc validates a node's credentials before upgrading a connection to a reverse tunnel.
type AuthFunc func(nodeID, bearerToken string) bool

// StateHook is invoked whenever a node's tunnel connects or disconnects.
type StateHook func(nodeID string, connected bool)

// TunnelURL returns the synthetic HTTP base URL routed through Hub for nodeID.
func TunnelURL(nodeID string) string {
	return "http://" + TunnelHostPrefix + nodeID + TunnelHostSuffix
}

// ParseTunnelHost extracts nodeID from a synthetic tunnel host or host:port.
func ParseTunnelHost(hostport string) (string, bool) {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if strings.HasPrefix(host, TunnelHostPrefix) && strings.HasSuffix(host, TunnelHostSuffix) {
		id := strings.TrimSuffix(strings.TrimPrefix(host, TunnelHostPrefix), TunnelHostSuffix)
		if id != "" {
			return id, true
		}
	}
	return "", false
}

type sessionEntry struct {
	session     *yamux.Session
	connectedAt time.Time
	remoteAddr  string
}

// SessionInfo exposes read-only diagnostics for an active node tunnel.
type SessionInfo struct {
	NodeID      string    `json:"node_id"`
	RemoteAddr  string    `json:"remote_addr"`
	ConnectedAt time.Time `json:"connected_at"`
	NumStreams  int       `json:"num_streams"`
}

// Hub runs inside nai-gateway and holds outbound yamux sessions initiated by NAT/cross-DC Macs.
type Hub struct {
	auth      AuthFunc
	stateHook StateHook
	yamuxCfg  *yamux.Config

	mu       sync.RWMutex
	sessions map[string]*sessionEntry
}

// NewHub constructs a Hub with optional auth validation and connection-state hook.
func NewHub(auth AuthFunc, stateHook StateHook) *Hub {
	cfg := yamux.DefaultConfig()
	cfg.EnableKeepAlive = true
	cfg.KeepAliveInterval = 15 * time.Second
	cfg.ConnectionWriteTimeout = 10 * time.Second
	cfg.LogOutput = io.Discard
	return &Hub{
		auth:      auth,
		stateHook: stateHook,
		yamuxCfg:  cfg,
		sessions:  make(map[string]*sessionEntry),
	}
}

// HandleUpgrade accepts an outbound HTTP/1.1 `Upgrade: nai-yamux/1` request from a Mac node,
// hijacks the underlying connection, and registers a yamux.Client session for stream dialing.
func (h *Hub) HandleUpgrade(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), UpgradeProtocol) {
		http.Error(w, "missing Upgrade: "+UpgradeProtocol, http.StatusUpgradeRequired)
		return
	}
	nodeID := strings.TrimSpace(r.Header.Get(HeaderNodeID))
	if nodeID == "" {
		nodeID = strings.TrimSpace(r.URL.Query().Get("node_id"))
	}
	if nodeID == "" {
		http.Error(w, "missing "+HeaderNodeID, http.StatusBadRequest)
		return
	}

	token := extractBearer(r.Header.Get("Authorization"))
	if h.auth != nil && !h.auth(nodeID, token) {
		http.Error(w, ErrUnauthorized.Error(), http.StatusUnauthorized)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "connection hijacking unsupported", http.StatusInternalServerError)
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}

	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Connection: Upgrade\r\n" +
		"Upgrade: " + UpgradeProtocol + "\r\n\r\n"
	if _, err := rw.WriteString(resp); err != nil {
		_ = conn.Close()
		return
	}
	if err := rw.Flush(); err != nil {
		_ = conn.Close()
		return
	}

	// Preserve any buffered bytes already read ahead by net/http's bufio.Reader.
	var streamConn io.ReadWriteCloser = conn
	if rw.Reader.Buffered() > 0 {
		streamConn = &bufferedConn{Conn: conn, r: io.MultiReader(rw.Reader, conn)}
	}

	sess, err := yamux.Client(streamConn, h.yamuxCfg)
	if err != nil {
		_ = conn.Close()
		return
	}

	entry := &sessionEntry{
		session:     sess,
		connectedAt: time.Now().UTC(),
		remoteAddr:  r.RemoteAddr,
	}

	var replaced *yamux.Session
	h.mu.Lock()
	if prev, exists := h.sessions[nodeID]; exists {
		replaced = prev.session
	}
	h.sessions[nodeID] = entry
	h.mu.Unlock()

	if replaced != nil {
		_ = replaced.Close()
	}
	if h.stateHook != nil {
		h.stateHook(nodeID, true)
	}

	// Monitor session termination in the background to evict stale entries promptly.
	go h.watchSession(nodeID, entry)
}

func (h *Hub) watchSession(nodeID string, entry *sessionEntry) {
	<-entry.session.CloseChan()

	removed := false
	h.mu.Lock()
	if cur, ok := h.sessions[nodeID]; ok && cur == entry {
		delete(h.sessions, nodeID)
		removed = true
	}
	h.mu.Unlock()

	if removed && h.stateHook != nil {
		h.stateHook(nodeID, false)
	}
}

// Connected reports whether nodeID currently has a live reverse tunnel session.
func (h *Hub) Connected(nodeID string) bool {
	h.mu.RLock()
	entry, ok := h.sessions[nodeID]
	h.mu.RUnlock()
	return ok && !entry.session.IsClosed()
}

// ListSessions returns snapshots of all currently active node reverse tunnels.
func (h *Hub) ListSessions() []SessionInfo {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]SessionInfo, 0, len(h.sessions))
	for id, e := range h.sessions {
		if e.session.IsClosed() {
			continue
		}
		out = append(out, SessionInfo{
			NodeID:      id,
			RemoteAddr:  e.remoteAddr,
			ConnectedAt: e.connectedAt,
			NumStreams:  e.session.NumStreams(),
		})
	}
	return out
}

// DialNodeContext opens a fresh yamux stream to nodeID's local nai-manager endpoint.
func (h *Hub) DialNodeContext(ctx context.Context, nodeID string) (net.Conn, error) {
	h.mu.RLock()
	entry, ok := h.sessions[nodeID]
	h.mu.RUnlock()
	if !ok || entry.session.IsClosed() {
		return nil, fmt.Errorf("%w: %s", ErrNoActiveTunnel, nodeID)
	}

	type result struct {
		conn net.Conn
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		c, err := entry.session.Open()
		ch <- result{conn: c, err: err}
	}()

	select {
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.conn != nil {
				_ = r.conn.Close()
			}
		}()
		return nil, ctx.Err()
	case r := <-ch:
		if r.err != nil {
			return nil, fmt.Errorf("open reverse tunnel stream to node %s: %w", nodeID, r.err)
		}
		return r.conn, nil
	}
}

// DialContext routes synthetic tunnel hosts (`node-<id>.tunnel.nai.internal`) through yamux and
// falls back to directDialer for same-DC direct nodes.
func (h *Hub) DialContext(directDialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if directDialer == nil {
		directDialer = &net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if nodeID, ok := ParseTunnelHost(addr); ok {
			return h.DialNodeContext(ctx, nodeID)
		}
		return directDialer.DialContext(ctx, network, addr)
	}
}

// NewHTTPTransport constructs a shared http.Transport that transparently reaches both direct
// same-DC Macs and NAT/cross-DC Macs behind active reverse tunnels.
func (h *Hub) NewHTTPTransport() *http.Transport {
	return &http.Transport{
		DialContext:           h.DialContext(nil),
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

// Close shuts down every active tunnel session gracefully.
func (h *Hub) Close() {
	h.mu.Lock()
	sessions := make([]*yamux.Session, 0, len(h.sessions))
	for _, e := range h.sessions {
		sessions = append(sessions, e.session)
	}
	h.sessions = make(map[string]*sessionEntry)
	h.mu.Unlock()
	for _, s := range sessions {
		_ = s.Close()
	}
}

// AgentConfig configures a node-side outbound reverse-tunnel agent.
type AgentConfig struct {
	GatewayAddr     string      // host:port of nai-gateway
	TunnelPath      string      // defaults to "/internal/v1/tunnel/connect"
	NodeID          string      // unique Mac node ID
	Token           string      // bearer token issued by RegisterNode or join token
	LocalTargetAddr string      // local nai-manager host:port (e.g. 127.0.0.1:7654)
	TLSConfig       *tls.Config // nil for plaintext TCP (LAN/tests), non-nil for TLS/mTLS
	DialTimeout     time.Duration
}

// RunAgent connects outbound to nai-gateway, completes the Upgrade handshake, and forwards every
// inbound yamux stream to cfg.LocalTargetAddr until ctx is canceled or the session closes.
func RunAgent(ctx context.Context, cfg AgentConfig) error {
	if cfg.TunnelPath == "" {
		cfg.TunnelPath = "/internal/v1/tunnel/connect"
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}

	dialer := &net.Dialer{Timeout: cfg.DialTimeout, KeepAlive: 30 * time.Second}
	var rawConn net.Conn
	var err error
	if cfg.TLSConfig != nil {
		rawConn, err = tls.DialWithDialer(dialer, "tcp", cfg.GatewayAddr, cfg.TLSConfig)
	} else {
		rawConn, err = dialer.DialContext(ctx, "tcp", cfg.GatewayAddr)
	}
	if err != nil {
		return fmt.Errorf("dial gateway %s: %w", cfg.GatewayAddr, err)
	}

	reqLine := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: %s\r\n%s: %s\r\n",
		cfg.TunnelPath, cfg.GatewayAddr, UpgradeProtocol, HeaderNodeID, cfg.NodeID)
	if cfg.Token != "" {
		reqLine += "Authorization: Bearer " + cfg.Token + "\r\n"
	}
	reqLine += "\r\n"

	if _, err := io.WriteString(rawConn, reqLine); err != nil {
		_ = rawConn.Close()
		return fmt.Errorf("write upgrade request: %w", err)
	}

	br := bufio.NewReader(rawConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = rawConn.Close()
		return fmt.Errorf("read upgrade response: %w", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		_ = resp.Body.Close()
		_ = rawConn.Close()
		return fmt.Errorf("gateway rejected tunnel upgrade: status=%d body=%s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var streamConn io.ReadWriteCloser = rawConn
	if br.Buffered() > 0 {
		streamConn = &bufferedConn{Conn: rawConn, r: io.MultiReader(br, rawConn)}
	}

	ycfg := yamux.DefaultConfig()
	ycfg.EnableKeepAlive = true
	ycfg.KeepAliveInterval = 15 * time.Second
	ycfg.ConnectionWriteTimeout = 10 * time.Second
	ycfg.LogOutput = io.Discard

	sess, err := yamux.Server(streamConn, ycfg)
	if err != nil {
		_ = rawConn.Close()
		return fmt.Errorf("start yamux server session: %w", err)
	}

	go func() {
		<-ctx.Done()
		_ = sess.Close()
	}()

	for {
		stream, err := sess.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		go proxyStream(ctx, stream, cfg.LocalTargetAddr)
	}
}

func proxyStream(ctx context.Context, stream net.Conn, localAddr string) {
	defer func() { _ = stream.Close() }()

	d := net.Dialer{Timeout: 5 * time.Second}
	backend, err := d.DialContext(ctx, "tcp", localAddr)
	if err != nil {
		return
	}
	defer func() { _ = backend.Close() }()

	done := make(chan struct{}, 2)
	copySide := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go copySide(backend, stream)
	go copySide(stream, backend)
	<-done
	<-done
}

func extractBearer(authHeader string) string {
	fields := strings.Fields(authHeader)
	if len(fields) == 2 && strings.EqualFold(fields[0], "Bearer") {
		return fields[1]
	}
	return ""
}

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}
