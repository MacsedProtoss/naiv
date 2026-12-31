package relay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nai-virt/naiv/services/pkg/prom"
)

const (
	HeaderAPIKey              = "X-API-Key"
	HeaderRelayInternalAddr   = "X-Nai-Relay-Internal-Addr"
	UpgradeRevCtl             = "nai-revctl"
	UpgradeRevConn            = "nai-revconn"
	defaultDialTimeout        = 5 * time.Second
	defaultPingInterval       = 15 * time.Second
	defaultPongTimeout        = 25 * time.Second
	defaultPendingTTL         = 10 * time.Second
	defaultConnectSetupTimout = 10 * time.Second
)

// Config configures a thin, auth-only nai-relay revdial terminator.
type Config struct {
	// APIKey authenticates production nai-gateway CONNECT requests (reuses --api-token).
	APIKey string
	// NodeAPIKey authenticates Mac nai-manager control/pickup requests; defaults to APIKey.
	NodeAPIKey string
	// AdvertiseInternalAddr is the prod-internal host:port advertised to Macs via
	// X-Nai-Relay-Internal-Addr so gateways dial this exact relay instance.
	AdvertiseInternalAddr string
	DialTimeout           time.Duration
	PingInterval          time.Duration
	PongTimeout           time.Duration
}

type pendingDial struct {
	nodeID    string
	ch        chan net.Conn
	createdAt time.Time
}

type controlSession struct {
	id     string
	nodeID string
	conn   net.Conn
	sendCh chan string
	done   chan struct{}
	once   sync.Once
}

func (c *controlSession) close() {
	c.once.Do(func() {
		close(c.done)
		_ = c.conn.Close()
	})
}

// Server terminates outbound revdial sessions from NAT/office Mac nodes and bridges
// authenticated HTTP CONNECT <node_id>:0 tunnels from stateless nai-gateway replicas.
type Server struct {
	apiKey       string
	nodeAPIKey   string
	internalAddr string
	dialTimeout  time.Duration
	pingInterval time.Duration
	pongTimeout  time.Duration

	mu       sync.RWMutex
	sessions map[string]*controlSession // nodeID -> active control session
	pending  map[string]*pendingDial    // connID -> waiting CONNECT caller

	activeTunnels atomic.Int64
	txBytes       atomic.Uint64
	rxBytes       atomic.Uint64
	dialsTotal    *prom.CounterVec
	dialDuration  *prom.HistogramVec

	stopCh chan struct{}
	stopMu sync.Once
}

func NewServer(cfg Config) *Server {
	apiKey := strings.TrimSpace(cfg.APIKey)
	nodeAPIKey := strings.TrimSpace(cfg.NodeAPIKey)
	if nodeAPIKey == "" {
		nodeAPIKey = apiKey
	}
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	pingInterval := cfg.PingInterval
	if pingInterval <= 0 {
		pingInterval = defaultPingInterval
	}
	pongTimeout := cfg.PongTimeout
	if pongTimeout <= 0 {
		pongTimeout = defaultPongTimeout
	}
	s := &Server{
		apiKey:       apiKey,
		nodeAPIKey:   nodeAPIKey,
		internalAddr: strings.TrimSpace(cfg.AdvertiseInternalAddr),
		dialTimeout:  dialTimeout,
		pingInterval: pingInterval,
		pongTimeout:  pongTimeout,
		sessions:     make(map[string]*controlSession),
		pending:      make(map[string]*pendingDial),
		dialsTotal: prom.NewCounterVec(
			"nai_relay_dials_total",
			"Total reverse-dial tunnel requests handled by nai-relay by outcome.",
			"status",
		),
		dialDuration: prom.NewHistogramVec(
			"nai_relay_dial_duration_seconds",
			"Handshake latency from CONNECT receipt to Mac pickup socket readiness.",
			prom.DurationBuckets,
			"status",
		),
		stopCh: make(chan struct{}),
	}
	go s.reapExpiredPending()
	return s
}

func (s *Server) SetAdvertiseInternalAddr(addr string) {
	s.mu.Lock()
	s.internalAddr = strings.TrimSpace(addr)
	s.mu.Unlock()
}

func (s *Server) Close() {
	s.stopMu.Do(func() {
		close(s.stopCh)
	})
	s.mu.Lock()
	sessions := make([]*controlSession, 0, len(s.sessions))
	for id, sess := range s.sessions {
		sessions = append(sessions, sess)
		delete(s.sessions, id)
	}
	for id := range s.pending {
		delete(s.pending, id)
	}
	s.mu.Unlock()
	for _, sess := range sessions {
		sess.close()
	}
}

func (s *Server) ConnectedNodes() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.sessions))
	for id := range s.sessions {
		out = append(out, id)
	}
	return out
}

func (s *Server) MetricsHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", s.handleMetrics)
	mux.HandleFunc("/healthz", s.handleHealthz)
	return mux
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}
	switch r.URL.Path {
	case "/healthz":
		s.handleHealthz(w, r)
	case "/metrics":
		s.handleMetrics(w, r)
	case "/v1/relay/control":
		s.handleControl(w, r)
	case "/v1/relay/pickup":
		s.handlePickup(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	connected := len(s.sessions)
	addr := s.internalAddr
	s.mu.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":          "ok",
		"connected_nodes": connected,
		"active_tunnels":  s.activeTunnels.Load(),
		"internal_addr":   addr,
	})
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	connected := len(s.sessions)
	s.mu.RUnlock()

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "# HELP nai_relay_connected_nodes Number of Mac nodes holding active reverse control sessions\n# TYPE nai_relay_connected_nodes gauge\nnai_relay_connected_nodes %d\n", connected)
	fmt.Fprintf(&buf, "# HELP nai_relay_active_tunnels Currently active spliced TCP tunnels\n# TYPE nai_relay_active_tunnels gauge\nnai_relay_active_tunnels %d\n", s.activeTunnels.Load())
	fmt.Fprintf(&buf, "# HELP nai_relay_bytes_transferred_total Cumulative bytes relayed by direction\n# TYPE nai_relay_bytes_transferred_total counter\nnai_relay_bytes_transferred_total{direction=\"tx\"} %d\nnai_relay_bytes_transferred_total{direction=\"rx\"} %d\n",
		s.txBytes.Load(), s.rxBytes.Load())
	s.dialsTotal.WriteTo(&buf)
	s.dialDuration.WriteTo(&buf)

	w.Header().Set("Content-Type", prom.ContentType)
	_, _ = w.Write(buf.Bytes())
}

// handleControl upgrades GET /v1/relay/control?node_id=<id> into a tiny text control stream.
func (s *Server) handleControl(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !validToken(r, s.nodeAPIKey) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), UpgradeRevCtl) {
		http.Error(w, "Upgrade: "+UpgradeRevCtl+" required", http.StatusUpgradeRequired)
		return
	}
	nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
	if nodeID == "" {
		http.Error(w, "node_id query parameter is required", http.StatusBadRequest)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	conn, brw, err := hijacker.Hijack()
	if err != nil {
		return
	}

	s.mu.RLock()
	internalAddr := s.internalAddr
	s.mu.RUnlock()
	if internalAddr == "" {
		internalAddr = r.Host
	}

	// Write 101 Switching Protocols with advertised prod-internal addr for heartbeat reporting.
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err = fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: %s\r\nConnection: Upgrade\r\n%s: %s\r\n\r\n",
		UpgradeRevCtl, HeaderRelayInternalAddr, internalAddr)
	if err == nil {
		err = brw.Flush()
	}
	if err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})

	sess := &controlSession{
		id:     randomHex(8),
		nodeID: nodeID,
		conn:   conn,
		sendCh: make(chan string, 128),
		done:   make(chan struct{}),
	}

	// Atomically supersede any stale session for nodeID.
	s.mu.Lock()
	old := s.sessions[nodeID]
	s.sessions[nodeID] = sess
	s.mu.Unlock()
	if old != nil {
		old.close()
	}

	defer func() {
		sess.close()
		s.mu.Lock()
		if s.sessions[nodeID] == sess {
			delete(s.sessions, nodeID)
		}
		s.mu.Unlock()
	}()

	// Writer goroutine: sends DIAL <conn_id>\n and periodic PING <unix_ms>\n.
	go func() {
		ticker := time.NewTicker(s.pingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-sess.done:
				return
			case <-s.stopCh:
				sess.close()
				return
			case line := <-sess.sendCh:
				_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if _, wErr := io.WriteString(conn, line); wErr != nil {
					sess.close()
					return
				}
				_ = conn.SetWriteDeadline(time.Time{})
			case <-ticker.C:
				_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if _, wErr := fmt.Fprintf(conn, "PING %d\n", time.Now().UnixMilli()); wErr != nil {
					sess.close()
					return
				}
				_ = conn.SetWriteDeadline(time.Time{})
			}
		}
	}()

	// Reader loop: expects PONG responses within pingInterval + pongTimeout.
	readTimeout := s.pingInterval + s.pongTimeout
	for {
		_ = conn.SetReadDeadline(time.Now().Add(readTimeout))
		line, rErr := brw.ReadString('\n')
		if rErr != nil {
			return
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "PONG") {
			continue
		}
		if strings.HasPrefix(trimmed, "PING") {
			select {
			case sess.sendCh <- "PONG\n":
			default:
			}
		}
	}
}

// handlePickup accepts Mac's on-demand outbound TCP connection for a pending conn_id.
func (s *Server) handlePickup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !validToken(r, s.nodeAPIKey) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), UpgradeRevConn) {
		http.Error(w, "Upgrade: "+UpgradeRevConn+" required", http.StatusUpgradeRequired)
		return
	}
	nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
	connID := strings.TrimSpace(r.URL.Query().Get("conn_id"))
	if nodeID == "" || connID == "" {
		http.Error(w, "node_id and conn_id are required", http.StatusBadRequest)
		return
	}

	// Single-use pop bound to exact (node_id, conn_id) to prevent spoofing/replay.
	s.mu.Lock()
	pd, ok := s.pending[connID]
	if ok && pd.nodeID == nodeID {
		delete(s.pending, connID)
	} else {
		ok = false
	}
	s.mu.Unlock()
	if !ok {
		http.Error(w, "unknown or expired conn_id", http.StatusNotFound)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	conn, brw, err := hijacker.Hijack()
	if err != nil {
		return
	}

	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err = fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: %s\r\nConnection: Upgrade\r\n\r\n", UpgradeRevConn)
	if err == nil {
		err = brw.Flush()
	}
	if err != nil {
		_ = conn.Close()
		return
	}
	// Clear setup deadline so tunneled HTTP/WS/SSE/CONNECT streams stay exempt.
	_ = conn.SetDeadline(time.Time{})

	wrapped := wrapBufferedConn(conn, brw.Reader)
	select {
	case pd.ch <- wrapped:
	default:
		_ = wrapped.Close()
	}
}

// handleConnect handles CONNECT <node_id>:<port> HTTP/1.1 from production nai-gateway replicas.
func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if !validToken(r, s.apiKey) {
		s.recordDial("rejected", start)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	target := strings.TrimSpace(r.URL.Host)
	if target == "" {
		target = strings.TrimSpace(r.Host)
	}
	nodeID := target
	if h, _, err := net.SplitHostPort(target); err == nil {
		nodeID = strings.TrimSpace(h)
	}
	if nodeID == "" {
		s.recordDial("rejected", start)
		http.Error(w, "invalid CONNECT target", http.StatusBadRequest)
		return
	}

	s.mu.RLock()
	sess := s.sessions[nodeID]
	s.mu.RUnlock()
	if sess == nil {
		s.recordDial("offline", start)
		http.Error(w, "node reverse session offline", http.StatusServiceUnavailable)
		return
	}

	connID := randomHex(16)
	pd := &pendingDial{
		nodeID:    nodeID,
		ch:        make(chan net.Conn, 1),
		createdAt: time.Now(),
	}
	s.mu.Lock()
	s.pending[connID] = pd
	s.mu.Unlock()

	cleanupPending := func() {
		s.mu.Lock()
		if cur, ok := s.pending[connID]; ok && cur == pd {
			delete(s.pending, connID)
		}
		s.mu.Unlock()
	}

	// Send DIAL <conn_id>\n to the Mac control session.
	select {
	case sess.sendCh <- "DIAL " + connID + "\n":
	case <-sess.done:
		cleanupPending()
		s.recordDial("offline", start)
		http.Error(w, "node reverse session closed", http.StatusServiceUnavailable)
		return
	case <-r.Context().Done():
		cleanupPending()
		s.recordDial("timeout", start)
		return
	}

	// Wait for Mac's outbound pickup connection.
	timer := time.NewTimer(s.dialTimeout)
	defer timer.Stop()

	var nodeConn net.Conn
	select {
	case nodeConn = <-pd.ch:
	case <-sess.done:
		cleanupPending()
		s.recordDial("offline", start)
		http.Error(w, "node reverse session dropped during dial", http.StatusServiceUnavailable)
		return
	case <-timer.C:
		cleanupPending()
		s.recordDial("timeout", start)
		http.Error(w, "timed out waiting for node reverse pickup", http.StatusGatewayTimeout)
		return
	case <-r.Context().Done():
		cleanupPending()
		s.recordDial("timeout", start)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = nodeConn.Close()
		s.recordDial("rejected", start)
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	gwConn, gwBRW, err := hijacker.Hijack()
	if err != nil {
		_ = nodeConn.Close()
		s.recordDial("rejected", start)
		return
	}

	// Clear setup deadline before writing 200 Connection Established (no body/hop-by-hop headers).
	_ = gwConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err = io.WriteString(gwBRW, "HTTP/1.1 200 Connection Established\r\n\r\n")
	if err == nil {
		err = gwBRW.Flush()
	}
	if err != nil {
		_ = gwConn.Close()
		_ = nodeConn.Close()
		s.recordDial("rejected", start)
		return
	}
	_ = gwConn.SetDeadline(time.Time{})
	_ = nodeConn.SetDeadline(time.Time{})

	s.recordDial("ok", start)
	s.activeTunnels.Add(1)
	defer s.activeTunnels.Add(-1)

	wrappedGW := wrapBufferedConn(gwConn, gwBRW.Reader)
	s.spliceBidirectional(wrappedGW, nodeConn)
}

func (s *Server) recordDial(status string, start time.Time) {
	s.dialsTotal.Inc(status)
	s.dialDuration.Observe(time.Since(start).Seconds(), status)
}

func (s *Server) spliceBidirectional(gwConn, nodeConn net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	// Gateway -> Mac (tx)
	go func() {
		defer wg.Done()
		n, _ := io.Copy(nodeConn, gwConn)
		if n > 0 {
			s.txBytes.Add(uint64(n))
		}
		closeWrite(nodeConn)
	}()

	// Mac -> Gateway (rx)
	go func() {
		defer wg.Done()
		n, _ := io.Copy(gwConn, nodeConn)
		if n > 0 {
			s.rxBytes.Add(uint64(n))
		}
		closeWrite(gwConn)
	}()

	wg.Wait()
	_ = gwConn.Close()
	_ = nodeConn.Close()
}

func (s *Server) reapExpiredPending() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case now := <-ticker.C:
			s.mu.Lock()
			for id, pd := range s.pending {
				if now.Sub(pd.createdAt) > defaultPendingTTL {
					delete(s.pending, id)
				}
			}
			s.mu.Unlock()
		}
	}
}

// ---------------------------------------------------------------------------
// Gateway Client Helper: DialViaRelayConnect
// ---------------------------------------------------------------------------

// DialViaRelayConnect opens a raw TCP tunnel to nodeID through a nai-relay instance using
// HTTP CONNECT <nodeID>:0. The returned net.Conn has all setup deadlines cleared and preserves
// any buffered post-200 bytes via prefixConn, making it directly usable by http.Transport.DialContext
// and raw HTTP CONNECT handlers.
func DialViaRelayConnect(ctx context.Context, relayAddr, nodeID, apiKey string) (net.Conn, error) {
	relayHost := normalizeRelayAddr(relayAddr)
	if relayHost == "" || strings.TrimSpace(nodeID) == "" {
		return nil, errors.New("relay address and node_id are required")
	}

	dialer := &net.Dialer{
		Timeout:   defaultConnectSetupTimout,
		KeepAlive: 30 * time.Second,
	}
	conn, err := dialer.DialContext(ctx, "tcp", relayHost)
	if err != nil {
		return nil, fmt.Errorf("dial nai-relay %s: %w", relayHost, err)
	}

	// Bound only the CONNECT handshake with deadline, then clear once tunnel is established.
	deadline := time.Now().Add(defaultConnectSetupTimout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	target := net.JoinHostPort(nodeID, "0")
	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if strings.TrimSpace(apiKey) != "" {
		fmt.Fprintf(&reqBuf, "%s: %s\r\n", HeaderAPIKey, strings.TrimSpace(apiKey))
	}
	reqBuf.WriteString("\r\n")

	if _, err := conn.Write(reqBuf.Bytes()); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("write CONNECT to nai-relay: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read CONNECT response from nai-relay: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		_ = resp.Body.Close()
		_ = conn.Close()
		return nil, fmt.Errorf("nai-relay CONNECT %s rejected (%d): %s", nodeID, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	// Lift handshake deadline; leave resp.Body untouched so buffered bytes remain in br.
	_ = conn.SetDeadline(time.Time{})
	return wrapBufferedConn(conn, br), nil
}

func normalizeRelayAddr(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimPrefix(s, "https://")
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	if s == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(s); err != nil {
		return net.JoinHostPort(s, "80")
	}
	return s
}

// ---------------------------------------------------------------------------
// Connection Helpers: Buffered Prefix & Half-Close
// ---------------------------------------------------------------------------

type prefixConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func (c *prefixConn) CloseWrite() error {
	return closeWrite(c.Conn)
}

func wrapBufferedConn(conn net.Conn, br *bufio.Reader) net.Conn {
	if br == nil || br.Buffered() == 0 {
		return conn
	}
	buffered, err := br.Peek(br.Buffered())
	if err != nil || len(buffered) == 0 {
		return conn
	}
	cp := append([]byte(nil), buffered...)
	return &prefixConn{
		Conn: conn,
		r:    io.MultiReader(bytes.NewReader(cp), conn),
	}
}

type writeCloser interface {
	CloseWrite() error
}

func closeWrite(c net.Conn) error {
	if c == nil {
		return nil
	}
	if wc, ok := c.(writeCloser); ok {
		return wc.CloseWrite()
	}
	return c.Close()
}

func validToken(r *http.Request, expected string) bool {
	if expected == "" {
		return true
	}
	if key := strings.TrimSpace(r.Header.Get(HeaderAPIKey)); key != "" {
		if subtle.ConstantTimeCompare([]byte(expected), []byte(key)) == 1 {
			return true
		}
	}
	fields := strings.Fields(r.Header.Get("Authorization"))
	if len(fields) == 2 && strings.EqualFold(fields[0], "Bearer") {
		if subtle.ConstantTimeCompare([]byte(expected), []byte(fields[1])) == 1 {
			return true
		}
	}
	return false
}

func randomHex(nBytes int) string {
	buf := make([]byte, nBytes)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}
