package relayserver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

const (
	defaultDialTimeout = 10 * time.Second
	defaultKeepAlive   = 30 * time.Second
	drainGraceTimeout  = 2 * time.Second
	wsReadLimitBytes   = 1 << 20 // 1 MiB bounded frame size for 50-way 256Mi Cloud Run concurrency.
)

// Config configures the relay HTTP/WebSocket server.
type Config struct {
	AllowedTargetsRaw string
	DialTimeout       time.Duration
	KeepAlive         time.Duration
	// DialContext overrides upstream dialing for in-process tests only.
	// Production callers leave this nil so SafeDialContext is always used.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

type activeTunnel struct {
	ws       *websocket.Conn
	upstream net.Conn
	cancel   context.CancelFunc
}

// Server serves /healthz and /tunnel for Cloud Run DB relaying.
type Server struct {
	allowed     map[string]struct{}
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	dialTimeout time.Duration
	mux         *http.ServeMux

	mu       sync.Mutex
	closing  bool
	tunnels  map[*activeTunnel]struct{}
	tunnelWG sync.WaitGroup
}

// New constructs a relay Server. If AllowedTargetsRaw is empty or contains no
// valid targets, the server starts in fail-closed mode and rejects all /tunnel
// requests with 500 Internal Server Error.
func New(cfg Config) (*Server, error) {
	allowed, err := ParseAllowedTargets(cfg.AllowedTargetsRaw)
	if err != nil {
		return nil, err
	}
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	keepAlive := cfg.KeepAlive
	if keepAlive <= 0 {
		keepAlive = defaultKeepAlive
	}
	dialFn := cfg.DialContext
	if dialFn == nil {
		dialFn = newSafeDialer(dialTimeout, keepAlive).DialContext
	}

	s := &Server{
		allowed:     allowed,
		dialContext: dialFn,
		dialTimeout: dialTimeout,
		mux:         http.NewServeMux(),
		tunnels:     make(map[*activeTunnel]struct{}),
	}
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /tunnel", s.handleTunnel)
	return s, nil
}

// ParseAllowedTargets parses and canonicalizes a comma-separated list of
// <host>:<port> endpoints (supporting IPv4, [IPv6]:port, and DNS names).
func ParseAllowedTargets(raw string) (map[string]struct{}, error) {
	result := make(map[string]struct{})
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return result, nil
	}
	for entry := range strings.SplitSeq(trimmed, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		canon, err := canonicalizeTargetEntry(entry)
		if err != nil {
			return nil, fmt.Errorf("invalid GCPG_ALLOWED_TARGETS entry %q: %w", entry, err)
		}
		result[canon] = struct{}{}
	}
	return result, nil
}

func canonicalizeTargetEntry(entry string) (string, error) {
	host, port, err := net.SplitHostPort(entry)
	if err != nil {
		return "", err
	}
	if err := ValidatePort(port); err != nil {
		return "", err
	}
	canonHost, err := CanonicalizeHost(host)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(canonHost, port), nil
}

func newSafeDialer(timeout, keepAlive time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: keepAlive,
		Control:   dialControl,
	}
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

// NewHTTPServer builds an *http.Server with bounded header timeouts and no
// WriteTimeout/IdleTimeout interference on hijacked WebSocket streams.
func NewHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
}

// Shutdown rejects new tunnels, concurrently sends StatusGoingAway to active
// WebSocket tunnels, closes upstream DB sockets, and waits for bridge
// goroutines to exit until ctx expires (force-closing unresponsive peers via
// CloseNow on deadline).
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.closing = true
	active := slices.Collect(maps.Keys(s.tunnels))
	s.mu.Unlock()

	for _, t := range active {
		go func(tun *activeTunnel) {
			_ = tun.ws.Close(websocket.StatusGoingAway, "relay shutting down")
			_ = tun.upstream.Close()
		}(t)
	}

	done := make(chan struct{})
	go func() {
		s.tunnelWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		for _, t := range active {
			_ = t.ws.CloseNow()
			_ = t.upstream.Close()
			t.cancel()
		}
		<-done
		return ctx.Err()
	}
}

func (s *Server) isClosing() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closing
}

func (s *Server) registerTunnel(t *activeTunnel) bool {
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return false
	}
	s.tunnels[t] = struct{}{}
	s.tunnelWG.Add(1)
	s.mu.Unlock()
	return true
}

func (s *Server) unregisterTunnel(t *activeTunnel) {
	s.mu.Lock()
	delete(s.tunnels, t)
	s.mu.Unlock()
	s.tunnelWG.Done()
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "ok\n")
}

func (s *Server) handleTunnel(w http.ResponseWriter, r *http.Request) {
	if len(s.allowed) == 0 {
		http.Error(w, "relay misconfigured: GCPG_ALLOWED_TARGETS is empty", http.StatusInternalServerError)
		return
	}
	if s.isClosing() {
		http.Error(w, "relay shutting down", http.StatusServiceUnavailable)
		return
	}
	target, err := parseTunnelTarget(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !s.isAllowedTarget(target) {
		http.Error(w, "target is not in GCPG_ALLOWED_TARGETS", http.StatusForbidden)
		return
	}
	if code, msg := validateWebSocketHandshake(r); code != 0 {
		http.Error(w, msg, code)
		return
	}

	upstream, err := s.dialUpstream(r.Context(), target)
	if err != nil {
		writeDialError(w, err)
		return
	}

	// Strict default Origin verification prevents CSWSH (never InsecureSkipVerify).
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		_ = upstream.Close()
		return
	}

	tunnelCtx, cancelTunnel := context.WithCancel(r.Context())
	defer cancelTunnel()

	tunnel := &activeTunnel{ws: ws, upstream: upstream, cancel: cancelTunnel}
	if !s.registerTunnel(tunnel) {
		_ = ws.Close(websocket.StatusGoingAway, "relay shutting down")
		_ = upstream.Close()
		return
	}
	defer s.unregisterTunnel(tunnel)

	wsConn := websocket.NetConn(tunnelCtx, ws, websocket.MessageBinary)
	// Enforce the 1 MiB message limit AFTER websocket.NetConn, because NetConn
	// resets the read limit to -1 internally.
	ws.SetReadLimit(wsReadLimitBytes)

	bridgeRelayConns(wsConn, upstream)
}

func validateWebSocketHandshake(r *http.Request) (int, string) {
	if !headerContainsToken(r.Header, "Connection", "upgrade") ||
		!headerContainsToken(r.Header, "Upgrade", "websocket") ||
		r.Header.Get("Sec-WebSocket-Version") != "13" ||
		strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key")) == "" {
		return http.StatusUpgradeRequired, "WebSocket upgrade required"
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			return http.StatusForbidden, "cross-origin WebSocket request denied"
		}
	}
	return 0, ""
}

func headerContainsToken(h http.Header, key, want string) bool {
	for _, v := range h.Values(key) {
		for tok := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), want) {
				return true
			}
		}
	}
	return false
}

func parseTunnelTarget(r *http.Request) (string, error) {
	q := r.URL.Query()
	host, err := CanonicalizeHost(q.Get("host"))
	if err != nil {
		return "", fmt.Errorf("invalid host: %w", err)
	}
	port := q.Get("port")
	if err := ValidatePort(port); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, port), nil
}

func (s *Server) isAllowedTarget(target string) bool {
	_, ok := s.allowed[target]
	return ok
}

func (s *Server) dialUpstream(ctx context.Context, target string) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, s.dialTimeout)
	defer cancel()
	return s.dialContext(dialCtx, "tcp", target)
}

func writeDialError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrBlockedIP) {
		http.Error(w, "destination IP blocked by SSRF policy", http.StatusForbidden)
		return
	}
	http.Error(w, "upstream database unreachable", http.StatusBadGateway)
}

type closeWriter interface {
	CloseWrite() error
}

func bridgeRelayConns(wsConn, upstream net.Conn) {
	defer func() {
		_ = wsConn.Close()
		_ = upstream.Close()
	}()

	var wg sync.WaitGroup

	// upstream -> ws: if the DB closes or errors, tear down both sides immediately.
	wg.Go(func() {
		_, _ = io.Copy(wsConn, upstream)
		_ = wsConn.Close()
		_ = upstream.Close()
	})

	// ws -> upstream: on error tear down both immediately; on clean EOF propagate
	// CloseWrite and allow a brief drain grace for final DB packets to flush.
	wg.Go(func() {
		_, err := io.Copy(upstream, wsConn)
		if err != nil {
			_ = wsConn.Close()
			_ = upstream.Close()
			return
		}
		if cw, ok := upstream.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
		_ = upstream.SetReadDeadline(time.Now().Add(drainGraceTimeout))
	})

	wg.Wait()
}
