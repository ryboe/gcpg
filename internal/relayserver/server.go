package relayserver

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

const (
	defaultDialTimeout = 10 * time.Second
	defaultKeepAlive   = 30 * time.Second
	wsReadLimitBytes   = 1 << 20 // 1 MiB bounded frame size for 50-way 256Mi Cloud Run concurrency.
)

// Config configures the relay HTTP/WebSocket server.
type Config struct {
	AllowedTargetsRaw string
	DialTimeout       time.Duration
	KeepAlive         time.Duration
	// Logger receives structured operational logs (defaults to Cloud Logging
	// JSON on os.Stderr when nil).
	Logger *slog.Logger
	// DialContext overrides upstream dialing for in-process tests only.
	// Production callers leave this nil so SafeDialContext is always used.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

// NewCloudLoggingLogger creates a structured JSON slog.Logger whose keys
// (severity, message, time) map natively to Google Cloud Logging on Cloud Run.
func NewCloudLoggingLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{
		ReplaceAttr: replaceCloudLoggingAttr,
	}))
}

func replaceCloudLoggingAttr(_ []string, a slog.Attr) slog.Attr {
	switch a.Key {
	case slog.MessageKey:
		a.Key = "message"
	case slog.LevelKey:
		a.Key = "severity"
		if lvl, ok := a.Value.Any().(slog.Level); ok && lvl == slog.LevelWarn {
			a.Value = slog.StringValue("WARNING")
		}
	}
	return a
}

type activeTunnel struct {
	ws       *websocket.Conn
	rawConn  net.Conn
	upstream net.Conn
	cancel   context.CancelFunc
}

type hijackCapturingWriter struct {
	http.ResponseWriter
	hj   http.Hijacker
	conn net.Conn
}

func (w *hijackCapturingWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *hijackCapturingWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, brw, err := w.hj.Hijack()
	if err == nil {
		w.conn = conn
	}
	return conn, brw, err
}

func findHijacker(w http.ResponseWriter) (http.Hijacker, bool) {
	for w != nil {
		if hj, ok := w.(http.Hijacker); ok {
			return hj, true
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return nil, false
		}
		w = u.Unwrap()
	}
	return nil, false
}

// acceptWebSocket upgrades r to a WebSocket connection using strict default
// Origin verification (never InsecureSkipVerify) while capturing the hijacked
// underlying net.Conn so forced shutdown can unblock stalled close handshakes.
func acceptWebSocket(w http.ResponseWriter, r *http.Request) (*websocket.Conn, net.Conn, error) {
	hj, ok := findHijacker(w)
	if !ok {
		ws, err := websocket.Accept(w, r, nil)
		return ws, nil, err
	}
	capture := &hijackCapturingWriter{ResponseWriter: w, hj: hj}
	ws, err := websocket.Accept(capture, r, nil)
	if err != nil {
		return nil, nil, err
	}
	return ws, capture.conn, nil
}

// Server serves /healthz and /tunnel for Cloud Run DB relaying.
type Server struct {
	allowed     map[string]struct{}
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	dialTimeout time.Duration
	logger      *slog.Logger
	mux         *http.ServeMux
	dialBaseCtx context.Context
	dialCancel  context.CancelFunc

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
		dialFn = newSafeDialer(dialTimeout, keepAlive, extractAllowedIPsByPort(allowed)).DialContext
	}

	logger := cfg.Logger
	if logger == nil {
		logger = NewCloudLoggingLogger(os.Stderr)
	}

	dialBaseCtx, dialCancel := context.WithCancel(context.Background())

	s := &Server{
		allowed:     allowed,
		dialContext: dialFn,
		dialTimeout: dialTimeout,
		logger:      logger,
		mux:         http.NewServeMux(),
		dialBaseCtx: dialBaseCtx,
		dialCancel:  dialCancel,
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

func extractAllowedIPsByPort(allowed map[string]struct{}) map[uint16]map[netip.Addr]struct{} {
	byPort := make(map[uint16]map[netip.Addr]struct{})
	for target := range allowed {
		ap, err := netip.ParseAddrPort(target)
		if err != nil || !ap.IsValid() {
			continue
		}
		if byPort[ap.Port()] == nil {
			byPort[ap.Port()] = make(map[netip.Addr]struct{})
		}
		byPort[ap.Port()][ap.Addr()] = struct{}{}
	}
	return byPort
}

func newSafeDialer(timeout, keepAlive time.Duration, allowedByPort map[uint16]map[netip.Addr]struct{}) *net.Dialer {
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: keepAlive,
		Control:   newDialControl(allowedByPort),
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

	// Immediately abort any in-flight upstream dials so HTTP shutdown is never starved.
	s.dialCancel()

	var closeWG sync.WaitGroup
	for _, t := range active {
		closeWG.Go(func() {
			_ = t.ws.Close(websocket.StatusGoingAway, "relay shutting down")
			_ = t.upstream.Close()
		})
	}

	done := make(chan struct{})
	go func() {
		s.tunnelWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		closeWG.Wait()
		return nil
	case <-ctx.Done():
		forceCloseTunnels(active)
		<-done
		closeWG.Wait()
		return ctx.Err()
	}
}

func forceCloseTunnels(active []*activeTunnel) {
	// Cancel tunnel contexts, close upstream DB sockets, and close hijacked
	// client TCP sockets first across all tunnels so blocked wsConn.Read,
	// io.Copy, and coder/websocket's 5s waitCloseHandshake() unblock immediately.
	for _, t := range active {
		t.cancel()
		_ = t.upstream.Close()
		if t.rawConn != nil {
			_ = t.rawConn.Close()
		}
	}
	var wg sync.WaitGroup
	for _, t := range active {
		wg.Go(func() {
			_ = t.ws.CloseNow()
		})
	}
	wg.Wait()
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
		s.logger.Error("relay misconfigured: GCPG_ALLOWED_TARGETS is empty",
			slog.Int("status", http.StatusInternalServerError),
		)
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
		s.logger.Warn("tunnel target rejected by allowlist",
			slog.String("target", target),
			slog.Int("status", http.StatusForbidden),
		)
		http.Error(w, "target is not in GCPG_ALLOWED_TARGETS", http.StatusForbidden)
		return
	}
	if code, msg := validateWebSocketHandshake(r); code != 0 {
		http.Error(w, msg, code)
		return
	}

	upstream, err := s.dialUpstream(r.Context(), target)
	if err != nil {
		s.writeDialError(w, target, err)
		return
	}

	ws, rawConn, err := acceptWebSocket(w, r)
	if err != nil {
		s.logger.Warn("websocket upgrade failed",
			slog.String("target", target),
			slog.String("error", err.Error()),
		)
		_ = upstream.Close()
		return
	}

	// Detach established tunnel lifetime from r.Context() so canceling HTTP
	// BaseContext on SIGTERM aborts in-flight dials without interrupting
	// Server.Shutdown's graceful StatusGoingAway close handshake.
	tunnelCtx, cancelTunnel := context.WithCancel(context.Background())
	defer cancelTunnel()

	tunnel := &activeTunnel{ws: ws, rawConn: rawConn, upstream: upstream, cancel: cancelTunnel}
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

	bridgeRelayConns(ws, wsConn, upstream)
}

func validateWebSocketHandshake(r *http.Request) (int, string) {
	if !headerContainsToken(r.Header, "Connection", "upgrade") ||
		!headerContainsToken(r.Header, "Upgrade", "websocket") ||
		r.Header.Get("Sec-WebSocket-Version") != "13" ||
		strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key")) == "" {
		return http.StatusUpgradeRequired, "WebSocket upgrade required"
	}
	// gcpg CLI never sends an Origin header; browsers always attach Origin on
	// WebSocket upgrades, so rejecting any Origin header prevents CSWSH outright.
	if len(r.Header.Values("Origin")) > 0 {
		return http.StatusForbidden, "browser Origin header not permitted"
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
	stop := context.AfterFunc(s.dialBaseCtx, cancel)
	defer stop()
	return s.dialContext(dialCtx, "tcp", target)
}

func (s *Server) writeDialError(w http.ResponseWriter, target string, err error) {
	if errors.Is(err, ErrBlockedIP) {
		s.logger.Warn("upstream dial blocked by SSRF policy",
			slog.String("target", target),
			slog.Int("status", http.StatusForbidden),
			slog.String("error", err.Error()),
		)
		http.Error(w, "destination IP blocked by SSRF policy", http.StatusForbidden)
		return
	}
	s.logger.Error("upstream database dial failed",
		slog.String("target", target),
		slog.Int("status", http.StatusBadGateway),
		slog.String("error", err.Error()),
	)
	http.Error(w, "upstream database unreachable", http.StatusBadGateway)
}

type closeWriter interface {
	CloseWrite() error
}

type readErrTracker struct {
	r   io.Reader
	err error
}

func (t *readErrTracker) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && t.err == nil {
		t.err = err
	}
	return n, err
}

const copyBufSize = 32 * 1024

var copyBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, copyBufSize)
		return &buf
	},
}

func copyWithPooledBuffer(dst io.Writer, src io.Reader) (int64, error) {
	bufPtr := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bufPtr)
	return io.CopyBuffer(dst, src, *bufPtr)
}

func bridgeRelayConns(ws *websocket.Conn, wsConn, upstream net.Conn) {
	defer func() {
		_ = ws.CloseNow()
		_ = wsConn.Close()
		_ = upstream.Close()
	}()

	var wg sync.WaitGroup
	var wsReadTooBig atomic.Bool

	// upstream -> ws: on clean DB EOF send StatusNormalClosure BEFORE calling
	// wsConn.Close() (which cancels readCtx and hard-closes the underlying socket).
	// On DB read errors tear down immediately via CloseNow unless ws -> upstream
	// is completing a StatusMessageTooBig close handshake; if wsConn.Write failed
	// (upSrc.err == nil), avoid racing CloseNow against an active WS close frame.
	wg.Go(func() {
		upSrc := &readErrTracker{r: upstream}
		_, err := copyWithPooledBuffer(wsConn, upSrc)
		if !wsReadTooBig.Load() {
			switch {
			case err == nil:
				_ = ws.Close(websocket.StatusNormalClosure, "")
				_ = wsConn.Close()
			case upSrc.err != nil:
				_ = ws.CloseNow()
				_ = wsConn.Close()
			}
		}
		_ = upstream.Close()
	})

	// ws -> upstream: a WebSocket EOF means the peer has already closed the
	// WebSocket (there is no RFC 6455 half-close), so propagate TCP FIN if
	// supported and tear down immediately instead of lingering on a closed WS.
	// On ErrMessageTooBig, complete the close handshake via ws.Close so unread
	// oversized frame bytes are drained instead of triggering TCP RST on Linux
	// (which would discard the StatusMessageTooBig 1009 close frame on the peer).
	wg.Go(func() {
		_, err := copyWithPooledBuffer(upstream, wsConn)
		if err == nil {
			if cw, ok := upstream.(closeWriter); ok {
				_ = cw.CloseWrite()
			}
		}
		if errors.Is(err, websocket.ErrMessageTooBig) {
			wsReadTooBig.Store(true)
			_ = upstream.Close()
			_ = ws.Close(websocket.StatusMessageTooBig, "message too big")
			_ = wsConn.Close()
			return
		}
		_ = upstream.Close()
		_ = ws.CloseNow()
		_ = wsConn.Close()
	})

	wg.Wait()
}
