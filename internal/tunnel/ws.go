package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/ryboe/gcpg/internal/auth"
	"github.com/ryboe/gcpg/internal/relayserver"
	"github.com/ryboe/gcpg/internal/shellquote"
)

const (
	DefaultWSDialTimeout  = 30 * time.Second
	DefaultWSPingInterval = 30 * time.Second
	DefaultWSPongTimeout  = 10 * time.Second
	wsClientReadLimit     = 1 << 20 // 1 MiB bounded frame size.
)

// RelayDialerConfig configures the Cloud Run WebSocket tunnel dialer.
type RelayDialerConfig struct {
	ServiceURI      string
	CustomAudiences []string
	Creds           *auth.Credentials
	HTTPClient      *http.Client
	DialTimeout     time.Duration
	PingInterval    time.Duration
	PongTimeout     time.Duration
	// PSCDNSRewrite maps canonical lowercased PSC DNS names (without trailing dot)
	// directly to a discovered consumer forwarding-rule endpoint IP so manual PSC
	// setups without Private DNS never hit NXDOMAIN in cmd/gcpg-relay.
	PSCDNSRewrite map[string]string
}

// RelayDialer opens IAM-authenticated WebSocket net.Conn tunnels to cmd/gcpg-relay.
type RelayDialer struct {
	serviceURI      string
	wsBaseURL       string
	customAudiences []string
	creds           *auth.Credentials
	httpClient      *http.Client
	dialTimeout     time.Duration
	pingInterval    time.Duration
	pongTimeout     time.Duration
	pscRewrite      map[string]string
}

// NewRelayDialer validates ServiceURI and builds a RelayDialer.
func NewRelayDialer(cfg RelayDialerConfig) (*RelayDialer, error) {
	parsed, err := auth.ValidateRelayURI(cfg.ServiceURI)
	if err != nil {
		return nil, err
	}
	if cfg.Creds == nil {
		return nil, errors.New("relay dialer requires non-nil Credentials")
	}

	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = DefaultWSDialTimeout
	}
	pingInterval := cfg.PingInterval
	if pingInterval <= 0 {
		pingInterval = DefaultWSPingInterval
	}
	pongTimeout := cfg.PongTimeout
	if pongTimeout <= 0 {
		pongTimeout = DefaultWSPongTimeout
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = auth.NewSecureHTTPClient(0, nil)
	} else {
		// Always clone and enforce fail-closed CheckRedirect on Bearer upgrades.
		copied := *httpClient
		copied.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
			return auth.ErrRedirectBlocked
		}
		httpClient = &copied
	}

	wsURL := *parsed
	wsURL.Scheme = "wss"
	wsURL.Path = strings.TrimRight(wsURL.Path, "/") + "/tunnel"

	rewrite := make(map[string]string, len(cfg.PSCDNSRewrite))
	for k, v := range cfg.PSCDNSRewrite {
		if canon, err := relayserver.CanonicalizeHost(k); err == nil && v != "" {
			rewrite[canon] = v
		}
	}

	return &RelayDialer{
		serviceURI:      cfg.ServiceURI,
		wsBaseURL:       wsURL.String(),
		customAudiences: cfg.CustomAudiences,
		creds:           cfg.Creds,
		httpClient:      httpClient,
		dialTimeout:     dialTimeout,
		pingInterval:    pingInterval,
		pongTimeout:     pongTimeout,
		pscRewrite:      rewrite,
	}, nil
}

// Dial matches the signature of cloudsqlconn.WithDialFunc / alloydbconn.WithDialFunc.
func (d *RelayDialer) Dial(ctx context.Context, _, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("split connector target address %q: %w", addr, err)
	}
	host = d.rewriteHost(host)

	idToken, err := d.creds.RelayIDToken(ctx, d.serviceURI, d.customAudiences)
	if err != nil {
		return nil, fmt.Errorf("obtain OIDC id_token for relay: %w", err)
	}

	targetURL := buildTunnelURL(d.wsBaseURL, host, port)
	dialCtx, cancelDial := context.WithTimeout(ctx, d.dialTimeout)
	defer cancelDial()

	ws, resp, err := websocket.Dial(dialCtx, targetURL, &websocket.DialOptions{
		HTTPClient: d.httpClient,
		HTTPHeader: http.Header{
			"Authorization": {"Bearer " + idToken},
		},
	})
	if err != nil {
		return nil, classifyUpgradeError(resp, host, port, err)
	}
	// Tie WebSocket stream lifetime to an explicit connection context (not dialCtx!)
	// so tunnels live up to Cloud Run's 3600s request timeout.
	connCtx, cancelConn := context.WithCancel(context.Background())
	wsConn := websocket.NetConn(connCtx, ws, websocket.MessageBinary)
	// Enforce the 1 MiB message limit AFTER websocket.NetConn, because NetConn
	// resets the read limit to -1 internally.
	ws.SetReadLimit(wsClientReadLimit)

	kc := newKeepaliveConn(wsConn, ws, connCtx, cancelConn, d.pingInterval, d.pongTimeout)
	return kc, nil
}

func (d *RelayDialer) rewriteHost(host string) string {
	canon, err := relayserver.CanonicalizeHost(host)
	if err != nil {
		return host
	}
	if rewritten, ok := d.pscRewrite[canon]; ok {
		return rewritten
	}
	return canon
}

func buildTunnelURL(wsBaseURL, host, port string) string {
	q := url.Values{
		"host": {host},
		"port": {port},
	}
	return wsBaseURL + "?" + q.Encode()
}

func classifyUpgradeError(resp *http.Response, host, port string, dialErr error) error {
	if resp == nil {
		return fmt.Errorf("dial Cloud Run relay for %s:%s: %w", host, port, dialErr)
	}
	if resp.Body != nil {
		defer resp.Body.Close() //nolint:errcheck // already returning upgrade error; close is transport cleanup
	}
	bodyText := summarizeUpgradeBody(resp)
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return formatClassifiedUpgradeErr("relay rejected authentication (HTTP 401): verify OIDC id_token, customAudiences, and run `gcpg status` / `gcpg relay create`", bodyText, dialErr)
	case http.StatusForbidden:
		if strings.Contains(bodyText, "GCPG_ALLOWED_TARGETS") || strings.Contains(bodyText, "SSRF") {
			return fmt.Errorf("relay blocked target %s:%s (HTTP 403): %s — run `gcpg relay create` to reconcile GCPG_ALLOWED_TARGETS", host, port, bodyText)
		}
		return formatClassifiedUpgradeErr("relay denied access (HTTP 403): ensure caller holds roles/run.invoker on the relay service", bodyText, dialErr)
	case http.StatusBadRequest:
		return formatClassifiedUpgradeErr(fmt.Sprintf("relay rejected target %s:%s (HTTP 400)", host, port), bodyText, dialErr)
	case http.StatusBadGateway:
		return formatClassifiedUpgradeErr(fmt.Sprintf("relay could not reach database %s:%s (HTTP 502): check database health, PSC forwarding rule, and VPC egress firewall rules", host, port), bodyText, dialErr)
	default:
		if resp.StatusCode < 400 || bodyText == "" {
			if bodyText != "" && dialErr != nil {
				return fmt.Errorf("relay upgrade failed with HTTP %d (%s): %w", resp.StatusCode, bodyText, dialErr)
			}
			if dialErr != nil {
				return fmt.Errorf("relay upgrade failed with HTTP %d: %w", resp.StatusCode, dialErr)
			}
		}
		return fmt.Errorf("relay upgrade failed with HTTP %d: %s", resp.StatusCode, bodyText)
	}
}

func formatClassifiedUpgradeErr(prefix, bodyText string, dialErr error) error {
	if bodyText != "" {
		return fmt.Errorf("%s (%s)", prefix, bodyText)
	}
	if dialErr != nil {
		return fmt.Errorf("%s: %w", prefix, dialErr)
	}
	return errors.New(prefix)
}

func summarizeUpgradeBody(resp *http.Response) string {
	if resp == nil || resp.Body == nil {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	trimmed := strings.TrimSpace(string(b))
	if trimmed == "" {
		return ""
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	lower := strings.ToLower(trimmed)
	if strings.Contains(ct, "text/html") || strings.HasPrefix(lower, "<!doctype") || strings.HasPrefix(lower, "<html") {
		if title := extractHTMLTitle(trimmed); title != "" {
			return title
		}
		return "HTML error response"
	}
	if len(trimmed) > 512 {
		trimmed = trimmed[:512]
	}
	return shellquote.Sanitize(trimmed)
}

func extractHTMLTitle(html string) string {
	lower := strings.ToLower(html)
	start := strings.Index(lower, "<title")
	if start < 0 {
		return ""
	}
	gt := strings.IndexByte(lower[start:], '>')
	if gt < 0 {
		return ""
	}
	contentStart := start + gt + 1
	end := strings.Index(lower[contentStart:], "</title>")
	if end < 0 {
		return ""
	}
	return shellquote.Sanitize(strings.TrimSpace(html[contentStart : contentStart+end]))
}

type keepaliveConn struct {
	net.Conn
	ws           *websocket.Conn
	cancel       context.CancelFunc
	done         chan struct{}
	closeOnce    sync.Once
	startedAt    time.Time
	lastActivity atomic.Int64 // monotonic nanoseconds elapsed since startedAt
	inRead       atomic.Int32
	inWrite      atomic.Int32
	pingErr      atomic.Pointer[error]
}

func newKeepaliveConn(conn net.Conn, ws *websocket.Conn, connCtx context.Context, cancel context.CancelFunc, interval, pongTimeout time.Duration) *keepaliveConn {
	kc := &keepaliveConn{
		Conn:      conn,
		ws:        ws,
		cancel:    cancel,
		done:      make(chan struct{}),
		startedAt: time.Now(),
	}
	go kc.pingLoop(connCtx, interval, pongTimeout)
	return kc
}

func (k *keepaliveConn) Read(p []byte) (int, error) {
	k.inRead.Add(1)
	defer k.inRead.Add(-1)
	n, err := k.Conn.Read(p)
	if n > 0 {
		k.markActivity()
	}
	if err != nil {
		if pErr := k.pingErr.Load(); pErr != nil {
			return n, *pErr
		}
	}
	return n, err
}

func (k *keepaliveConn) Write(p []byte) (int, error) {
	k.inWrite.Add(1)
	defer k.inWrite.Add(-1)
	n, err := k.Conn.Write(p)
	if n > 0 {
		k.markActivity()
	}
	if err != nil {
		if pErr := k.pingErr.Load(); pErr != nil {
			return n, *pErr
		}
	}
	return n, err
}

func (k *keepaliveConn) markActivity() {
	elapsed := time.Since(k.startedAt)
	if elapsed < 0 {
		elapsed = 0
	}
	k.lastActivity.Store(int64(elapsed))
}

func (k *keepaliveConn) idleDuration() time.Duration {
	idle := time.Since(k.startedAt) - time.Duration(k.lastActivity.Load())
	if idle < 0 {
		return 0
	}
	return idle
}

// canPingNow reports whether a WebSocket Ping can safely observe a Pong.
// coder/websocket's Conn.Ping requires a concurrent Read to pump control frames;
// pinging while no Read is active (e.g. psql pager / slow pg_dump backpressure)
// or while a Write is stalled on DB backpressure would falsely kill healthy sessions.
func (k *keepaliveConn) canPingNow() bool {
	return k.inRead.Load() > 0 && k.inWrite.Load() == 0
}

func (k *keepaliveConn) pingLoop(connCtx context.Context, interval, pongTimeout time.Duration) {
	defer close(k.done)
	timer := time.NewTimer(interval)
	defer timer.Stop()

	for {
		select {
		case <-connCtx.Done():
			return
		case <-timer.C:
			if remaining := interval - k.idleDuration(); remaining > 0 {
				timer.Reset(remaining)
				continue
			}
			if !k.canPingNow() {
				timer.Reset(interval)
				continue
			}
			if err := k.sendPing(connCtx, pongTimeout); err != nil {
				if connCtx.Err() == nil {
					wrapped := formatKeepalivePingError(err)
					k.pingErr.Store(&wrapped)
				}
				k.forceClose()
				return
			}
			k.markActivity()
			timer.Reset(interval)
		}
	}
}

func (k *keepaliveConn) sendPing(connCtx context.Context, pongTimeout time.Duration) error {
	pingCtx, cancelPing := context.WithTimeout(connCtx, pongTimeout)
	defer cancelPing()
	return k.ws.Ping(pingCtx)
}

func formatKeepalivePingError(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.New("WebSocket keepalive ping timed out")
	}
	return fmt.Errorf("WebSocket keepalive ping failed: %w", err)
}

func (k *keepaliveConn) forceClose() {
	k.closeOnce.Do(func() {
		k.cancel()
		_ = k.ws.CloseNow()
		_ = k.Conn.Close()
	})
}

// Close tears down the WebSocket connection immediately via CloseNow (avoiding
// 10s synchronous close handshakes on dead links) and waits for the keepalive
// goroutine to exit cleanly.
func (k *keepaliveConn) Close() error {
	var err error
	k.closeOnce.Do(func() {
		k.cancel()
		err = k.ws.CloseNow()
		_ = k.Conn.Close()
	})
	<-k.done
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}
