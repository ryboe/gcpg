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
	bodyText := readSmallBody(resp.Body)
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return fmt.Errorf("relay rejected authentication (HTTP 401): verify OIDC id_token, customAudiences, and run `gcpg status` / `gcpg relay create` (%s)", bodyText)
	case http.StatusForbidden:
		if strings.Contains(bodyText, "GCPG_ALLOWED_TARGETS") || strings.Contains(bodyText, "SSRF") {
			return fmt.Errorf("relay blocked target %s:%s (HTTP 403): %s — run `gcpg relay create` to reconcile GCPG_ALLOWED_TARGETS", host, port, bodyText)
		}
		return fmt.Errorf("relay denied access (HTTP 403): ensure caller holds roles/run.invoker on the relay service (%s)", bodyText)
	case http.StatusBadRequest:
		return fmt.Errorf("relay rejected target %s:%s (HTTP 400): %s", host, port, bodyText)
	case http.StatusBadGateway:
		return fmt.Errorf("relay could not reach database %s:%s (HTTP 502): check database health, PSC forwarding rule, and VPC egress firewall rules (%s)", host, port, bodyText)
	default:
		return fmt.Errorf("relay upgrade failed with HTTP %d: %s", resp.StatusCode, bodyText)
	}
}

func readSmallBody(r io.Reader) string {
	if r == nil {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(r, 512))
	return shellquote.Sanitize(strings.TrimSpace(string(b)))
}

type keepaliveConn struct {
	net.Conn
	ws        *websocket.Conn
	cancel    context.CancelFunc
	done      chan struct{}
	closeOnce sync.Once
}

func newKeepaliveConn(conn net.Conn, ws *websocket.Conn, connCtx context.Context, cancel context.CancelFunc, interval, pongTimeout time.Duration) *keepaliveConn {
	kc := &keepaliveConn{
		Conn:   conn,
		ws:     ws,
		cancel: cancel,
		done:   make(chan struct{}),
	}
	go kc.pingLoop(connCtx, interval, pongTimeout)
	return kc
}

func (k *keepaliveConn) pingLoop(connCtx context.Context, interval, pongTimeout time.Duration) {
	defer close(k.done)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-connCtx.Done():
			return
		case <-ticker.C:
			pingCtx, cancelPing := context.WithTimeout(connCtx, pongTimeout)
			err := k.ws.Ping(pingCtx)
			cancelPing()
			if err != nil {
				k.forceClose()
				return
			}
		}
	}
}

func (k *keepaliveConn) forceClose() {
	k.closeOnce.Do(func() {
		k.cancel()
		_ = k.ws.CloseNow()
		_ = k.Conn.Close()
	})
}

// Close tears down the WebSocket connection and waits for the keepalive
// goroutine to exit cleanly.
func (k *keepaliveConn) Close() error {
	var err error
	k.closeOnce.Do(func() {
		k.cancel()
		err = k.Conn.Close()
		_ = k.ws.CloseNow()
	})
	<-k.done
	return err
}
