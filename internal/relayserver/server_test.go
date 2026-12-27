package relayserver

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"pgregory.net/rapid"
)

func TestIsAllowedUpstreamAddrCases(t *testing.T) {
	t.Parallel()

	allowed := []string{
		"10.0.0.1",
		"10.79.244.2",
		"172.16.5.4",
		"192.168.1.50",
		"100.64.0.10",
		"100.127.255.254",
		"fd20::1",
		"fd20:ce::253",
		"fd20:0fff:ffff:ffff:ffff:ffff:ffff:ffff",
	}
	for _, s := range allowed {
		addr := netip.MustParseAddr(s)
		if !IsAllowedUpstreamAddr(addr) {
			t.Errorf("expected %s to be allowed", s)
		}
	}

	denied := []string{
		"127.0.0.1",
		"169.254.169.254",
		"169.254.0.1",
		"0.0.0.0",
		"8.8.8.8",
		"100.63.255.255",
		"100.128.0.1",
		"224.0.0.1",
		"::1",
		"::",
		"fd20:ce::254",
		"fd20:1000::1",
		"fd2f::1",
		"fe80::1",
		"fd30::1",
		"fd20::1%eth0",
		"::ffff:10.0.0.1",
		"2600:1900::1",
		"ff02::1",
	}
	for _, s := range denied {
		addr := netip.MustParseAddr(s)
		if IsAllowedUpstreamAddr(addr) {
			t.Errorf("expected %s to be DENIED", s)
		}
	}
}

func TestPropertySSRFAddrClassifier(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(rt *rapid.T) {
		isV6 := rapid.Bool().Draw(rt, "isV6")
		var addr netip.Addr
		if isV6 {
			b := rapid.SliceOfN(rapid.Byte(), 16, 16).Draw(rt, "v6")
			var arr [16]byte
			copy(arr[:], b)
			addr = netip.AddrFrom16(arr)
		} else {
			b := rapid.SliceOfN(rapid.Byte(), 4, 4).Draw(rt, "v4")
			var arr [4]byte
			copy(arr[:], b)
			addr = netip.AddrFrom4(arr)
		}

		if IsAllowedUpstreamAddr(addr) {
			if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() || addr.Is4In6() || addr.Zone() != "" {
				rt.Fatalf("forbidden addr %s was allowed", addr)
			}
			if addr == netip.MustParseAddr("169.254.169.254") || addr == netip.MustParseAddr("fd20:ce::254") {
				rt.Fatalf("metadata IP %s was allowed", addr)
			}
			if addr.Is4() && !addr.IsPrivate() && !prefixCGNAT.Contains(addr) {
				rt.Fatalf("non-private IPv4 %s was allowed", addr)
			}
			if addr.Is6() && !prefixGCPULA.Contains(addr) {
				rt.Fatalf("non-GCP-ULA IPv6 %s was allowed", addr)
			}
		}
	})
}

func TestRelayServerFailClosedSSRFAndCSWSH(t *testing.T) {
	t.Parallel()

	// 1. Empty GCPG_ALLOWED_TARGETS fails closed with 500.
	emptySrv, err := New(Config{AllowedTargetsRaw: ""})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	emptySrv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/tunnel?host=10.0.1.3&port=5433", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("empty allowlist expected 500, got %d", rec.Code)
	}

	// Healthz still works.
	rec = httptest.NewRecorder()
	emptySrv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz expected 200, got %d", rec.Code)
	}

	// 2. Real SafeDialer blocks loopback / metadata even if allowlisted!
	realSrv, err := New(Config{
		AllowedTargetsRaw: "127.0.0.1:5433,10.0.1.3:5433,[fd20::1]:5433,db.internal.goog.:3307",
		DialTimeout:       500 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Bad port -> 400.
	rec = httptest.NewRecorder()
	realSrv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/tunnel?host=10.0.1.3&port=5432", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("port 5432 expected 400, got %d", rec.Code)
	}

	// Malformed host -> 400.
	for _, badHost := range []string{"", "10.0.1.3/foo", "user@10.0.1.3", "fd20::1%eth0", "::ffff:10.0.1.3", "10.0.1.3:5433"} {
		rec = httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/tunnel", nil)
		q := req.URL.Query()
		q.Set("host", badHost)
		q.Set("port", "5433")
		req.URL.RawQuery = q.Encode()
		realSrv.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("host %q expected 400, got %d", badHost, rec.Code)
		}
	}

	// Unlisted VPC IP -> 403.
	rec = httptest.NewRecorder()
	realSrv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/tunnel?host=10.0.1.99&port=5433", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unlisted IP expected 403, got %d", rec.Code)
	}

	// Allowlisted loopback blocked in net.Dialer.Control -> 403!
	rec = httptest.NewRecorder()
	realSrv.ServeHTTP(rec, newWSUpgradeRequest("/tunnel?host=127.0.0.1&port=5433"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("loopback SSRF via Dialer.Control expected 403, got %d", rec.Code)
	}

	// Unreachable upstream -> 502.
	unreachSrv, err := New(Config{
		AllowedTargetsRaw: "10.0.1.3:5433",
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return nil, errors.New("connection refused")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	unreachSrv.ServeHTTP(rec, newWSUpgradeRequest("/tunnel?host=10.0.1.3&port=5433"))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("unreachable upstream expected 502, got %d", rec.Code)
	}

	// Plain HTTP GET (no WS upgrade) & cross-origin browser WS upgrade must be
	// rejected BEFORE dialing upstream (0 upstream dials).
	var dials atomic.Int32
	cswshSrv, err := New(Config{
		AllowedTargetsRaw: "10.0.1.3:5433",
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			dials.Add(1)
			c1, _ := net.Pipe()
			return c1, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(cswshSrv)
	defer ts.Close()

	plainResp, err := http.Get(ts.URL + "/tunnel?host=10.0.1.3&port=5433")
	if err != nil {
		t.Fatalf("plain HTTP GET failed: %v", err)
	}
	plainResp.Body.Close() //nolint:errcheck // test response cleanup
	if plainResp.StatusCode != http.StatusUpgradeRequired {
		t.Fatalf("expected 426 on non-WebSocket request, got %d", plainResp.StatusCode)
	}

	req := newWSUpgradeRequest(ts.URL + "/tunnel?host=10.0.1.3&port=5433")
	req.Header.Set("Origin", "https://evil-attacker.example")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("CSWSH request failed: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck // test response cleanup
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin WebSocket upgrade, got %d", resp.StatusCode)
	}

	// Even a same-host Origin header is rejected because gcpg never sends Origin.
	sameOriginReq := newWSUpgradeRequest(ts.URL + "/tunnel?host=10.0.1.3&port=5433")
	sameOriginReq.Header.Set("Origin", ts.URL)
	sameOriginResp, err := http.DefaultClient.Do(sameOriginReq)
	if err != nil {
		t.Fatalf("same-origin request failed: %v", err)
	}
	defer sameOriginResp.Body.Close() //nolint:errcheck // test response cleanup
	if sameOriginResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on same-host Origin WebSocket upgrade, got %d", sameOriginResp.StatusCode)
	}
	if dials.Load() != 0 {
		t.Fatalf("expected 0 upstream dials on invalid/Origin handshakes, got %d", dials.Load())
	}
}

func newWSUpgradeRequest(rawURL string) *http.Request {
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, rawURL, nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	return req
}

func TestRelayServerEnforcesReadLimitAndGracefulShutdown(t *testing.T) {
	t.Parallel()

	srv, err := New(Config{
		AllowedTargetsRaw: "10.0.1.3:5433",
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				defer c2.Close() //nolint:errcheck // net.Pipe.Close always returns nil
				buf := make([]byte, 32*1024)
				for {
					n, rerr := c2.Read(buf)
					if rerr != nil {
						return
					}
					if _, werr := c2.Write(buf[:n]); werr != nil {
						return
					}
				}
			}()
			return c1, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	wsURL := "ws" + ts.URL[len("http"):] + "/tunnel?host=10.0.1.3&port=5433"

	// 1. Oversized (> 1 MiB) single binary WebSocket frame must be rejected by SetReadLimit
	// with StatusMessageTooBig (1009) before the full message can pass through.
	wsBig, _, err := websocket.Dial(context.Background(), wsURL, nil)
	if err != nil {
		t.Fatalf("dial wsBig: %v", err)
	}
	defer wsBig.CloseNow() //nolint:errcheck // test teardown after expected read-limit close
	oversized := make([]byte, wsReadLimitBytes+64*1024)
	_ = wsBig.Write(context.Background(), websocket.MessageBinary, oversized)
	readCtx, cancelRead := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelRead()
	wsBig.SetReadLimit(2 << 20)
	var rerr error
	totalEchoed := 0
	for totalEchoed < len(oversized) {
		_, data, err := wsBig.Read(readCtx)
		if err != nil {
			rerr = err
			break
		}
		totalEchoed += len(data)
	}
	if rerr == nil {
		t.Fatalf("expected oversized >1 MiB WebSocket message to fail read limit, but echoed all %d bytes", totalEchoed)
	}
	if websocket.CloseStatus(rerr) != websocket.StatusMessageTooBig {
		t.Fatalf("expected StatusMessageTooBig (1009), got err=%v (status=%v)", rerr, websocket.CloseStatus(rerr))
	}

	// 2. Graceful Shutdown sends StatusGoingAway, drains active tunnels, and rejects new ones with 503.
	wsLive, _, err := websocket.Dial(context.Background(), wsURL, nil)
	if err != nil {
		t.Fatalf("dial wsLive: %v", err)
	}
	defer wsLive.CloseNow() //nolint:errcheck // test teardown after expected graceful shutdown

	liveReadErr := make(chan error, 1)
	go func() {
		_, _, err := wsLive.Read(context.Background())
		liveReadErr <- err
	}()

	shutCtx, cancelShut := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelShut()
	if err := srv.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}
	if gotErr := <-liveReadErr; websocket.CloseStatus(gotErr) != websocket.StatusGoingAway {
		t.Fatalf("expected StatusGoingAway on active tunnel after Shutdown, got err=%v (status=%v)", gotErr, websocket.CloseStatus(gotErr))
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, newWSUpgradeRequest("/tunnel?host=10.0.1.3&port=5433"))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 after Shutdown, got %d", rec.Code)
	}
}

func FuzzTunnelQuery(f *testing.F) {
	f.Add("10.0.1.3", "5433")
	f.Add("fd20::1", "3307")
	f.Add("db.us-west1.sql.goog.", "3307")
	f.Add("169.254.169.254", "80")
	f.Add("::ffff:10.0.0.1", "5433")

	f.Fuzz(func(_ *testing.T, host, port string) {
		canon, err := CanonicalizeHost(host)
		_ = ValidatePort(port)
		if err == nil && canon != "" {
			_ = ValidateSocketAddr(net.JoinHostPort(canon, "5433"))
		}
	})
}

func TestRelayServerShutdownUnresponsivePeersAndInFlightDial(t *testing.T) {
	t.Parallel()

	inStalledDial := make(chan struct{})
	dialCanceled := make(chan struct{})
	var dialNum atomic.Int32

	srv, err := New(Config{
		AllowedTargetsRaw: "10.0.1.3:5433",
		DialTimeout:       10 * time.Second,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			if dialNum.Add(1) <= 3 {
				c1, c2 := net.Pipe()
				// Keep c2 alive until closed so tunnels stay open.
				go func() {
					buf := make([]byte, 1024)
					for {
						if _, err := c2.Read(buf); err != nil {
							return
						}
					}
				}()
				return c1, nil
			}
			close(inStalledDial)
			<-ctx.Done()
			close(dialCanceled)
			return nil, ctx.Err()
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ts := httptest.NewServer(srv)
	defer ts.Close()
	wsURL := "ws" + ts.URL[len("http"):] + "/tunnel?host=10.0.1.3&port=5433"

	// Open 3 WebSocket clients that NEVER read (so StatusGoingAway close handshake stalls).
	clients := make([]*websocket.Conn, 3)
	for i := range clients {
		c, _, err := websocket.Dial(context.Background(), wsURL, nil)
		if err != nil {
			t.Fatalf("dial client %d: %v", i, err)
		}
		defer c.CloseNow() //nolint:errcheck // test cleanup
		clients[i] = c
	}

	// Launch a 4th request stalled inside dialUpstream.
	stalledReqDone := make(chan struct{})
	go func() {
		defer close(stalledReqDone)
		resp, err := http.DefaultClient.Do(newWSUpgradeRequest(ts.URL + "/tunnel?host=10.0.1.3&port=5433"))
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	<-inStalledDial

	start := time.Now()
	shutCtx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	err = srv.Shutdown(shutCtx)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on unresponsive peers, got %v", err)
	}
	if elapsed > time.Second {
		t.Fatalf("Shutdown hung %v on 3 unresponsive peers (serial CloseNow bug)", elapsed)
	}
	select {
	case <-dialCanceled:
	case <-time.After(time.Second):
		t.Fatal("Shutdown did not cancel in-flight dialUpstream")
	}
	<-stalledReqDone
}

func TestRelayServerCleanDBEOFAndClientCloseNoLinger(t *testing.T) {
	t.Parallel()

	// 1. Clean DB EOF after sending payload delivers payload + StatusNormalClosure cleanly.
	dbEOFSrv, err := New(Config{
		AllowedTargetsRaw: "10.0.1.3:5433",
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				_, _ = c2.Write([]byte("DB-FINAL"))
				_ = c2.Close()
			}()
			return c1, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	tsEOF := httptest.NewServer(dbEOFSrv)
	defer tsEOF.Close()
	wsEOF, _, err := websocket.Dial(context.Background(), "ws"+tsEOF.URL[len("http"):]+"/tunnel?host=10.0.1.3&port=5433", nil)
	if err != nil {
		t.Fatalf("dial wsEOF: %v", err)
	}
	defer wsEOF.CloseNow() //nolint:errcheck // test cleanup

	readCtx, cancelRead := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelRead()
	_, msg, err := wsEOF.Read(readCtx)
	if err != nil || string(msg) != "DB-FINAL" {
		t.Fatalf("expected DB-FINAL before normal closure, got %q err=%v", string(msg), err)
	}
	_, _, closeErr := wsEOF.Read(readCtx)
	if websocket.CloseStatus(closeErr) != websocket.StatusNormalClosure {
		t.Fatalf("expected StatusNormalClosure after clean DB EOF, got status=%v err=%v", websocket.CloseStatus(closeErr), closeErr)
	}

	// 2. Client clean close tears down tunnel immediately without lingering 2s on an open DB socket.
	upstreamClosed := make(chan struct{})
	noLingerSrv, err := New(Config{
		AllowedTargetsRaw: "10.0.1.3:5433",
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				defer close(upstreamClosed)
				buf := make([]byte, 64)
				for {
					if _, rerr := c2.Read(buf); rerr != nil {
						return
					}
				}
			}()
			return c1, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	tsLinger := httptest.NewServer(noLingerSrv)
	defer tsLinger.Close()
	wsClient, _, err := websocket.Dial(context.Background(), "ws"+tsLinger.URL[len("http"):]+"/tunnel?host=10.0.1.3&port=5433", nil)
	if err != nil {
		t.Fatalf("dial wsClient: %v", err)
	}
	start := time.Now()
	_ = wsClient.Close(websocket.StatusNormalClosure, "done")
	select {
	case <-upstreamClosed:
		if elapsed := time.Since(start); elapsed > 750*time.Millisecond {
			t.Fatalf("relay lingered %v after client closed WebSocket", elapsed)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("relay did not close upstream promptly after client WebSocket close")
	}
}

func TestDialControlRestrictsResolvedIPsToAllowedTargets(t *testing.T) {
	t.Parallel()

	allowed, err := ParseAllowedTargets("10.0.1.3:5433,my-db.psc.goog:5433,[fd20::1]:3307")
	if err != nil {
		t.Fatal(err)
	}
	ctrl := newDialControl(extractAllowedIPsByPort(allowed))

	// Exact allowlisted IP:port passes.
	if err := ctrl("tcp4", "10.0.1.3:5433", nil); err != nil {
		t.Fatalf("expected allowlisted IPv4 target to pass, got %v", err)
	}
	if err := ctrl("tcp6", "[fd20::1]:3307", nil); err != nil {
		t.Fatalf("expected allowlisted IPv6 target to pass, got %v", err)
	}
	// Another private VPC IP (e.g. poisoned PSC DNS response) is blocked!
	if err := ctrl("tcp4", "10.0.1.99:5433", nil); !errors.Is(err, ErrBlockedIP) {
		t.Fatalf("expected unallowlisted private VPC IP to fail with ErrBlockedIP, got %v", err)
	}
	// Wrong port for an allowlisted IP is also blocked when that port has an IP allowlist.
	if err := ctrl("tcp4", "10.0.1.3:3307", nil); !errors.Is(err, ErrBlockedIP) {
		t.Fatalf("expected cross-port IP resolution to fail with ErrBlockedIP, got %v", err)
	}
}

func TestStructuredSlogLoggingOnDialAndAllowlistErrors(t *testing.T) {
	t.Parallel()

	var logBuf bytes.Buffer
	var dialErr error = errors.New("dial tcp 10.0.1.3:5433: i/o timeout")

	srv, err := New(Config{
		AllowedTargetsRaw: "10.0.1.3:5433",
		Logger:            NewCloudLoggingLogger(&logBuf),
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return nil, dialErr
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Disallowed target logs WARNING with status=403 and target.
	rec1 := httptest.NewRecorder()
	srv.ServeHTTP(rec1, newWSUpgradeRequest("/tunnel?host=10.0.1.99&port=5433"))
	if rec1.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed target, got %d", rec1.Code)
	}

	// 2. Generic dial error logs ERROR with status=502, target, and underlying error,
	//    while returning a generic message to the HTTP client.
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, newWSUpgradeRequest("/tunnel?host=10.0.1.3&port=5433"))
	if rec2.Code != http.StatusBadGateway || strings.Contains(rec2.Body.String(), "i/o timeout") {
		t.Fatalf("expected generic 502 client body, got code=%d body=%q", rec2.Code, rec2.Body.String())
	}

	// 3. SSRF ErrBlockedIP logs WARNING with status=403, target, and underlying error.
	dialErr = fmt.Errorf("%w: resolved to 169.254.169.254", ErrBlockedIP)
	rec3 := httptest.NewRecorder()
	srv.ServeHTTP(rec3, newWSUpgradeRequest("/tunnel?host=10.0.1.3&port=5433"))
	if rec3.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for SSRF blocked IP, got %d", rec3.Code)
	}

	type logEntry struct {
		Severity string `json:"severity"`
		Message  string `json:"message"`
		Target   string `json:"target"`
		Status   int    `json:"status"`
		Error    string `json:"error"`
	}
	lines := strings.Split(strings.TrimSpace(logBuf.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 structured JSON log lines, got %d:\n%s", len(lines), logBuf.String())
	}
	var entries [3]logEntry
	for i, line := range lines {
		if err := json.Unmarshal([]byte(line), &entries[i]); err != nil {
			t.Fatalf("line %d is not valid JSON (%q): %v", i, line, err)
		}
	}
	if entries[0].Severity != "WARNING" || entries[0].Target != "10.0.1.99:5433" || entries[0].Status != http.StatusForbidden {
		t.Fatalf("unexpected allowlist log entry: %+v", entries[0])
	}
	if entries[1].Severity != "ERROR" || entries[1].Target != "10.0.1.3:5433" || entries[1].Status != http.StatusBadGateway || !strings.Contains(entries[1].Error, "i/o timeout") {
		t.Fatalf("unexpected 502 log entry: %+v", entries[1])
	}
	if entries[2].Severity != "WARNING" || entries[2].Target != "10.0.1.3:5433" || entries[2].Status != http.StatusForbidden || !strings.Contains(entries[2].Error, "169.254.169.254") {
		t.Fatalf("unexpected SSRF log entry: %+v", entries[2])
	}
}

type unwrappingResponseWriter struct {
	http.ResponseWriter
}

func (w unwrappingResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func TestRelayServerShutdownInterruptsStalledCloseHandshake(t *testing.T) {
	t.Parallel()

	srv, err := New(Config{AllowedTargetsRaw: "10.0.1.3:5433"})
	if err != nil {
		t.Fatal(err)
	}

	registered := make(chan struct{}, 2)
	var reqNum atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rw := w
		if reqNum.Add(1) == 2 {
			rw = unwrappingResponseWriter{ResponseWriter: w}
		}
		ws, rawConn, err := acceptWebSocket(rw, r)
		if err != nil {
			t.Errorf("acceptWebSocket: %v", err)
			return
		}
		if rawConn == nil {
			t.Error("expected acceptWebSocket to capture hijacked net.Conn")
		}

		c1, c2 := net.Pipe()
		defer func() {
			_ = c1.Close()
			_ = c2.Close()
		}()

		tunnelCtx, cancelTunnel := context.WithCancel(context.Background())
		defer cancelTunnel()

		// Intentionally do NOT start wsConn.Read so Shutdown's ws.Close(StatusGoingAway)
		// deterministically acquires coder/websocket's readMu and enters its 5s
		// waitCloseHandshake() before forceCloseTunnels runs.
		tun := &activeTunnel{ws: ws, rawConn: rawConn, upstream: c1, cancel: cancelTunnel}
		if !srv.registerTunnel(tun) {
			_ = ws.CloseNow()
			return
		}
		defer srv.unregisterTunnel(tun)
		registered <- struct{}{}

		<-tunnelCtx.Done()
		_ = ws.CloseNow()
	}))
	defer ts.Close()

	wsURL := "ws" + ts.URL[len("http"):]
	for i := range 2 {
		c, _, err := websocket.Dial(context.Background(), wsURL, nil)
		if err != nil {
			t.Fatalf("dial client %d: %v", i, err)
		}
		defer c.CloseNow() //nolint:errcheck // test cleanup
		<-registered
	}

	start := time.Now()
	shutCtx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	err = srv.Shutdown(shutCtx)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}
	if elapsed > time.Second {
		t.Fatalf("Shutdown hung %v waiting on stalled close handshake", elapsed)
	}
}

func TestAcceptWebSocketNonHijacker(t *testing.T) {
	t.Parallel()

	rec := httptest.NewRecorder()
	ws, rawConn, err := acceptWebSocket(rec, newWSUpgradeRequest("/tunnel?host=10.0.1.3&port=5433"))
	if err == nil || ws != nil || rawConn != nil {
		t.Fatalf("expected error on non-hijacker ResponseWriter, got ws=%v rawConn=%v err=%v", ws, rawConn, err)
	}
	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("expected HTTP 501 Not Implemented, got %d", rec.Code)
	}
}
