package relayserver

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
	if dials.Load() != 0 {
		t.Fatalf("expected 0 upstream dials on invalid/cross-origin handshakes, got %d", dials.Load())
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
