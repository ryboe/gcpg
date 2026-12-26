package tunnel

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ryboe/gcpg/internal/auth"
	"github.com/ryboe/gcpg/internal/pgoptions"
	"github.com/ryboe/gcpg/internal/relay"
	"github.com/ryboe/gcpg/internal/relayserver"
	"github.com/ryboe/gcpg/internal/uri"
)

func buildTestJWT(t *testing.T, claims auth.JWTClaims) string {
	t.Helper()
	if claims.Iss == "" {
		claims.Iss = "https://accounts.google.com"
	}
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	body, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return hdr + "." + base64.RawURLEncoding.EncodeToString(body) + "." +
		base64.RawURLEncoding.EncodeToString([]byte("sig"))
}

func buildStartupMessage(payload string) []byte {
	total := 8 + len(payload)
	buf := make([]byte, total)
	binary.BigEndian.PutUint32(buf[0:4], uint32(total))
	binary.BigEndian.PutUint32(buf[4:8], 0x00030000)
	copy(buf[8:], payload)
	return buf
}

func buildProbe(code uint32) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint32(buf[0:4], 8)
	binary.BigEndian.PutUint32(buf[4:8], code)
	return buf[:]
}

func buildCancelRequest(pid, key uint32) []byte {
	var buf [16]byte
	binary.BigEndian.PutUint32(buf[0:4], 16)
	binary.BigEndian.PutUint32(buf[4:8], pgCancelRequestCode)
	binary.BigEndian.PutUint32(buf[8:12], pid)
	binary.BigEndian.PutUint32(buf[12:16], key)
	return buf[:]
}

// cloudRunAuthGate simulates Cloud Run's IAM edge verifying Bearer OIDC id_token
// and matching aud against serviceURI or customAudiences.
func cloudRunAuthGate(serviceURI string, customAudiences []string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		hdr := r.Header.Get("Authorization")
		tok, ok := strings.CutPrefix(hdr, "Bearer ")
		if !ok || tok == "" {
			http.Error(w, "missing bearer token", http.StatusUnauthorized)
			return
		}
		claims, err := auth.ParseJWTClaims(tok)
		if err != nil {
			http.Error(w, "invalid JWT / raw access token rejected", http.StatusUnauthorized)
			return
		}
		if claims.Aud != serviceURI && !slices.Contains(customAudiences, claims.Aud) {
			http.Error(w, "audience mismatch", http.StatusUnauthorized)
			return
		}
		// Simulate Cloud Run stripping JWT signature before passing to container.
		r.Header.Set("Authorization", "Bearer header.payload.SIGNATURE_REMOVED_BY_GOOGLE")
		next.ServeHTTP(w, r)
	})
}

// runAppTransport maps https://gcpg-relay-test.run.app requests straight to an
// in-process httptest.TLSServer so real auth.ValidateRelayURI runs unmodified.
func runAppTransport(ts *httptest.Server) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	addr := ts.Listener.Addr().String()
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
	}
	return auth.NewSecureHTTPClient(0, tr)
}

func TestEndToEndRelayTunnelPSCRewriteGreetingHalfCloseAndRecovery(t *testing.T) {
	t.Parallel()

	// Fake upstream TCP server simulating a DB server.
	upstreamLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstreamLn.Close() //nolint:errcheck // test listener cleanup

	var upstreamConns atomic.Int32
	go func() {
		for {
			c, err := upstreamLn.Accept()
			if err != nil {
				return
			}
			upstreamConns.Add(1)
			go func(conn net.Conn) {
				defer conn.Close() //nolint:errcheck // test connection cleanup
				var hdr [8]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				totalLen := int(binary.BigEndian.Uint32(hdr[0:4]))
				code := binary.BigEndian.Uint32(hdr[4:8])
				if totalLen < 8 || totalLen > 10000 {
					return
				}
				full := make([]byte, totalLen)
				copy(full[:8], hdr[:])
				if totalLen > 8 {
					if _, err := io.ReadFull(conn, full[8:]); err != nil {
						return
					}
				}
				if totalLen == 16 && code == pgCancelRequestCode {
					// Wait slightly before replying on CancelRequest/SHUT_WR to verify drain grace.
					time.Sleep(60 * time.Millisecond)
					_, _ = conn.Write([]byte("CANCEL-ACK"))
					return
				}
				_, _ = conn.Write(append([]byte("ECHO:"), full...))
			}(c)
		}
	}()

	var dialedTargets []string
	var dialMu sync.Mutex
	relaySrv, err := relayserver.New(relayserver.Config{
		AllowedTargetsRaw: "10.0.1.3:5433,multi.psc.goog:5433",
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			dialMu.Lock()
			dialedTargets = append(dialedTargets, addr)
			dialMu.Unlock()
			var d net.Dialer
			return d.DialContext(ctx, "tcp4", upstreamLn.Addr().String())
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	const serviceURI = "https://gcpg-relay-test.run.app"
	customAudiences := []string{"test-client-id"}

	edgeTLS := httptest.NewTLSServer(cloudRunAuthGate(serviceURI, customAudiences, relaySrv))
	defer edgeTLS.Close()

	// Fake OAuth token endpoint with controllable clock to test expired id_token refresh.
	var clockMu sync.Mutex
	curTime := time.Unix(1_800_000_000, 0)
	var tokenFetches atomic.Int32
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		tokenFetches.Add(1)
		clockMu.Lock()
		now := curTime
		clockMu.Unlock()
		tok := buildTestJWT(t, auth.JWTClaims{
			Email:         "dev@example.com",
			EmailVerified: true,
			Aud:           "test-client-id",
			Exp:           now.Add(10 * time.Minute).Unix(),
		})
		_ = json.MarshalWrite(w, map[string]any{
			"access_token": "acc-tok",
			"id_token":     tok,
			"expires_in":   600,
		})
	}))
	defer tokenSrv.Close()

	adc := `{"type":"authorized_user","client_id":"test-client-id","client_secret":"s","refresh_token":"r"}`
	creds, err := auth.ParseJSON([]byte(adc), "mem", auth.Options{
		TokenURL: tokenSrv.URL,
		Now: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return curTime
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Verify Cloud Run gate rejects raw access token and wrong audience directly.
	rawClient := runAppTransport(edgeTLS)
	for _, hdr := range []string{"", "Bearer not-a-jwt-access-token"} {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, serviceURI+"/tunnel?host=10.0.1.3&port=5433", nil)
		if hdr != "" {
			req.Header.Set("Authorization", hdr)
		}
		resp, err := rawClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 from auth gate for header %q, got %d", hdr, resp.StatusCode)
		}
	}

	relayDialer, err := NewRelayDialer(RelayDialerConfig{
		ServiceURI:      serviceURI,
		CustomAudiences: customAudiences,
		Creds:           creds,
		HTTPClient:      runAppTransport(edgeTLS),
		PingInterval:    50 * time.Millisecond,
		PongTimeout:     200 * time.Millisecond,
		PSCDNSRewrite: map[string]string{
			"unresolvable.psc.invalid": "10.0.1.3",
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	var dialCalls atomic.Int32
	proxy, err := ListenLocal(func(ctx context.Context) (net.Conn, error) {
		dialCalls.Add(1)
		// Pass unresolvable PSC DNS name with trailing dot: must rewrite to 10.0.1.3!
		return relayDialer.Dial(ctx, "tcp", "unresolvable.psc.invalid.:5433")
	}, LocalProxyOptions{
		Port:            0,
		GreetingTimeout: 300 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	serveCtx, cancelServe := context.WithCancel(context.Background())
	go proxy.Serve(serveCtx)
	defer func() {
		cancelServe()
		_ = proxy.Close()
	}()

	// 1. Non-Postgres HTTP/browser payloads (GET/POST/OPTIONS) and slowloris must
	// be rejected locally WITHOUT dialing Cloud Run!
	for _, payload := range []string{
		"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
		"POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
		"OPTIONS * HTTP/1.1\r\n\r\n",
	} {
		c, err := net.Dial("tcp4", proxy.Addr())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write([]byte(payload))
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		_, readErr := c.Read(make([]byte, 16))
		_ = c.Close()
		if readErr == nil {
			t.Fatalf("expected non-Postgres payload %q to be closed immediately", payload)
		}
	}
	// Slowloris (2 bytes then stall) times out locally without dialing Cloud Run.
	slowConn, err := net.Dial("tcp4", proxy.Addr())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = slowConn.Write([]byte{0, 0})
	_ = slowConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = slowConn.Read(make([]byte, 8))
	_ = slowConn.Close()
	if dialCalls.Load() != 0 {
		t.Fatalf("non-Postgres / slowloris probes triggered %d upstream dials, want 0", dialCalls.Load())
	}

	// 2. SSLRequest + GSSENCRequest -> 'N', then StartupMessage -> bidirectional transfer
	// with PSC DNS rewritten directly to 10.0.1.3:5433!
	c1, err := net.Dial("tcp4", proxy.Addr())
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []uint32{pgSSLRequestCode, pgGSSENCRequestCode} {
		if _, err := c1.Write(buildProbe(code)); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := io.ReadFull(c1, b[:]); err != nil || b[0] != 'N' {
			t.Fatalf("expected 'N' probe response, got %q err=%v", b[:], err)
		}
	}
	startup := buildStartupMessage("user\x00dev\x00\x00")
	if _, err := c1.Write(startup); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len("ECHO:")+len(startup))
	if _, err := io.ReadFull(c1, reply); err != nil {
		t.Fatalf("read echoed startup failed: %v", err)
	}
	if !bytes.Equal(reply, append([]byte("ECHO:"), startup...)) {
		t.Fatalf("unexpected echo payload: %q", reply)
	}
	_ = c1.Close()

	dialMu.Lock()
	if len(dialedTargets) != 1 || dialedTargets[0] != "10.0.1.3:5433" {
		t.Fatalf("expected PSC DNS rewrite to 10.0.1.3:5433, got %v", dialedTargets)
	}
	dialMu.Unlock()

	// 3. CancelRequest followed by immediate client SHUT_WR must NOT truncate upstream reply!
	c2, err := net.DialTCP("tcp4", nil, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: proxy.Port()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Write(buildCancelRequest(42, 9999)); err != nil {
		t.Fatal(err)
	}
	if err := c2.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	cancelAck, err := io.ReadAll(c2)
	_ = c2.Close()
	if err != nil || string(cancelAck) != "CANCEL-ACK" {
		t.Fatalf("expected CANCEL-ACK after SHUT_WR drain, got %q err=%v", string(cancelAck), err)
	}

	// 4. Advance clock past id_token expiry -> transparent refresh & reconnect on same listener!
	clockMu.Lock()
	curTime = curTime.Add(15 * time.Minute)
	clockMu.Unlock()

	c3, err := net.Dial("tcp4", proxy.Addr())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c3.Write(startup); err != nil {
		t.Fatal(err)
	}
	reply3 := make([]byte, len("ECHO:")+len(startup))
	if _, err := io.ReadFull(c3, reply3); err != nil {
		t.Fatalf("post-expiry reconnect failed: %v", err)
	}
	_ = c3.Close()
	if tokenFetches.Load() < 2 {
		t.Fatalf("expected expired id_token to refresh transparently (got %d fetches)", tokenFetches.Load())
	}

	// 5. Multi-rule PSC DNS fallback (no rewrite entry -> forwards multi.psc.goog:5433).
	c4, err := relayDialer.Dial(context.Background(), "tcp", "multi.psc.goog.:5433")
	if err != nil {
		t.Fatalf("multi-rule PSC DNS fallback dial failed: %v", err)
	}
	_ = c4.Close()
	dialMu.Lock()
	lastDial := dialedTargets[len(dialedTargets)-1]
	dialMu.Unlock()
	if lastDial != "multi.psc.goog:5433" {
		t.Fatalf("expected multi.psc.goog:5433 fallback, got %q", lastDial)
	}
}

func TestWebSocketPingPongDeadLinkDetection(t *testing.T) {
	// Not t.Parallel(): checks process-wide goroutine count after teardown.
	baseGoroutines := runtime.NumGoroutine()

	// Hijack raw TCP after WebSocket handshake and stall (never respond to Ping frames).
	stalledSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Accept raw RFC 6455 upgrade manually so nobody sends Pong frames.
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		key := r.Header.Get("Sec-WebSocket-Key")
		accept := computeWSAcceptKey(key)
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close() //nolint:errcheck // test connection cleanup
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n")
		_ = rw.Flush()
		// Block without ever sending Pong until client closes.
		_, _ = io.Copy(io.Discard, conn)
	}))
	defer stalledSrv.Close()

	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		tok := buildTestJWT(t, auth.JWTClaims{
			Email:         "dev@example.com",
			EmailVerified: true,
			Aud:           "cid",
			Exp:           time.Now().Add(time.Hour).Unix(),
		})
		_ = json.MarshalWrite(w, map[string]any{"access_token": "a", "id_token": tok, "expires_in": 3600})
	}))
	defer tokenSrv.Close()

	creds, err := auth.ParseJSON([]byte(`{"type":"authorized_user","client_id":"cid","client_secret":"s","refresh_token":"r"}`), "mem", auth.Options{
		TokenURL: tokenSrv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}

	dialer, err := NewRelayDialer(RelayDialerConfig{
		ServiceURI:      "https://gcpg-relay-test.run.app",
		CustomAudiences: []string{"cid"},
		Creds:           creds,
		HTTPClient:      runAppTransport(stalledSrv),
		PingInterval:    40 * time.Millisecond,
		PongTimeout:     60 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	conn, err := dialer.Dial(context.Background(), "tcp", "10.0.1.3:5433")
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}

	// Read must unblock promptly once Ping times out and force-closes wsConn.
	done := make(chan error, 1)
	go func() {
		_, rErr := conn.Read(make([]byte, 32))
		done <- rErr
	}()
	select {
	case rErr := <-done:
		if rErr == nil {
			t.Fatal("expected Read error on dead WebSocket peer")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read hung: WebSocket Ping/Pong dead-link detection failed")
	}
	_ = conn.Close()
	stalledSrv.Close()
	tokenSrv.Close()

	// Verify keepalive and server goroutines exit cleanly after teardown.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+2 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > baseGoroutines+2 {
		t.Fatalf("goroutine leak suspected: before=%d after=%d", baseGoroutines, after)
	}
}

func TestLocalProxyCloseNoLeakNoHangAndRaceFree(t *testing.T) {
	// 1. Closing proxies without canceling Serve's ctx must not leak watcher goroutines.
	before := runtime.NumGoroutine()
	for range 20 {
		p, err := ListenLocal(func(ctx context.Context) (net.Conn, error) {
			return nil, context.Canceled
		}, LocalProxyOptions{Port: 0})
		if err != nil {
			t.Fatalf("ListenLocal: %v", err)
		}
		go p.Serve(context.Background())
		time.Sleep(1 * time.Millisecond)
		if err := p.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= before+3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > before+3 {
		t.Fatalf("Serve watcher goroutine leak: before=%d after=%d", before, after)
	}

	// 2. Close() must cancel dialCtx AND never hang even if dialUpstream ignores
	// ctx and returns a remote net.Conn after Close() has started.
	inDial := make(chan struct{})
	dialCanceled := make(chan struct{})
	releaseDial := make(chan struct{})
	serverSide, remoteSide := net.Pipe()
	defer serverSide.Close() //nolint:errcheck // net.Pipe.Close always returns nil
	defer remoteSide.Close() //nolint:errcheck // net.Pipe.Close always returns nil

	p, err := ListenLocal(func(ctx context.Context) (net.Conn, error) {
		close(inDial)
		<-ctx.Done()
		close(dialCanceled)
		<-releaseDial
		return serverSide, nil
	}, LocalProxyOptions{Port: 0})
	if err != nil {
		t.Fatalf("ListenLocal: %v", err)
	}
	go p.Serve(context.Background())

	client, err := net.Dial("tcp4", p.Addr())
	if err != nil {
		t.Fatalf("dial local: %v", err)
	}
	defer client.Close() //nolint:errcheck // test connection cleanup
	if _, err := client.Write(buildStartupMessage("user\x00dev\x00\x00")); err != nil {
		t.Fatalf("write startup: %v", err)
	}

	<-inDial
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- p.Close()
	}()

	select {
	case <-dialCanceled:
	case <-time.After(time.Second):
		t.Fatal("Close() did not cancel in-flight dialUpstream context")
	}
	close(releaseDial)

	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close returned error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close() hung waiting on late remote connection returned after shutdown")
	}

	// 3. Concurrent Serve + dialers + Close() must be race-free under -race.
	for range 100 {
		lp, err := ListenLocal(func(ctx context.Context) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}, LocalProxyOptions{Port: 0})
		if err != nil {
			t.Fatalf("ListenLocal: %v", err)
		}
		go lp.Serve(context.Background())
		addr := lp.Addr()
		go func() {
			if c, err := net.Dial("tcp4", addr); err == nil {
				_ = c.Close()
			}
		}()
		if err := lp.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}
}

func computeWSAcceptKey(key string) string {
	const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	sum := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func TestValidateStartupHeaderCases(t *testing.T) {
	t.Parallel()

	var validStartup [8]byte
	binary.BigEndian.PutUint32(validStartup[0:4], 42)
	binary.BigEndian.PutUint32(validStartup[4:8], 0x00030000)
	if err := ValidateStartupHeader(validStartup); err != nil {
		t.Fatalf("valid StartupMessage rejected: %v", err)
	}

	for _, cancelLen := range []uint32{16, 40, 264, 268} {
		var validCancel [8]byte
		binary.BigEndian.PutUint32(validCancel[0:4], cancelLen)
		binary.BigEndian.PutUint32(validCancel[4:8], pgCancelRequestCode)
		if err := ValidateStartupHeader(validCancel); err != nil {
			t.Fatalf("valid CancelRequest (len=%d) rejected: %v", cancelLen, err)
		}
	}
	for _, badCancelLen := range []uint32{8, 12, 272} {
		var badCancel [8]byte
		binary.BigEndian.PutUint32(badCancel[0:4], badCancelLen)
		binary.BigEndian.PutUint32(badCancel[4:8], pgCancelRequestCode)
		if err := ValidateStartupHeader(badCancel); err == nil {
			t.Fatalf("invalid CancelRequest (len=%d) unexpectedly accepted", badCancelLen)
		}
	}

	var badHTTP [8]byte
	copy(badHTTP[:], "GET / HT")
	if err := ValidateStartupHeader(badHTTP); err == nil {
		t.Fatal("HTTP GET accepted as Postgres StartupMessage")
	}
	if errors.Is(ValidateStartupHeader([8]byte{}), nil) {
		t.Fatal("zero header accepted")
	}
}

func FuzzValidateStartupHeader(f *testing.F) {
	f.Add([]byte{0, 0, 0, 8, 0, 3, 0, 0})
	f.Add([]byte{0, 0, 0, 16, 0x04, 0xd2, 0x16, 0x2e})
	f.Add([]byte("GET / HT"))

	f.Fuzz(func(_ *testing.T, data []byte) {
		if len(data) < 8 {
			return
		}
		var hdr [8]byte
		copy(hdr[:], data[:8])
		_ = ValidateStartupHeader(hdr)
	})
}

func TestDefaultProxyPortDeterministicAndDistinct(t *testing.T) {
	t.Parallel()

	pStaging := DefaultProxyPort("my-proj:us-central1:staging-01", "", "", "")
	pStagingPostgres := DefaultProxyPort("my-proj:us-central1:staging-01", "postgres", "", "")
	pStagingAgain := DefaultProxyPort("my-proj:us-central1:staging-01", "", "", "")
	pStagingAppDB := DefaultProxyPort("my-proj:us-central1:staging-01", "analytics", "", "")
	pStagingOtherDB := DefaultProxyPort("my-proj:us-central1:staging-01", "billing", "", "")
	pProd := DefaultProxyPort("my-proj:us-central1:prod-01", "", "", "")
	pStagingROCreds := DefaultProxyPort("my-proj:us-central1:staging-01", "", "~/ro-sa.json", "")
	pStagingROOpts := DefaultProxyPort("my-proj:us-central1:staging-01", "", "", "default_transaction_read_only=on")

	if pStaging != pStagingAgain {
		t.Fatalf("DefaultProxyPort not deterministic: %d != %d", pStaging, pStagingAgain)
	}
	if pStaging != pStagingPostgres {
		t.Fatalf("empty dbName and default 'postgres' should map to same port: %d != %d", pStaging, pStagingPostgres)
	}
	for name, p := range map[string]int{
		"staging":          pStaging,
		"staging-appdb":    pStagingAppDB,
		"staging-otherdb":  pStagingOtherDB,
		"prod":             pProd,
		"staging-ro-creds": pStagingROCreds,
		"staging-ro-opts":  pStagingROOpts,
	} {
		if p < DefaultProxyPortBase || p >= DefaultProxyPortBase+DefaultProxyPortRange {
			t.Fatalf("%s port %d out of range [%d, %d)", name, p, DefaultProxyPortBase, DefaultProxyPortBase+DefaultProxyPortRange)
		}
		if p == 5432 {
			t.Fatalf("%s port must not be 5432", name)
		}
	}
	if pStaging == pStagingAppDB || pStagingAppDB == pStagingOtherDB {
		t.Fatalf("expected distinct ports when dbName differs: postgres=%d analytics=%d billing=%d", pStaging, pStagingAppDB, pStagingOtherDB)
	}
	if pStaging == pProd {
		t.Fatalf("expected distinct ports for staging and prod, both got %d", pStaging)
	}
	if pStaging == pStagingROCreds {
		t.Fatalf("expected distinct ports when credentials_path differs, both got %d", pStaging)
	}
	if pStaging == pStagingROOpts {
		t.Fatalf("expected distinct ports when pg_options differs, both got %d", pStaging)
	}
}

func TestParseStartupUserAndLocalUserEnforcement(t *testing.T) {
	t.Parallel()

	// Valid parameter blocks.
	if u, err := ParseStartupUser([]byte("user\x00peter.parker@company.com\x00database\x00app\x00\x00")); err != nil || u != "peter.parker@company.com" {
		t.Fatalf("ParseStartupUser valid = (%q, %v), want (peter.parker@company.com, nil)", u, err)
	}
	// Duplicate user parameter: last value wins (matches PostgreSQL).
	if u, err := ParseStartupUser([]byte("user\x00first\x00user\x00second@example.com\x00\x00")); err != nil || u != "second@example.com" {
		t.Fatalf("ParseStartupUser last-wins = (%q, %v), want (second@example.com, nil)", u, err)
	}
	// Invalid parameter blocks.
	for _, bad := range [][]byte{
		nil,
		{0},
		[]byte("database\x00postgres\x00\x00"),
		[]byte("user\x00dev"),
		[]byte("user\x00dev\x00"),
		[]byte("user\x00\x00"),
		[]byte("user\x00dev\x00\x00extra\x00"),
		[]byte("user\x00"),
	} {
		if u, err := ParseStartupUser(bad); err == nil {
			t.Fatalf("ParseStartupUser(%q) unexpectedly succeeded with %q", bad, u)
		}
	}

	// 1. Matching user after SSLRequest succeeds and returns full StartupMessage bytes.
	c1, s1 := net.Pipe()
	defer c1.Close() //nolint:errcheck // net.Pipe cleanup
	defer s1.Close() //nolint:errcheck // net.Pipe cleanup
	wantStartup := buildStartupMessage("user\x00dev@example.com\x00database\x00app\x00\x00")
	go func() {
		_, _ = c1.Write(buildProbe(pgSSLRequestCode))
		var resp [1]byte
		_, _ = io.ReadFull(c1, resp[:])
		_, _ = c1.Write(wantStartup)
	}()
	gotMsg, err := ReadPostgresGreeting(s1, time.Second, "dev@example.com", nil)
	if err != nil || !bytes.Equal(gotMsg, wantStartup) {
		t.Fatalf("ReadPostgresGreeting matching user = (%x, %v), want (%x, nil)", gotMsg, err, wantStartup)
	}

	// 2. Wrong user is rejected with ErrStartupUserMismatch and Postgres ErrorResponse (28000).
	c2, s2 := net.Pipe()
	defer c2.Close() //nolint:errcheck // net.Pipe cleanup
	defer s2.Close() //nolint:errcheck // net.Pipe cleanup
	errRespCh := make(chan []byte, 1)
	go func() {
		_, _ = c2.Write(buildStartupMessage("user\x00postgres\x00database\x00app\x00\x00"))
		data, _ := io.ReadAll(c2)
		errRespCh <- data
	}()
	_, err = ReadPostgresGreeting(s2, time.Second, "dev@example.com", nil)
	_ = s2.Close()
	if !errors.Is(err, ErrStartupUserMismatch) {
		t.Fatalf("expected ErrStartupUserMismatch, got %v", err)
	}
	errWire := <-errRespCh
	if len(errWire) < 6 || errWire[0] != 'E' {
		t.Fatalf("expected Postgres ErrorResponse ('E'), got %x", errWire)
	}
	declaredLen := int(binary.BigEndian.Uint32(errWire[1:5]))
	if declaredLen != len(errWire)-1 {
		t.Fatalf("ErrorResponse length header = %d, actual body+len = %d", declaredLen, len(errWire)-1)
	}
	if !bytes.Contains(errWire, []byte("C28000\x00")) || !bytes.Contains(errWire, []byte(`dev@example.com`)) {
		t.Fatalf("ErrorResponse missing 28000 SQLSTATE or expected user: %q", errWire)
	}

	// 3. CancelRequest buffers full packet (16 bytes) without a user check, and a truncated
	// 8-byte CancelRequest times out locally under greetingTimeout before dialing upstream.
	c3, s3 := net.Pipe()
	defer c3.Close() //nolint:errcheck // net.Pipe cleanup
	defer s3.Close() //nolint:errcheck // net.Pipe cleanup
	cancelMsg := buildCancelRequest(123, 456)
	go func() {
		_, _ = c3.Write(cancelMsg)
	}()
	gotCancel, err := ReadPostgresGreeting(s3, time.Second, "dev@example.com", []pgoptions.Pair{{Key: "default_transaction_read_only", Value: "on"}})
	if err != nil || !bytes.Equal(gotCancel, cancelMsg) {
		t.Fatalf("CancelRequest with expectedUser = (%x, %v), want (%x, nil)", gotCancel, err, cancelMsg)
	}

	c3Trunc, s3Trunc := net.Pipe()
	defer c3Trunc.Close() //nolint:errcheck // net.Pipe cleanup
	defer s3Trunc.Close() //nolint:errcheck // net.Pipe cleanup
	go func() {
		_, _ = c3Trunc.Write(cancelMsg[:8]) // send only 8-byte header, stall body
	}()
	if _, err := ReadPostgresGreeting(s3Trunc, 60*time.Millisecond, "dev@example.com", nil); err == nil {
		t.Fatal("expected truncated 8-byte CancelRequest to fail greeting timeout locally")
	}

	// 4. StartupOptions are injected into StartupMessage, overriding any earlier client-sent GUC of the same key.
	c4, s4 := net.Pipe()
	defer c4.Close() //nolint:errcheck // net.Pipe cleanup
	defer s4.Close() //nolint:errcheck // net.Pipe cleanup
	opts := []pgoptions.Pair{
		{Key: "default_transaction_read_only", Value: "on"},
		{Key: "statement_timeout", Value: "30s"},
	}
	go func() {
		_, _ = c4.Write(buildStartupMessage("user\x00dev@example.com\x00database\x00app\x00Default_Transaction_Read_Only\x00off\x00application_name\x00DataGrip\x00\x00"))
	}()
	rewritten, err := ReadPostgresGreeting(s4, time.Second, "dev@example.com", opts)
	if err != nil {
		t.Fatalf("ReadPostgresGreeting with startupOpts failed: %v", err)
	}
	if gotLen := int(binary.BigEndian.Uint32(rewritten[0:4])); gotLen != len(rewritten) {
		t.Fatalf("rewritten StartupMessage length header = %d, actual = %d", gotLen, len(rewritten))
	}
	gotParams, err := parseStartupParams(rewritten[8:])
	if err != nil {
		t.Fatalf("parseStartupParams(rewritten) failed: %v", err)
	}
	wantParams := []pgoptions.Pair{
		{Key: "user", Value: "dev@example.com"},
		{Key: "database", Value: "app"},
		{Key: "application_name", Value: "DataGrip"},
		{Key: "default_transaction_read_only", Value: "on"},
		{Key: "statement_timeout", Value: "30s"},
	}
	if !slices.Equal(gotParams, wantParams) {
		t.Fatalf("rewritten StartupMessage params = %+v, want %+v", gotParams, wantParams)
	}
}

func FuzzParseStartupUser(f *testing.F) {
	f.Add([]byte("user\x00dev@example.com\x00\x00"))
	f.Add([]byte("database\x00postgres\x00\x00"))
	f.Add([]byte{0})
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = ParseStartupUser(data)
	})
}

func TestLocalProxyUpstreamDialErrorWritesPGErrorResponse(t *testing.T) {
	t.Parallel()

	p, err := ListenLocal(func(_ context.Context) (net.Conn, error) {
		return nil, errors.New("relay denied access (HTTP 403)")
	}, LocalProxyOptions{
		Port:         0,
		ExpectedUser: "dev@example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go p.Serve(ctx)
	defer func() {
		cancel()
		_ = p.Close()
	}()

	// 1. StartupMessage dial error sends Postgres ErrorResponse (SQLSTATE 08006).
	c1, err := net.DialTimeout("tcp4", p.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c1.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c1.Write(buildStartupMessage("user\x00dev@example.com\x00database\x00app\x00\x00")); err != nil {
		t.Fatal(err)
	}
	errWire, _ := io.ReadAll(c1)
	_ = c1.Close()
	if len(errWire) < 6 || errWire[0] != 'E' {
		t.Fatalf("expected Postgres ErrorResponse ('E'), got %x", errWire)
	}
	declaredLen := int(binary.BigEndian.Uint32(errWire[1:5]))
	if declaredLen != len(errWire)-1 {
		t.Fatalf("ErrorResponse length header = %d, actual = %d", declaredLen, len(errWire)-1)
	}
	if !bytes.Contains(errWire, []byte("C08006\x00")) || !bytes.Contains(errWire, []byte("relay denied access (HTTP 403)")) {
		t.Fatalf("ErrorResponse missing 08006 or upstream error message: %q", errWire)
	}

	// 2. CancelRequest dial error must NOT emit an ErrorResponse (PostgreSQL v3 spec).
	c2, err := net.DialTimeout("tcp4", p.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c2.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c2.Write(buildCancelRequest(10, 20)); err != nil {
		t.Fatal(err)
	}
	cancelResp, _ := io.ReadAll(c2)
	_ = c2.Close()
	if len(cancelResp) != 0 {
		t.Fatalf("CancelRequest dial error must not write ErrorResponse, got %x", cancelResp)
	}
}

func TestKeepaliveBackpressureSurvivalAndFastCloseOnDeadPeer(t *testing.T) {
	t.Parallel()

	// 1. Live relay echo server: pausing client Read (like psql pager / slow pg_dump)
	// for > 3x (PingInterval + PongTimeout) must NOT trigger a false keepalive kill.
	upstreamLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstreamLn.Close() //nolint:errcheck // test listener cleanup
	go func() {
		for {
			c, err := upstreamLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close() //nolint:errcheck // test connection cleanup
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	relaySrv, err := relayserver.New(relayserver.Config{
		AllowedTargetsRaw: "10.0.1.3:5433",
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp4", upstreamLn.Addr().String())
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	const serviceURI = "https://gcpg-relay-bp.run.app"
	edgeTLS := httptest.NewTLSServer(cloudRunAuthGate(serviceURI, []string{"cid"}, relaySrv))
	defer edgeTLS.Close()

	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		tok := buildTestJWT(t, auth.JWTClaims{
			Email:         "dev@example.com",
			EmailVerified: true,
			Aud:           "cid",
			Exp:           time.Now().Add(time.Hour).Unix(),
		})
		_ = json.MarshalWrite(w, map[string]any{"access_token": "a", "id_token": tok, "expires_in": 3600})
	}))
	defer tokenSrv.Close()

	creds, err := auth.ParseJSON([]byte(`{"type":"authorized_user","client_id":"cid","client_secret":"s","refresh_token":"r"}`), "mem", auth.Options{
		TokenURL: tokenSrv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}

	dialer, err := NewRelayDialer(RelayDialerConfig{
		ServiceURI:      serviceURI,
		CustomAudiences: []string{"cid"},
		Creds:           creds,
		HTTPClient:      runAppTransport(edgeTLS),
		PingInterval:    35 * time.Millisecond,
		PongTimeout:     45 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	conn, err := dialer.Dial(context.Background(), "tcp", "10.0.1.3:5433")
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer conn.Close() //nolint:errcheck // test connection cleanup

	if _, err := conn.Write([]byte("before-pause")); err != nil {
		t.Fatalf("Write before pause failed: %v", err)
	}
	// Simulate client backpressure where nobody calls Read for ~260ms (> 3x ping+pong).
	time.Sleep(260 * time.Millisecond)

	buf := make([]byte, len("before-pause"))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("connection was falsely killed during client read pause: %v", err)
	}
	if string(buf) != "before-pause" {
		t.Fatalf("unexpected echo after pause: %q", string(buf))
	}

	// 2. Close() against a blackholed peer must return immediately (never 10s WS handshake).
	stalledSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		accept := computeWSAcceptKey(r.Header.Get("Sec-WebSocket-Key"))
		raw, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer raw.Close() //nolint:errcheck // test cleanup
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n")
		_ = rw.Flush()
		// Never read or reply to Close frames.
		time.Sleep(5 * time.Second)
	}))
	defer stalledSrv.Close()

	stalledDialer, err := NewRelayDialer(RelayDialerConfig{
		ServiceURI:      serviceURI,
		CustomAudiences: []string{"cid"},
		Creds:           creds,
		HTTPClient:      runAppTransport(stalledSrv),
		PingInterval:    time.Hour,
		PongTimeout:     time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	deadConn, err := stalledDialer.Dial(context.Background(), "tcp", "10.0.1.3:5433")
	if err != nil {
		t.Fatalf("Dial stalledSrv failed: %v", err)
	}
	start := time.Now()
	if err := deadConn.Close(); err != nil {
		t.Fatalf("Close on stalled peer returned error: %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("keepaliveConn.Close blocked %v on stalled peer (expected immediate CloseNow)", elapsed)
	}
}

func TestClassifyUpgradeErrorHTMLAndDialErr(t *testing.T) {
	t.Parallel()

	// 1. HTML GFE response extracts title instead of dumping raw HTML tags.
	htmlResp := &http.Response{
		StatusCode: http.StatusForbidden,
		Header:     http.Header{"Content-Type": {"text/html; charset=UTF-8"}},
		Body:       io.NopCloser(strings.NewReader("<!doctype html><html><head><title>403 Forbidden</title></head><body><h1>Error</h1></body></html>")),
	}
	err := classifyUpgradeError(htmlResp, "10.0.1.3", "5433", errors.New("bad status"))
	if strings.Contains(err.Error(), "<html") || strings.Contains(err.Error(), "<h1>") || !strings.Contains(err.Error(), "403 Forbidden") {
		t.Fatalf("unexpected HTML upgrade error: %v", err)
	}

	// 2. Empty response body preserves dialErr.
	emptyResp := &http.Response{
		StatusCode: http.StatusUnauthorized,
		Body:       io.NopCloser(strings.NewReader("")),
	}
	sentinel := errors.New("tls handshake aborted")
	err = classifyUpgradeError(emptyResp, "10.0.1.3", "5433", sentinel)
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected dialErr preserved on empty body, got %v", err)
	}

	// 3. Non-4xx/5xx handshake error (e.g. HTTP 101 bad Sec-WebSocket-Accept) preserves dialErr.
	protoResp := &http.Response{
		StatusCode: http.StatusSwitchingProtocols,
		Body:       io.NopCloser(strings.NewReader("")),
	}
	protoErr := errors.New("invalid Sec-WebSocket-Accept")
	err = classifyUpgradeError(protoResp, "10.0.1.3", "5433", protoErr)
	if !errors.Is(err, protoErr) {
		t.Fatalf("expected dialErr preserved on HTTP 101 failure, got %v", err)
	}
}

func TestAcceptBackoffProgressionAndCancellation(t *testing.T) {
	t.Parallel()

	d := nextAcceptBackoff(0)
	if d != acceptBackoffMin {
		t.Fatalf("first backoff = %v, want %v", d, acceptBackoffMin)
	}
	for range 20 {
		d = nextAcceptBackoff(d)
	}
	if d != acceptBackoffMax {
		t.Fatalf("capped backoff = %v, want %v", d, acceptBackoffMax)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if waitAcceptBackoff(ctx, context.Background(), time.Second) {
		t.Fatal("expected waitAcceptBackoff to abort immediately on canceled ctx")
	}
}

type failingReadConn struct {
	net.Conn
	failAfterOnce sync.Once
	failErr       error
	releaseFail   chan struct{}
}

func (c *failingReadConn) Read(p []byte) (int, error) {
	<-c.releaseFail
	var err error
	c.failAfterOnce.Do(func() {
		err = c.failErr
	})
	if err != nil {
		return 0, err
	}
	return 0, io.EOF
}

func TestBindLoopbackAndMidSessionTunnelDropReporting(t *testing.T) {
	t.Parallel()

	// 1. BindLoopback validates port bounds and busy ports upfront.
	if _, err := BindLoopback(-1); err == nil || !strings.Contains(err.Error(), "invalid local port") {
		t.Fatalf("expected invalid local port error for -1, got %v", err)
	}
	if _, err := BindLoopback(70000); err == nil || !strings.Contains(err.Error(), "invalid local port") {
		t.Fatalf("expected invalid local port error for 70000, got %v", err)
	}
	prebound, err := BindLoopback(0)
	if err != nil {
		t.Fatalf("BindLoopback(0) failed: %v", err)
	}
	boundPort := prebound.Addr().(*net.TCPAddr).Port
	if _, err := BindLoopback(boundPort); err == nil || !strings.Contains(err.Error(), "port may be in use") {
		_ = prebound.Close()
		t.Fatalf("expected busy port error for %d, got %v", boundPort, err)
	}

	// 2. LocalProxy adopts prebound listener and reports unexpected mid-session
	//    remote drops via OnError, without firing on clean client EOF or Close().
	errCh := make(chan error, 8)
	var mode atomic.Int32 // 0 = unexpected drop, 1 = clean EOF, 2 = stay open until proxy.Close()
	releaseDrop := make(chan struct{})
	openReady := make(chan struct{})

	p, err := ListenLocal(func(_ context.Context) (net.Conn, error) {
		c1, c2 := net.Pipe()
		switch mode.Load() {
		case 0:
			go func() {
				defer c2.Close() //nolint:errcheck // net.Pipe cleanup
				buf := make([]byte, 256)
				_, _ = c2.Read(buf)
				close(releaseDrop)
				_, _ = io.Copy(io.Discard, c2)
			}()
			return &failingReadConn{
				Conn:        c1,
				failErr:     errors.New("received close frame: status = StatusGoingAway"),
				releaseFail: releaseDrop,
			}, nil
		case 1:
			go func() {
				defer c2.Close() //nolint:errcheck // net.Pipe cleanup
				_, _ = io.Copy(io.Discard, c2)
			}()
			return c1, nil
		default:
			go func() {
				defer c2.Close() //nolint:errcheck // net.Pipe cleanup
				buf := make([]byte, 256)
				_, _ = c2.Read(buf)
				close(openReady)
				_, _ = io.Copy(io.Discard, c2)
			}()
			return c1, nil
		}
	}, LocalProxyOptions{
		Listener:     prebound,
		ExpectedUser: "dev@example.com",
		OnError: func(e error) {
			errCh <- e
		},
	})
	if err != nil {
		_ = prebound.Close()
		t.Fatalf("ListenLocal with prebound listener failed: %v", err)
	}
	if p.Port() != boundPort {
		t.Fatalf("proxy port = %d, want prebound %d", p.Port(), boundPort)
	}
	serveCtx, cancelServe := context.WithCancel(context.Background())
	go p.Serve(serveCtx)

	// 2a. Unexpected remote drop reports once via OnError.
	mode.Store(0)
	cDrop, err := net.DialTimeout("tcp4", p.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cDrop.Write(buildStartupMessage("user\x00dev@example.com\x00\x00")); err != nil {
		t.Fatal(err)
	}
	select {
	case gotErr := <-errCh:
		if !strings.Contains(gotErr.Error(), "tunnel disconnected") || !strings.Contains(gotErr.Error(), "StatusGoingAway") {
			t.Fatalf("unexpected drop error: %v", gotErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for mid-session tunnel drop error")
	}
	_ = cDrop.Close()

	// 2b. Clean client disconnect must NOT invoke OnError.
	mode.Store(1)
	cClean, err := net.DialTimeout("tcp4", p.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cClean.Write(buildStartupMessage("user\x00dev@example.com\x00\x00")); err != nil {
		t.Fatal(err)
	}
	_ = cClean.(*net.TCPConn).CloseWrite()
	_, _ = io.ReadAll(cClean)
	_ = cClean.Close()

	// 2c. Graceful LocalProxy.Close() during active session must NOT invoke OnError.
	mode.Store(2)
	cOpen, err := net.DialTimeout("tcp4", p.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cOpen.Write(buildStartupMessage("user\x00dev@example.com\x00\x00")); err != nil {
		t.Fatal(err)
	}
	<-openReady
	cancelServe()
	if err := p.Close(); err != nil {
		t.Fatalf("proxy.Close failed: %v", err)
	}
	_ = cOpen.Close()

	select {
	case spurious := <-errCh:
		t.Fatalf("expected no OnError on clean disconnect or Close, got: %v", spurious)
	default:
	}
}

func TestKeepalivePingTimeoutSurfacesClearError(t *testing.T) {
	t.Parallel()

	const serviceURI = "https://gcpg-relay-ping-timeout.run.app"
	blackholeSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		accept := computeWSAcceptKey(r.Header.Get("Sec-WebSocket-Key"))
		raw, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer raw.Close() //nolint:errcheck // test cleanup
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n")
		_ = rw.Flush()
		// Never answer Ping frames.
		time.Sleep(3 * time.Second)
	}))
	defer blackholeSrv.Close()

	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		tok := buildTestJWT(t, auth.JWTClaims{
			Email:         "dev@example.com",
			EmailVerified: true,
			Aud:           "cid",
			Exp:           time.Now().Add(time.Hour).Unix(),
		})
		_ = json.MarshalWrite(w, map[string]any{"access_token": "a", "id_token": tok, "expires_in": 3600})
	}))
	defer tokenSrv.Close()

	creds, err := auth.ParseJSON([]byte(`{"type":"authorized_user","client_id":"cid","client_secret":"s","refresh_token":"r"}`), "mem", auth.Options{
		TokenURL: tokenSrv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}

	dialer, err := NewRelayDialer(RelayDialerConfig{
		ServiceURI:      serviceURI,
		CustomAudiences: []string{"cid"},
		Creds:           creds,
		HTTPClient:      runAppTransport(blackholeSrv),
		PingInterval:    30 * time.Millisecond,
		PongTimeout:     40 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer.Dial(context.Background(), "tcp", "10.0.1.3:5433")
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer conn.Close() //nolint:errcheck // test cleanup

	// Active Read allows keepaliveConn.canPingNow() to send a Ping, which times out
	// against the blackholed server and must surface a clear keepalive timeout error.
	buf := make([]byte, 16)
	_, readErr := conn.Read(buf)
	if readErr == nil || !strings.Contains(readErr.Error(), "WebSocket keepalive ping timed out") {
		t.Fatalf("expected keepalive ping timeout error, got %v", readErr)
	}
}

func TestConnectorAuthCredentialsSharesTokensAndQuotaProject(t *testing.T) {
	t.Parallel()

	var tokenHits atomic.Int32
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		tokenHits.Add(1)
		_ = json.MarshalWrite(w, map[string]any{"access_token": "shared-tok", "expires_in": 3600})
	}))
	defer tokenSrv.Close()

	userCreds, err := auth.ParseJSON([]byte(`{"type":"authorized_user","client_id":"cid","client_secret":"s","refresh_token":"r"}`), "mem", auth.Options{
		TokenURL: tokenSrv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Prime gcpg's auth cache (simulating DiscoverTarget).
	if _, _, err := userCreds.AccessToken(context.Background()); err != nil {
		t.Fatal(err)
	}

	apiCreds := newConnectorAuthCredentials(userCreds, "", "proj-target", auth.IDTokenSkewBuffer)
	loginCreds := newConnectorAuthCredentials(userCreds, cloudSQLLoginScope, "", connectorLoginMinValidity)

	apiTok, err := apiCreds.Token(context.Background())
	if err != nil || apiTok.Value != "shared-tok" {
		t.Fatalf("unexpected apiCreds token: tok=%+v err=%v", apiTok, err)
	}
	loginTok, err := loginCreds.Token(context.Background())
	if err != nil || loginTok.Value != "shared-tok" {
		t.Fatalf("unexpected loginCreds token: tok=%+v err=%v", loginTok, err)
	}
	if got := tokenHits.Load(); got != 1 {
		t.Fatalf("expected 1 total OAuth token exchange across gcpg + connector API + IAM login, got %d", got)
	}
	if qp, err := apiCreds.QuotaProjectID(context.Background()); err != nil || qp != "proj-target" {
		t.Fatalf("apiCreds.QuotaProjectID = (%q, %v), want (proj-target, nil)", qp, err)
	}
	if qp, err := loginCreds.QuotaProjectID(context.Background()); err != nil || qp != "" {
		t.Fatalf("loginCreds.QuotaProjectID = (%q, %v), want (\"\", nil)", qp, err)
	}

	// Verify NewConnectorDialer initializes both Cloud SQL and AlloyDB dialers cleanly without extra OAuth hits.
	relayDialer, err := NewRelayDialer(RelayDialerConfig{
		ServiceURI: "https://gcpg-relay-test.run.app",
		Creds:      userCreds,
	})
	if err != nil {
		t.Fatal(err)
	}
	sqlTarget, _ := uri.Parse("proj-target:us-west1:sql-1")
	sqlDialer, err := NewConnectorDialer(context.Background(), userCreds, relay.DiscoveredTarget{
		Target:       sqlTarget,
		Connectivity: relay.ModePSA,
	}, relayDialer)
	if err != nil {
		t.Fatalf("NewConnectorDialer(CloudSQL) failed: %v", err)
	}
	_ = sqlDialer.Close()

	adbTarget, _ := uri.Parse("projects/proj-target/locations/us-west1/clusters/c1/instances/primary")
	adbDialer, err := NewConnectorDialer(context.Background(), userCreds, relay.DiscoveredTarget{
		Target:       adbTarget,
		Connectivity: relay.ModePSA,
	}, relayDialer)
	if err != nil {
		t.Fatalf("NewConnectorDialer(AlloyDB) failed: %v", err)
	}
	_ = adbDialer.Close()
	if got := tokenHits.Load(); got != 1 {
		t.Fatalf("NewConnectorDialer triggered extra OAuth token exchanges: hits=%d, want 1", got)
	}
}
