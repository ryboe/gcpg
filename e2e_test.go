//go:build e2e

package gcpg_e2e_test

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ryboe/gcpg/internal/auth"
	"github.com/ryboe/gcpg/internal/cli"
)

type e2eConfig struct {
	cloudSQLURI string
	alloyDBURI  string
	subnet      string
	image       string
}

type e2eStatusEntry struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Ready  bool   `json:"ready"`
	Checks []struct {
		Name   string `json:"name"`
		OK     bool   `json:"ok"`
		Detail string `json:"detail"`
	} `json:"checks"`
}

type e2eRelayStatus struct {
	URI               string   `json:"uri"`
	Image             string   `json:"image"`
	Status            string   `json:"status"`
	InvokerIAMEnabled bool     `json:"invoker_iam_enabled"`
	CustomAudiences   []string `json:"custom_audiences"`
	AllowedTargets    []string `json:"allowed_targets"`
	ShadowingRules    []string `json:"shadowing_rules"`
}

func loadE2EConfig(t *testing.T) e2eConfig {
	t.Helper()
	cfg := e2eConfig{
		cloudSQLURI: strings.TrimSpace(os.Getenv("GCPG_E2E_CLOUDSQL_URI")),
		alloyDBURI:  strings.TrimSpace(os.Getenv("GCPG_E2E_ALLOYDB_URI")),
		subnet:      strings.TrimSpace(os.Getenv("GCPG_E2E_SUBNET")),
		image:       strings.TrimSpace(os.Getenv("GCPG_E2E_IMAGE")),
	}
	if cfg.cloudSQLURI == "" || cfg.alloyDBURI == "" || cfg.image == "" {
		t.Skip("set GCPG_E2E_CLOUDSQL_URI, GCPG_E2E_ALLOYDB_URI, GCPG_E2E_IMAGE (and optional GCPG_E2E_SUBNET) to run live E2E tests")
	}
	if _, err := exec.LookPath("psql"); err != nil {
		t.Fatalf("psql is required in PATH for E2E tests: %v", err)
	}
	return cfg
}

func runCLI(t *testing.T, ctx context.Context, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	app := cli.DefaultApp("e2e", "local")
	app.Stdin = strings.NewReader("")
	app.Stdout = &stdout
	app.Stderr = &stderr
	app.IsTTY = func() bool { return false }
	code := app.Run(ctx, args)
	return code, stdout.String(), stderr.String()
}

func TestLiveCloudSQLAndAlloyDBE2E(t *testing.T) {
	cfg := loadE2EConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	registerE2ETargets(t, ctx, cfgPath, cfg)

	relayDestroyed := false
	t.Cleanup(func() {
		if relayDestroyed {
			return
		}
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cleanCancel()
		_, _, _ = runCLI(t, cleanCtx, "--config", cfgPath, "relay", "destroy", "e2e-sql", "--force")
	})

	createAndVerifyIdempotentRelay(t, ctx, cfgPath, cfg)
	verifyAllStatusChecksReady(t, ctx, cfgPath)
	relayStatus := fetchRelayStatus(t, ctx, cfgPath)
	verifyLiveRelaySecurityControls(t, ctx, relayStatus)

	verifyConnectQuery(t, ctx, cfgPath, "e2e-sql", "cloudsql_ok")
	verifyConnectQuery(t, ctx, cfgPath, "e2e-alloy", "alloydb_ok")
	verifyProxyQuery(t, ctx, cfgPath, "e2e-sql", "proxy_sql_ok")
	verifyProxyQuery(t, ctx, cfgPath, "e2e-alloy", "proxy_alloy_ok")

	verifyRelayDestroySafetyAndTeardown(t, ctx, cfgPath)
	relayDestroyed = true
}

func registerE2ETargets(t *testing.T, ctx context.Context, cfgPath string, cfg e2eConfig) {
	t.Helper()
	code, _, stderr := runCLI(t, ctx, "--config", cfgPath, "config", "add", "e2e-sql", "--connection-uri", cfg.cloudSQLURI)
	if code != 0 {
		t.Fatalf("config add e2e-sql failed (code=%d): %s", code, stderr)
	}
	code, _, stderr = runCLI(t, ctx, "--config", cfgPath, "config", "add", "e2e-alloy", "--connection-uri", cfg.alloyDBURI)
	if code != 0 {
		t.Fatalf("config add e2e-alloy failed (code=%d): %s", code, stderr)
	}
}

func createAndVerifyIdempotentRelay(t *testing.T, ctx context.Context, cfgPath string, cfg e2eConfig) {
	t.Helper()
	createArgs := []string{"--config", cfgPath, "relay", "create", "e2e-sql", "--image", cfg.image}
	if cfg.subnet != "" {
		createArgs = append(createArgs, "--subnet", cfg.subnet)
	}
	code, stdout, stderr := runCLI(t, ctx, createArgs...)
	if code != 0 {
		t.Fatalf("relay create failed (code=%d):\nstdout=%s\nstderr=%s", code, stdout, stderr)
	}

	// Second run without --image or --subnet must preserve both the custom mirror
	// and the existing Direct VPC Egress subnet, reporting zero drift.
	reconcileArgs := []string{"--config", cfgPath, "relay", "create", "e2e-alloy"}
	code, stdout, stderr = runCLI(t, ctx, reconcileArgs...)
	if code != 0 {
		t.Fatalf("idempotent relay create failed (code=%d):\nstdout=%s\nstderr=%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "Verified (no drift)") {
		t.Fatalf("expected zero-drift reconciliation, got:\n%s", stdout)
	}
}

func verifyAllStatusChecksReady(t *testing.T, ctx context.Context, cfgPath string) {
	t.Helper()
	code, stdout, stderr := runCLI(t, ctx, "--config", cfgPath, "status", "--json")
	if code != 0 {
		t.Fatalf("status --json failed (code=%d):\nstdout=%s\nstderr=%s", code, stdout, stderr)
	}
	var entries []e2eStatusEntry
	if err := json.Unmarshal([]byte(stdout), &entries); err != nil {
		t.Fatalf("unmarshal status JSON: %v\n%s", err, stdout)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 status entries, got %d", len(entries))
	}
	for _, entry := range entries {
		if !entry.Ready {
			t.Fatalf("target %s not ready: %+v", entry.Name, entry.Checks)
		}
	}
}

func fetchRelayStatus(t *testing.T, ctx context.Context, cfgPath string) e2eRelayStatus {
	t.Helper()
	code, stdout, stderr := runCLI(t, ctx, "--config", cfgPath, "relay", "status", "e2e-sql", "--json")
	if code != 0 {
		t.Fatalf("relay status failed (code=%d): %s", code, stderr)
	}
	var rs e2eRelayStatus
	if err := json.Unmarshal([]byte(stdout), &rs); err != nil {
		t.Fatalf("unmarshal relay status JSON: %v\n%s", err, stdout)
	}
	if rs.Status != "READY" || !rs.InvokerIAMEnabled || len(rs.ShadowingRules) != 0 {
		t.Fatalf("unexpected relay status: %+v", rs)
	}
	return rs
}

func verifyLiveRelaySecurityControls(t *testing.T, ctx context.Context, relayStatus e2eRelayStatus) {
	t.Helper()
	relayURI := relayStatus.URI
	client := auth.NewSecureHTTPClient(15*time.Second, nil)

	// 1. Unauthenticated caller must be blocked at Google Frontend (403).
	unauthReq, err := http.NewRequestWithContext(ctx, http.MethodGet, relayURI+"/tunnel?host=169.254.169.254&port=3307", nil)
	if err != nil {
		t.Fatalf("build unauth request: %v", err)
	}
	unauthResp, err := client.Do(unauthReq)
	if err != nil {
		t.Fatalf("unauth request failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, unauthResp.Body)
	unauthResp.Body.Close() //nolint:errcheck // test response cleanup
	if unauthResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 on unauthenticated /tunnel, got %d", unauthResp.StatusCode)
	}

	// 2. Authenticated SSRF / disallowed-port / non-allowlisted target probes must be rejected.
	creds, err := auth.Load("", auth.Options{})
	if err != nil {
		t.Fatalf("load ADC credentials: %v", err)
	}
	idTok, err := creds.RelayIDToken(ctx, relayURI, relayStatus.CustomAudiences)
	if err != nil {
		t.Fatalf("mint ID token for relay probes: %v", err)
	}
	probes := []struct {
		host       string
		port       string
		wantStatus int
	}{
		{host: "169.254.169.254", port: "80", wantStatus: http.StatusBadRequest},
		{host: "10.0.1.3", port: "5432", wantStatus: http.StatusBadRequest},
		{host: "10.79.244.2", port: "22", wantStatus: http.StatusBadRequest},
		{host: "169.254.169.254", port: "3307", wantStatus: http.StatusForbidden},
		{host: "127.0.0.1", port: "3307", wantStatus: http.StatusForbidden},
		{host: "8.8.8.8", port: "3307", wantStatus: http.StatusForbidden},
		{host: "10.0.1.99", port: "5433", wantStatus: http.StatusForbidden},
	}
	for _, p := range probes {
		probeURL := fmt.Sprintf("%s/tunnel?host=%s&port=%s", relayURI, url.QueryEscape(p.host), url.QueryEscape(p.port))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
		if err != nil {
			t.Fatalf("build probe request: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+idTok)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("probe %s:%s failed: %v", p.host, p.port, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close() //nolint:errcheck // test response cleanup
		if resp.StatusCode != p.wantStatus {
			t.Fatalf("probe host=%q port=%q returned HTTP %d, want %d", p.host, p.port, resp.StatusCode, p.wantStatus)
		}
	}

	// 3. Allowlisted target without WS upgrade must return 426; cross-origin WS must return 403.
	if len(relayStatus.AllowedTargets) > 0 {
		allowHost, allowPort, err := net.SplitHostPort(relayStatus.AllowedTargets[0])
		if err != nil {
			t.Fatalf("split allowlisted target %q: %v", relayStatus.AllowedTargets[0], err)
		}
		allowURL := fmt.Sprintf("%s/tunnel?host=%s&port=%s", relayURI, url.QueryEscape(allowHost), url.QueryEscape(allowPort))

		plainReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, allowURL, nil)
		plainReq.Header.Set("Authorization", "Bearer "+idTok)
		plainResp, err := client.Do(plainReq)
		if err != nil {
			t.Fatalf("plain HTTP allowlisted probe failed: %v", err)
		}
		_, _ = io.Copy(io.Discard, plainResp.Body)
		plainResp.Body.Close() //nolint:errcheck // test response cleanup
		if plainResp.StatusCode != http.StatusUpgradeRequired {
			t.Fatalf("plain HTTP on allowlisted target returned HTTP %d, want 426", plainResp.StatusCode)
		}

		cswshReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, allowURL, nil)
		cswshReq.Header.Set("Authorization", "Bearer "+idTok)
		cswshReq.Header.Set("Connection", "Upgrade")
		cswshReq.Header.Set("Upgrade", "websocket")
		cswshReq.Header.Set("Sec-WebSocket-Version", "13")
		cswshReq.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
		cswshReq.Header.Set("Origin", "https://evil-attacker.example")
		cswshResp, err := client.Do(cswshReq)
		if err != nil {
			t.Fatalf("cross-origin WS allowlisted probe failed: %v", err)
		}
		_, _ = io.Copy(io.Discard, cswshResp.Body)
		cswshResp.Body.Close() //nolint:errcheck // test response cleanup
		if cswshResp.StatusCode != http.StatusForbidden {
			t.Fatalf("cross-origin WS on allowlisted target returned HTTP %d, want 403", cswshResp.StatusCode)
		}
	}
}

func verifyConnectQuery(t *testing.T, ctx context.Context, cfgPath, target, marker string) {
	t.Helper()
	query := fmt.Sprintf("SELECT '%s', current_user;", marker)
	code, stdout, stderr := runCLI(t, ctx, "--config", cfgPath, "connect", target, "--", "psql", "-tAc", query)
	if code != 0 {
		t.Fatalf("connect %s failed (code=%d):\nstdout=%s\nstderr=%s", target, code, stdout, stderr)
	}
	if !strings.Contains(stdout, marker+"|") {
		t.Fatalf("connect %s unexpected query output: %q", target, stdout)
	}
}

func verifyProxyQuery(t *testing.T, ctx context.Context, cfgPath, target, marker string) {
	t.Helper()
	port := pickUnusedLoopbackPort(t)
	proxyCtx, cancelProxy := context.WithCancel(ctx)
	defer cancelProxy()

	var stdout, stderr bytes.Buffer
	app := cli.DefaultApp("e2e", "local")
	app.Stdin = strings.NewReader("")
	app.Stdout = &stdout
	app.Stderr = &stderr
	app.IsTTY = func() bool { return false }

	done := make(chan int, 1)
	go func() {
		done <- app.Run(proxyCtx, []string{"--config", cfgPath, "proxy", target, "--port", fmt.Sprintf("%d", port)})
	}()

	waitForLoopbackPort(t, port, 15*time.Second)

	// Verify raw non-Postgres HTTP traffic is dropped locally by the proxy.
	httpClient := &http.Client{Timeout: 3 * time.Second}
	if resp, err := httpClient.Get(fmt.Sprintf("http://127.0.0.1:%d/", port)); err == nil {
		resp.Body.Close() //nolint:errcheck // test response cleanup
		t.Fatalf("expected non-Postgres HTTP request to proxy port %d to be rejected, got HTTP %d", port, resp.StatusCode)
	}

	// Verify psql with sslmode=prefer works through local SSLRequest -> 'N' interception.
	creds, err := auth.Load("", auth.Options{})
	if err != nil {
		t.Fatalf("load ADC for proxy user: %v", err)
	}
	principal, err := creds.ResolvePrincipal(ctx)
	if err != nil {
		t.Fatalf("resolve caller principal: %v", err)
	}
	connStr := fmt.Sprintf("host=127.0.0.1 port=%d user=%s dbname=postgres sslmode=prefer", port, principal.PGUser)
	cmd := exec.CommandContext(ctx, "psql", connStr, "-tAc", fmt.Sprintf("SELECT '%s', current_user;", marker))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("psql via proxy %s failed: %v\noutput=%s\nproxy_stderr=%s", target, err, string(out), stderr.String())
	}
	if !strings.Contains(string(out), marker+"|") {
		t.Fatalf("psql via proxy %s unexpected output: %q", target, string(out))
	}

	cancelProxy()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("proxy %s exited with %d on shutdown: %s", target, code, stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for proxy %s shutdown", target)
	}
}

func verifyRelayDestroySafetyAndTeardown(t *testing.T, ctx context.Context, cfgPath string) {
	t.Helper()
	// Non-TTY destroy without --force MUST fail safely.
	code, _, stderr := runCLI(t, ctx, "--config", cfgPath, "relay", "destroy", "e2e-sql")
	if code == 0 || !strings.Contains(stderr, "--force") {
		t.Fatalf("expected safe refusal without --force on non-TTY stdin, code=%d stderr=%q", code, stderr)
	}

	// Teardown with --force MUST delete relay + VPC firewalls cleanly.
	code, stdout, stderr := runCLI(t, ctx, "--config", cfgPath, "relay", "destroy", "e2e-sql", "--force")
	if code != 0 {
		t.Fatalf("relay destroy --force failed (code=%d):\nstdout=%s\nstderr=%s", code, stdout, stderr)
	}
}

func pickUnusedLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve loopback port: %v", err)
	}
	defer ln.Close() //nolint:errcheck // ephemeral port probe cleanup
	return ln.Addr().(*net.TCPAddr).Port
}

func waitForLoopbackPort(t *testing.T, port int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("proxy did not start listening on %s within %s", addr, timeout)
}
