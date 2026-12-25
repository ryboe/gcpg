package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func makeTestJWT(t *testing.T, claims JWTClaims) string {
	t.Helper()
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	payload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	sig := base64.RawURLEncoding.EncodeToString([]byte("test-signature"))
	return hdr + "." + payload + "." + sig
}

func makeTestSAJSON(t *testing.T, email, tokenURI string) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	raw, err := json.Marshal(map[string]string{
		"type":           "service_account",
		"client_email":   email,
		"private_key":    string(pemBytes),
		"private_key_id": "kid-1",
		"token_uri":      tokenURI,
		"project_id":     "proj-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestValidateRelayURI(t *testing.T) {
	t.Parallel()

	if _, err := ValidateRelayURI("https://gcpg-relay-vpc-abc.a.run.app"); err != nil {
		t.Fatalf("expected valid run.app URI, got %v", err)
	}
	for _, bad := range []string{
		"",
		"http://gcpg-relay-vpc.a.run.app",
		"https://evil.example.com",
		"https://run.app",
		"https://.run.app",
		"https://user:pass@gcpg-relay.a.run.app",
		"https://gcpg-relay.a.run.app?foo=bar",
		"https://gcpg-relay.a.run.app#frag",
	} {
		if _, err := ValidateRelayURI(bad); err == nil {
			t.Errorf("ValidateRelayURI(%q) succeeded, expected error", bad)
		}
	}
}

func TestCredentialFilePermissionWarningAndRejectImpersonated(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	impersonated := filepath.Join(dir, "imp.json")
	if err := os.WriteFile(impersonated, []byte(`{"type":"impersonated_service_account"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(impersonated, Options{}); err == nil || !strings.Contains(err.Error(), "impersonated_service_account") {
		t.Fatalf("expected impersonated rejection, got %v", err)
	}

	loose := filepath.Join(dir, "adc.json")
	adcBody := `{"type":"authorized_user","client_id":"cid-1","client_secret":"sec-1","refresh_token":"rt-1","quota_project_id":"old-proj"}`
	if err := os.WriteFile(loose, []byte(adcBody), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o644); err != nil {
		t.Fatal(err)
	}
	creds, err := Load(loose, Options{})
	if err != nil {
		t.Fatalf("Load loose file failed: %v", err)
	}
	if creds.PermissionWarning == "" || !strings.Contains(creds.PermissionFixCmd, "chmod 600") {
		t.Fatalf("expected non-blocking chmod 600 warning, got warn=%q fix=%q", creds.PermissionWarning, creds.PermissionFixCmd)
	}

	overridden, err := creds.JSONWithQuotaProject("target-proj")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(overridden), `"target-proj"`) || strings.Contains(string(overridden), `"old-proj"`) {
		t.Fatalf("quota_project_id not overridden: %s", string(overridden))
	}
}

func TestAuthorizedUserIDTokenSingleflightAndValidation(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_800_000_000, 0)
	var tokenHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			tokenHits.Add(1)
			time.Sleep(30 * time.Millisecond)
			idTok := makeTestJWT(t, JWTClaims{
				Email:         "dev@example.com",
				EmailVerified: true,
				Aud:           "custom-cid",
				Exp:           now.Add(time.Hour).Unix(),
			})
			_ = json.MarshalWrite(w, map[string]any{
				"access_token": "acc-123",
				"id_token":     idTok,
				"expires_in":   3600,
			})
		case "/userinfo":
			if r.Header.Get("Authorization") != "Bearer acc-123" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.MarshalWrite(w, map[string]any{
				"email":          "dev@example.com",
				"email_verified": true,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	adc := `{"type":"authorized_user","client_id":"custom-cid","client_secret":"sec","refresh_token":"rt"}`
	creds, err := ParseJSON([]byte(adc), "mem", Options{
		TokenURL:    srv.URL + "/token",
		UserinfoURL: srv.URL + "/userinfo",
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Fire 10 concurrent RelayIDToken calls and confirm singleflight fires only 1 refresh.
	const workers = 10
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok, err := creds.RelayIDToken(context.Background(), "https://gcpg-relay-vpc.a.run.app", []string{"custom-cid"})
			if err != nil {
				errs <- err
				return
			}
			if tok == "" {
				errs <- errors.New("empty token")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent RelayIDToken error: %v", err)
	}
	if hits := tokenHits.Load(); hits != 1 {
		t.Fatalf("expected exactly 1 /token refresh under concurrent proxy dials, got %d", hits)
	}

	// Mismatched customAudiences must fail cleanly.
	if _, err := creds.RelayIDToken(context.Background(), "https://gcpg-relay-vpc.a.run.app", []string{"other-cid"}); err == nil {
		t.Fatal("expected audience mismatch error")
	}

	// ResolvePrincipal uses Authorization: Bearer header.
	principal, err := creds.ResolvePrincipal(context.Background())
	if err != nil || principal.Email != "dev@example.com" || principal.PGUser != "dev@example.com" {
		t.Fatalf("unexpected principal: %+v err=%v", principal, err)
	}
}

func TestServiceAccountJWTExchangeAndRedirectBlocking(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_800_000_000, 0)
	serviceURI := "https://gcpg-relay-vpc.a.run.app"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			if err := r.ParseForm(); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			idTok := makeTestJWT(t, JWTClaims{
				Sub: "bot@proj-a.iam.gserviceaccount.com",
				Aud: serviceURI,
				Exp: now.Add(time.Hour).Unix(),
			})
			_ = json.MarshalWrite(w, map[string]any{
				"id_token":   idTok,
				"expires_in": 3600,
			})
		case "/redirect":
			http.Redirect(w, r, "https://attacker.example/steal", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	saRaw := makeTestSAJSON(t, "bot@proj-a.iam.gserviceaccount.com", "https://oauth2.googleapis.com/token")
	creds, err := ParseJSON(saRaw, "sa.json", Options{
		TokenURL: srv.URL + "/token",
		Now:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	principal, err := creds.ResolvePrincipal(context.Background())
	if err != nil || principal.PGUser != "bot@proj-a.iam" {
		t.Fatalf("unexpected SA principal: %+v err=%v", principal, err)
	}

	tok, err := creds.RelayIDToken(context.Background(), serviceURI, nil)
	if err != nil || tok == "" {
		t.Fatalf("SA RelayIDToken failed: %v", err)
	}

	// Verify CheckRedirect fails closed on HTTP 3xx.
	client := NewSecureHTTPClient(5*time.Second, nil)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/redirect", nil)
	req.Header.Set("Authorization", "Bearer secret-tok")
	_, err = client.Do(req)
	if !errors.Is(err, ErrRedirectBlocked) {
		t.Fatalf("expected ErrRedirectBlocked on HTTP 3xx, got %v", err)
	}
}

func TestSingleflightLeaderCancelIsolationSAKeyCheckAndQuotaStripping(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_900_000_000, 0)

	// 1. Leader cancellation must NOT poison coalesced waiters, and
	// ResolvePrincipal + VerifyIDTokenMintable must share a single /token refresh.
	inToken := make(chan struct{})
	releaseToken := make(chan struct{})
	var tokenHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenHits.Add(1)
		select {
		case <-inToken:
		default:
			close(inToken)
		}
		<-releaseToken
		idTok := makeTestJWT(t, JWTClaims{
			Email:         "dev@example.com",
			EmailVerified: true,
			Aud:           "cid-1",
			Exp:           now.Add(time.Hour).Unix(),
		})
		_ = json.MarshalWrite(w, map[string]any{
			"access_token": "acc-ok",
			"id_token":     idTok,
			"expires_in":   3600,
		})
	}))
	defer srv.Close()

	rawADC := []byte(`{"type":"authorized_user","client_id":"cid-1","client_secret":"s","refresh_token":"r"}`)
	creds, err := ParseJSON(rawADC, "adc.json", Options{
		TokenURL:   srv.URL,
		HTTPClient: srv.Client(),
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderErr := make(chan error, 1)
	go func() {
		_, _, err := creds.AccessToken(leaderCtx)
		leaderErr <- err
	}()
	<-inToken

	waiterTok := make(chan string, 1)
	waiterErr := make(chan error, 1)
	go func() {
		tok, _, err := creds.AccessToken(context.Background())
		waiterTok <- tok
		waiterErr <- err
	}()
	time.Sleep(20 * time.Millisecond)
	cancelLeader()
	close(releaseToken)

	if err := <-leaderErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected leader context.Canceled, got %v", err)
	}
	if err := <-waiterErr; err != nil {
		t.Fatalf("leader cancel poisoned non-canceled waiter: %v", err)
	}
	if tok := <-waiterTok; tok != "acc-ok" {
		t.Fatalf("unexpected waiter token %q", tok)
	}

	// VerifyIDTokenMintable must reuse cachedID populated by AccessToken (zero extra /token hit).
	if _, err := creds.VerifyIDTokenMintable(context.Background()); err != nil {
		t.Fatalf("VerifyIDTokenMintable failed: %v", err)
	}
	if got := tokenHits.Load(); got != 1 {
		t.Fatalf("expected 1 /token hit total, got %d", got)
	}

	// 2. Service account VerifyIDTokenMintable must fail against a rejecting/unreachable OAuth endpoint.
	saRaw := makeTestSAJSON(t, "revoked@proj.iam.gserviceaccount.com", "https://oauth2.googleapis.com/token")
	saWithQuota := strings.Replace(string(saRaw), `"type":"service_account"`, `"type":"service_account","quota_project_id":"stale-proj"`, 1)
	saCreds, err := ParseJSON([]byte(saWithQuota), "sa.json", Options{
		TokenURL: "http://127.0.0.1:1/dead",
		Now:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := saCreds.VerifyIDTokenMintable(context.Background()); err == nil {
		t.Fatal("expected revoked/unreachable SA key to fail VerifyIDTokenMintable")
	}

	// 3. JSONWithQuotaProject strips stale quota_project_id from service_account JSON.
	cleaned, err := saCreds.JSONWithQuotaProject("target-proj")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cleaned), "quota_project_id") {
		t.Fatalf("expected stale quota_project_id stripped from SA JSON, got %s", string(cleaned))
	}

	// 4. Non-https token_uri on service_account is rejected; authorized_user ignores token_uri.
	httpSA := makeTestSAJSON(t, "bot@proj.iam.gserviceaccount.com", "http://insecure.example/token")
	if _, err := ParseJSON(httpSA, "sa.json", Options{}); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Fatalf("expected http:// service_account token_uri rejection, got %v", err)
	}
	adcWithTokenURI := []byte(`{"type":"authorized_user","client_id":"cid-1","client_secret":"s","refresh_token":"r","token_uri":"http://evil.example/token"}`)
	adcCreds, err := ParseJSON(adcWithTokenURI, "adc.json", Options{})
	if err != nil {
		t.Fatalf("authorized_user parse failed: %v", err)
	}
	if adcCreds.tokenURL != DefaultTokenURL {
		t.Fatalf("authorized_user unexpectedly honored token_uri: got %q, want %q", adcCreds.tokenURL, DefaultTokenURL)
	}

	// 5. FIFO at credentials path must be rejected immediately without blocking (O_NONBLOCK).
	fifoPath := filepath.Join(t.TempDir(), "cred.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if _, err := Load(fifoPath, Options{}); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("expected non-regular file rejection for FIFO credential path, got %v", err)
	}
}

func TestResolveCredentialPathPrecedence(t *testing.T) {
	t.Parallel()

	fakeHome := func() (string, error) { return "/home/alice", nil }
	envAll := func(k string) string {
		switch k {
		case "GOOGLE_APPLICATION_CREDENTIALS":
			return "~/env-sa.json"
		case "CLOUDSDK_CONFIG":
			return "~/custom-gcloud"
		default:
			return ""
		}
	}
	envGcloud := func(k string) string {
		if k == "CLOUDSDK_CONFIG" {
			return "~/custom-gcloud"
		}
		return ""
	}
	envEmpty := func(string) string { return "" }

	if got, err := resolveCredentialPath("~/cfg.json", envAll, fakeHome); err != nil || got != "/home/alice/env-sa.json" {
		t.Fatalf("GOOGLE_APPLICATION_CREDENTIALS precedence failed: got %q err=%v", got, err)
	}
	if got, err := resolveCredentialPath("~/cfg.json", envGcloud, fakeHome); err != nil || got != "/home/alice/cfg.json" {
		t.Fatalf("config credentials_path precedence failed: got %q err=%v", got, err)
	}
	if got, err := resolveCredentialPath("", envGcloud, fakeHome); err != nil || got != "/home/alice/custom-gcloud/application_default_credentials.json" {
		t.Fatalf("CLOUDSDK_CONFIG precedence failed: got %q err=%v", got, err)
	}
	if got, err := resolveCredentialPath("", envEmpty, fakeHome); err != nil || got != "/home/alice/.config/gcloud/application_default_credentials.json" {
		t.Fatalf("default ADC path failed: got %q err=%v", got, err)
	}
	if got, err := resolveCredentialPathWithDefault("", "/tmp/fake-adc.json", envGcloud, fakeHome); err != nil || got != "/tmp/fake-adc.json" {
		t.Fatalf("DefaultADCPath override failed: got %q err=%v", got, err)
	}
	if got, err := resolveCredentialPathWithDefault("~/cfg.json", "/tmp/fake-adc.json", envGcloud, fakeHome); err != nil || got != "/home/alice/cfg.json" {
		t.Fatalf("config credentials_path must take precedence over DefaultADCPath: got %q err=%v", got, err)
	}
	if got, err := resolveCredentialPathWithDefault("~/cfg.json", "/tmp/fake-adc.json", envAll, fakeHome); err != nil || got != "/home/alice/env-sa.json" {
		t.Fatalf("GOOGLE_APPLICATION_CREDENTIALS must take precedence over DefaultADCPath: got %q err=%v", got, err)
	}
}

func TestTokenRefreshRejectsMalformed200AndDoesNotServeStaleCachedTokens(t *testing.T) {
	t.Parallel()

	var currentNow time.Time
	var mu sync.Mutex
	setNow := func(ts time.Time) {
		mu.Lock()
		currentNow = ts
		mu.Unlock()
	}
	getNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return currentNow
	}

	base := time.Unix(1700000000, 0)
	setNow(base)

	var mode atomic.Int32 // 0 = valid initial, 1 = malformed 200 HTML, 2 = 200 empty JSON, 3 = 200 access_token only (no id_token)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch mode.Load() {
		case 0:
			idTok := makeTestJWT(t, JWTClaims{
				Email:         "alice@example.com",
				EmailVerified: true,
				Aud:           "cid-1",
				Exp:           base.Add(time.Hour).Unix(),
			})
			_ = json.MarshalWrite(w, map[string]any{
				"access_token": "acc-initial",
				"id_token":     idTok,
				"expires_in":   3600,
			})
		case 1:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html>proxy error</html>"))
		case 2:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		case 3:
			_ = json.MarshalWrite(w, map[string]any{
				"access_token": "acc-fresh",
				"expires_in":   3600,
			})
		}
	}))
	defer srv.Close()

	raw := []byte(`{"type":"authorized_user","client_id":"cid-1","client_secret":"sec","refresh_token":"rt"}`)
	creds, err := ParseJSON(raw, "adc.json", Options{
		TokenURL: srv.URL,
		Now:      getNow,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Populate initial cache cleanly.
	tok, _, err := creds.AccessToken(context.Background())
	if err != nil || tok != "acc-initial" {
		t.Fatalf("initial AccessToken failed: tok=%q err=%v", tok, err)
	}

	// Advance clock past expiry so next calls must refresh.
	setNow(base.Add(2 * time.Hour))

	// 1. Malformed HTTP 200 response must fail (not silently return stale acc-initial).
	mode.Store(1)
	if gotTok, _, err := creds.AccessToken(context.Background()); err == nil || !strings.Contains(err.Error(), "parse OAuth token response") {
		t.Fatalf("expected parse error on malformed 200 body, got tok=%q err=%v", gotTok, err)
	}

	// 2. Empty HTTP 200 JSON must fail (not silently return stale acc-initial).
	mode.Store(2)
	if gotTok, _, err := creds.AccessToken(context.Background()); err == nil || !strings.Contains(err.Error(), "empty access_token") {
		t.Fatalf("expected empty access_token error, got tok=%q err=%v", gotTok, err)
	}

	// 3. HTTP 200 with access_token only (missing id_token) must report missing id_token,
	//    NOT fall back to the stale expired cached id_token.
	mode.Store(3)
	if _, err := creds.RelayIDToken(context.Background(), "https://relay.run.app", []string{"cid-1"}); err == nil || !strings.Contains(err.Error(), "did not include an id_token") {
		t.Fatalf("expected missing id_token error, got %v", err)
	}
	if gotTok, _, err := creds.AccessToken(context.Background()); err != nil || gotTok != "acc-fresh" {
		t.Fatalf("expected fresh access_token from cache, got tok=%q err=%v", gotTok, err)
	}
}

func TestResolvePrincipalSingleflightAndLeaderCancelIsolation(t *testing.T) {
	t.Parallel()

	now := time.Unix(1700000000, 0)
	var userinfoHits atomic.Int32
	inUserinfo := make(chan struct{})
	releaseUserinfo := make(chan struct{})

	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.MarshalWrite(w, map[string]any{
			"access_token": "acc-ok",
			"expires_in":   3600,
		})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, _ *http.Request) {
		if userinfoHits.Add(1) == 1 {
			close(inUserinfo)
			<-releaseUserinfo
		}
		_ = json.MarshalWrite(w, map[string]any{
			"email":          "alice@example.com",
			"email_verified": true,
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	raw := []byte(`{"type":"authorized_user","client_id":"cid-1","client_secret":"sec","refresh_token":"rt"}`)
	creds, err := ParseJSON(raw, "adc.json", Options{
		TokenURL:    srv.URL + "/token",
		UserinfoURL: srv.URL + "/userinfo",
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderErr := make(chan error, 1)
	go func() {
		_, err := creds.ResolvePrincipal(leaderCtx)
		leaderErr <- err
	}()
	<-inUserinfo

	const waiters = 4
	waiterResults := make(chan PrincipalInfo, waiters)
	waiterErrs := make(chan error, waiters)
	for range waiters {
		go func() {
			info, err := creds.ResolvePrincipal(context.Background())
			waiterResults <- info
			waiterErrs <- err
		}()
	}
	time.Sleep(20 * time.Millisecond)
	cancelLeader()
	close(releaseUserinfo)

	if err := <-leaderErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected leader context.Canceled, got %v", err)
	}
	for range waiters {
		if err := <-waiterErrs; err != nil {
			t.Fatalf("leader cancel poisoned waiter: %v", err)
		}
		if info := <-waiterResults; info.Email != "alice@example.com" {
			t.Fatalf("unexpected waiter principal: %+v", info)
		}
	}
	if got := userinfoHits.Load(); got != 1 {
		t.Fatalf("expected 1 singleflight /userinfo call across leader + %d waiters, got %d", waiters, got)
	}
}

func FuzzParseJWTClaims(f *testing.F) {
	f.Add("eyJhbGciOiJSUzI1NiJ9.eyJhdWQiOiJjaWQiLCJlbWFpbF92ZXJpZmllZCI6dHJ1ZSwiZXhwIjoxOTAwMDAwMDAwfQ.sig")
	f.Add("not.a.jwt")
	f.Add("")
	f.Fuzz(func(_ *testing.T, tok string) {
		_, _ = ParseJWTClaims(tok)
	})
}
