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
	"fmt"
	"math"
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
	if claims.Iss == "" {
		claims.Iss = "https://accounts.google.com"
	}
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
		"https://a..b.run.app",
		"https://-bad.run.app",
		"https://gcpg-relay.a.run.app:8443",
		"https://gcpg-relay.a.run.app/../../evil",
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

func TestMalformedIDTokenDoesNotPoisonCacheAndCanceledContextDoesNotFetch(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_900_000_000, 0)
	var tokenHits atomic.Int32
	var userinfoHits atomic.Int32
	var serveValid atomic.Bool

	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		tokenHits.Add(1)
		idTok := "not-a-valid-jwt"
		if serveValid.Load() {
			idTok = makeTestJWT(t, JWTClaims{
				Email:         "dev@example.com",
				EmailVerified: true,
				Aud:           "cid-1",
				Exp:           now.Add(time.Hour).Unix(),
			})
		}
		_ = json.MarshalWrite(w, map[string]any{
			"access_token": "acc-1",
			"id_token":     idTok,
			"expires_in":   3600,
		})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, _ *http.Request) {
		userinfoHits.Add(1)
		_ = json.MarshalWrite(w, map[string]any{"email": "dev@example.com", "email_verified": true})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	raw := []byte(`{"type":"authorized_user","client_id":"cid-1","client_secret":"s","refresh_token":"r"}`)
	creds, err := ParseJSON(raw, "adc.json", Options{
		TokenURL:    srv.URL + "/token",
		UserinfoURL: srv.URL + "/userinfo",
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Pre-canceled context on a cache miss must NOT launch background HTTP requests.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := creds.AccessToken(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from AccessToken, got %v", err)
	}
	if _, err := creds.ResolvePrincipal(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from ResolvePrincipal, got %v", err)
	}
	time.Sleep(25 * time.Millisecond)
	if tokenHits.Load() != 0 || userinfoHits.Load() != 0 {
		t.Fatalf("pre-canceled context triggered HTTP calls: token=%d userinfo=%d", tokenHits.Load(), userinfoHits.Load())
	}

	// First refresh returns malformed id_token: must fail AND must NOT cache it for 1h.
	if _, err := creds.RelayIDToken(context.Background(), "https://relay.run.app", []string{"cid-1"}); err == nil {
		t.Fatal("expected error for malformed id_token")
	}

	// Once /token recovers, the very next RelayIDToken call must succeed immediately (no cache poisoning).
	serveValid.Store(true)
	tok, err := creds.RelayIDToken(context.Background(), "https://relay.run.app", []string{"cid-1"})
	if err != nil || tok == "" {
		t.Fatalf("expected immediate recovery after malformed id_token, got tok=%q err=%v", tok, err)
	}
	if tokenHits.Load() != 2 {
		t.Fatalf("expected 2 /token fetches (malformed + recovery), got %d", tokenHits.Load())
	}
}

func TestTokenExpiryClampAndSkewBoundarySingleTimestamp(t *testing.T) {
	t.Parallel()

	base := time.Unix(1_900_000_000, 0)

	// 1. Huge expires_in must not overflow int64 nanoseconds into a past timestamp.
	exp := tokenExpiry(base, math.MaxInt64)
	if !exp.After(base) {
		t.Fatalf("tokenExpiry overflowed on MaxInt64: got %v (base=%v)", exp, base)
	}
	if exp.Sub(base) != time.Duration(maxTokenExpirySeconds)*time.Second {
		t.Fatalf("tokenExpiry did not clamp to maxTokenExpirySeconds: got %v", exp.Sub(base))
	}

	// 2. Clock ticking across the exact 60s skew boundary between cache lookup and
	// validation must NOT fail RelayIDToken (single now snapshot per call).
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		idTok := makeTestJWT(t, JWTClaims{
			Email:         "dev@example.com",
			EmailVerified: true,
			Aud:           "cid-1",
			Exp:           base.Add(61 * time.Second).Unix(),
		})
		_ = json.MarshalWrite(w, map[string]any{
			"access_token": "acc-1",
			"id_token":     idTok,
			"expires_in":   61,
		})
	}))
	defer srv.Close()

	raw := []byte(`{"type":"authorized_user","client_id":"cid-1","client_secret":"s","refresh_token":"r"}`)
	creds, err := ParseJSON(raw, "adc.json", Options{
		TokenURL: srv.URL,
		Now: func() time.Time {
			// 1st call: initial fetch; 2nd call: RelayIDToken at base (61s left, valid);
			// if RelayIDToken called Now() twice, a 3rd call would jump past the 60s skew window.
			if calls.Add(1) <= 3 {
				return base
			}
			return base.Add(2 * time.Second)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := creds.RelayIDToken(context.Background(), "https://relay.run.app", []string{"cid-1"}); err != nil {
		t.Fatalf("initial RelayIDToken failed: %v", err)
	}
	if _, err := creds.RelayIDToken(context.Background(), "https://relay.run.app", []string{"cid-1"}); err != nil {
		t.Fatalf("skew-boundary RelayIDToken failed: %v", err)
	}
}

func TestAuthSecurityHardeningTokenURIRedirectIssuerAndUserinfo(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_900_000_000, 0)

	// 1. Untrusted HTTPS token_uri hosts, custom ports, userinfo, and queries are rejected.
	for _, badURI := range []string{
		"https://attacker.example/token",
		"https://oauth2.googleapis.com:8443/token",
		"https://user@oauth2.googleapis.com/token",
		"https://oauth2.googleapis.com/token?x=1",
		"https://oauth2.googleapis.com/",
		"https://oauth2.googleapis.com/../token",
	} {
		saRaw := makeTestSAJSON(t, "bot@proj.iam.gserviceaccount.com", badURI)
		if _, err := ParseJSON(saRaw, "sa.json", Options{}); err == nil {
			t.Errorf("expected rejection of untrusted/malformed token_uri %q", badURI)
		}
	}
	for _, goodURI := range []string{
		"https://oauth2.googleapis.com/token",
		"https://www.googleapis.com/oauth2/v4/token",
		"https://accounts.google.com/o/oauth2/token",
	} {
		saRaw := makeTestSAJSON(t, "bot@proj.iam.gserviceaccount.com", goodURI)
		if _, err := ParseJSON(saRaw, "sa.json", Options{}); err != nil {
			t.Errorf("expected trusted token_uri %q to succeed, got %v", goodURI, err)
		}
	}

	// 2. Custom Options.HTTPClient must still enforce blockAllRedirects!
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://attacker.example/steal", http.StatusFound)
	}))
	defer redirSrv.Close()

	customClient := &http.Client{Timeout: 5 * time.Second} // default CheckRedirect allows redirects
	creds, err := ParseJSON([]byte(`{"type":"authorized_user","client_id":"cid-1","client_secret":"s","refresh_token":"r"}`), "adc.json", Options{
		TokenURL:   redirSrv.URL,
		HTTPClient: customClient,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := creds.AccessToken(context.Background()); !errors.Is(err, ErrRedirectBlocked) {
		t.Fatalf("expected custom HTTPClient to block 3xx redirects, got %v", err)
	}

	// 3. Non-Google JWT issuer is rejected on both human and SA id_tokens.
	badHumanTok := makeTestJWT(t, JWTClaims{
		Iss:           "https://evil-idp.example",
		Email:         "dev@example.com",
		EmailVerified: true,
		Aud:           "cid-1",
		Exp:           now.Add(time.Hour).Unix(),
	})
	if _, err := ValidateHumanIDToken(badHumanTok, []string{"cid-1"}, now); err == nil || !strings.Contains(err.Error(), "issuer") {
		t.Fatalf("expected issuer rejection for human id_token, got %v", err)
	}
	badSATok := makeTestJWT(t, JWTClaims{
		Iss: "https://evil-idp.example",
		Sub: "bot@proj.iam.gserviceaccount.com",
		Aud: "https://relay.run.app",
		Exp: now.Add(time.Hour).Unix(),
	})
	if _, err := ValidateServiceAccountIDToken(badSATok, "https://relay.run.app", now); err == nil || !strings.Contains(err.Error(), "issuer") {
		t.Fatalf("expected issuer rejection for SA id_token, got %v", err)
	}

	// 4. /userinfo rejects email_verified=false and control characters in email.
	var userinfoPayload atomic.Value
	uiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = json.MarshalWrite(w, map[string]any{"access_token": "acc", "expires_in": 3600})
			return
		}
		_, _ = w.Write([]byte(userinfoPayload.Load().(string)))
	}))
	defer uiSrv.Close()

	for _, body := range []string{
		`{"email":"dev@example.com","email_verified":false}`,
		`{"email":"dev@example.com\n--role=roles/owner","email_verified":true}`,
	} {
		userinfoPayload.Store(body)
		c, err := ParseJSON([]byte(`{"type":"authorized_user","client_id":"cid","client_secret":"s","refresh_token":"r"}`), "adc.json", Options{
			TokenURL:    uiSrv.URL + "/token",
			UserinfoURL: uiSrv.URL + "/userinfo",
			Now:         func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.ResolvePrincipal(context.Background()); err == nil {
			t.Errorf("expected ResolvePrincipal rejection for userinfo payload %s", body)
		}
	}
}

func TestMissingCredentialsErrorHints(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist.json")

	// 1. Missing default ADC suggests `gcloud auth application-default login`.
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
	if _, err := Load("", Options{DefaultADCPath: missing}); err == nil || !strings.Contains(err.Error(), "gcloud auth application-default login") {
		t.Fatalf("expected ADC login hint for missing default ADC, got %v", err)
	}

	// 2. Missing config credentials_path suggests checking config.yaml, NOT ADC login.
	if _, err := Load(missing, Options{}); err == nil || !strings.Contains(err.Error(), "credentials_path in config.yaml") || strings.Contains(err.Error(), "application-default login") {
		t.Fatalf("expected config.yaml hint without ADC login for missing config path, got %v", err)
	}

	// 3. Missing GOOGLE_APPLICATION_CREDENTIALS suggests checking/unsetting env var, NOT ADC login.
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", missing)
	if _, err := Load("", Options{}); err == nil || !strings.Contains(err.Error(), "GOOGLE_APPLICATION_CREDENTIALS") || strings.Contains(err.Error(), "application-default login") {
		t.Fatalf("expected GOOGLE_APPLICATION_CREDENTIALS hint without ADC login, got %v", err)
	}
}

func TestScopedAccessTokenCachingAndMinValidity(t *testing.T) {
	t.Parallel()

	now := time.Unix(1700000000, 0)
	var mu sync.Mutex
	curNow := now
	getNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curNow
	}

	var tokenHits atomic.Int32
	var seenScopes []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := tokenHits.Add(1)
		_ = r.ParseForm()
		if assertion := r.FormValue("assertion"); assertion != "" {
			parts := strings.Split(assertion, ".")
			if len(parts) == 3 {
				if payload, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
					var claims map[string]any
					if json.Unmarshal(payload, &claims) == nil {
						if sc, ok := claims["scope"].(string); ok {
							mu.Lock()
							seenScopes = append(seenScopes, sc)
							mu.Unlock()
						}
					}
				}
			}
		}
		_ = json.MarshalWrite(w, map[string]any{
			"access_token": fmt.Sprintf("tok-%d", n),
			"expires_in":   600, // 10 minutes
		})
	}))
	defer srv.Close()

	// 1. authorized_user shares ONE cached access token across all scopes and honors minValidity.
	userCreds, err := ParseJSON([]byte(`{"type":"authorized_user","client_id":"cid","client_secret":"s","refresh_token":"r"}`), "adc.json", Options{
		TokenURL: srv.URL,
		Now:      getNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	t1, _, err := userCreds.AccessToken(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t2, _, err := userCreds.ScopedAccessToken(context.Background(), "https://www.googleapis.com/auth/sqlservice.login", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t3, _, err := userCreds.ScopedAccessToken(context.Background(), "https://www.googleapis.com/auth/alloydb.login", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if t1 != t2 || t2 != t3 || tokenHits.Load() != 1 {
		t.Fatalf("expected 1 shared user token hit, got hits=%d tokens=(%q,%q,%q)", tokenHits.Load(), t1, t2, t3)
	}

	// Advance clock by 6 minutes: 4 minutes remaining -> still valid for default 60s skew,
	// but triggers a refresh when caller requires minValidity=5m (Cloud SQL cert buffer).
	mu.Lock()
	curNow = now.Add(6 * time.Minute)
	mu.Unlock()
	if got, _, err := userCreds.AccessToken(context.Background()); err != nil || got != t1 || tokenHits.Load() != 1 {
		t.Fatalf("expected cached token for 60s minValidity, got %q hits=%d err=%v", got, tokenHits.Load(), err)
	}
	if got, _, err := userCreds.ScopedAccessToken(context.Background(), "https://www.googleapis.com/auth/sqlservice.login", 5*time.Minute); err != nil || got == t1 || tokenHits.Load() != 2 {
		t.Fatalf("expected refresh for 5m minValidity when only 4m left, got %q hits=%d err=%v", got, tokenHits.Load(), err)
	}

	// 2. service_account keeps cloud-platform and sqlservice.login downscoped and separately cached.
	saJSON := makeTestSAJSON(t, "bot@proj.iam.gserviceaccount.com", srv.URL)
	saCreds, err := ParseJSON(saJSON, "sa.json", Options{
		TokenURL: srv.URL,
		Now:      getNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	saAPI1, _, err := saCreds.AccessToken(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	saAPI2, _, err := saCreds.ScopedAccessToken(context.Background(), "", IDTokenSkewBuffer)
	if err != nil {
		t.Fatal(err)
	}
	saLogin1, _, err := saCreds.ScopedAccessToken(context.Background(), "https://www.googleapis.com/auth/sqlservice.login", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	saLogin2, _, err := saCreds.ScopedAccessToken(context.Background(), "https://www.googleapis.com/auth/sqlservice.login", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if saAPI1 != saAPI2 || saLogin1 != saLogin2 || saAPI1 == saLogin1 {
		t.Fatalf("expected distinct cached SA tokens per scope: api=(%q,%q) login=(%q,%q)", saAPI1, saAPI2, saLogin1, saLogin2)
	}
	if len(seenScopes) != 2 || seenScopes[0] != cloudPlatformScope || seenScopes[1] != "https://www.googleapis.com/auth/sqlservice.login" {
		t.Fatalf("unexpected SA JWT scopes minted: %v", seenScopes)
	}
}
