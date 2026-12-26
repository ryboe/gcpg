package auth

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ryboe/gcpg/internal/shellquote"
)

const (
	singleflightRefreshTimeout = 20 * time.Second
	maxTokenExpirySeconds      = 365 * 24 * 60 * 60 // 1-year clamp prevents int64 time.Duration overflow.

	cacheKeyAccess          = "access"
	cacheKeyUserID          = "id:authorized_user"
	flightKeyAuthorizedUser = "flight:authorized_user"
	flightKeySAAccess       = "flight:sa:access"
)

func cacheKeySAID(serviceURI string) string      { return "id:sa:" + serviceURI }
func flightKeySAID(serviceURI string) string     { return "flight:sa:id:" + serviceURI }
func cacheKeySAAccessScope(scope string) string  { return "access:sa:" + scope }
func flightKeySAAccessScope(scope string) string { return "flight:sa:access:" + scope }

func detachedRefreshContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), singleflightRefreshTimeout)
}

// AccessToken returns a cached or freshly refreshed OAuth2 access token.
// Concurrent callers share a single in-flight refresh whose network call is
// detached from any individual caller's cancellation.
func (c *Credentials) AccessToken(ctx context.Context) (string, time.Time, error) {
	return c.ScopedAccessToken(ctx, "", IDTokenSkewBuffer)
}

// ScopedAccessToken returns a cached or freshly refreshed OAuth2 access token
// valid for at least minValidity. For authorized_user ADC, Google's refresh
// grant ignores requested scopes so all callers share the single cached user
// access token; for service_account JSON, non-default scopes (e.g.
// sqlservice.login, alloydb.login) are minted and cached with least-privilege
// scope isolation.
func (c *Credentials) ScopedAccessToken(ctx context.Context, scope string, minValidity time.Duration) (string, time.Time, error) {
	if minValidity < IDTokenSkewBuffer {
		minValidity = IDTokenSkewBuffer
	}
	now := c.nowFn()
	var (
		cacheKey string
		updates  map[string]cachedToken
		err      error
	)
	if c.Type == TypeAuthorizedUser {
		cacheKey = cacheKeyAccess
		updates, err = c.refreshAuthorizedUserSingleflight(ctx, cacheKeyAccess, now, minValidity)
	} else {
		if scope == "" {
			scope = cloudPlatformScope
		}
		flightKey := flightKeySAAccess
		cacheKey = cacheKeyAccess
		if scope != cloudPlatformScope {
			cacheKey = cacheKeySAAccessScope(scope)
			flightKey = flightKeySAAccessScope(scope)
		}
		updates, err = c.doTokenFlight(ctx, cacheKey, flightKey, now, minValidity, func(fetchCtx context.Context) (map[string]cachedToken, error) {
			tok, exp, exErr := c.exchangeServiceAccountAccessTokenForScope(fetchCtx, scope)
			if exErr != nil {
				return nil, exErr
			}
			return map[string]cachedToken{cacheKey: {token: tok, exp: exp}}, nil
		})
	}
	if err != nil {
		return "", time.Time{}, err
	}
	tok := updates[cacheKey]
	if tok.token == "" {
		return "", time.Time{}, errors.New("OAuth token refresh returned empty access_token")
	}
	return tok.token, tok.exp, nil
}

// RelayIDToken returns a validated, cached OIDC id_token suitable for
// authenticating to the Cloud Run relay service at serviceURI. Concurrent
// callers deduplicate refreshes via singleflight locking without leader
// cancellation poisoning waiters.
func (c *Credentials) RelayIDToken(ctx context.Context, serviceURI string, customAudiences []string) (string, error) {
	if _, err := ValidateRelayURI(serviceURI); err != nil {
		return "", err
	}
	// Snapshot now once so cache-freshness and JWT validation evaluate the exact
	// same timestamp and can never fail across the 60s skew boundary.
	now := c.nowFn()
	tok, err := c.fetchCachedOrMintIDToken(ctx, serviceURI, now)
	if err != nil {
		return "", err
	}
	if err := c.validateIDTokenForService(tok, serviceURI, customAudiences, now); err != nil {
		return "", err
	}
	return tok.token, nil
}

// VerifyIDTokenMintable checks during preflight (`gcpg status`) that credentials
// are active with Google OAuth2 and can mint a valid OIDC id_token without
// requiring an existing relay URI.
func (c *Credentials) VerifyIDTokenMintable(ctx context.Context) (JWTClaims, error) {
	if c.Type == TypeServiceAccount {
		// Verify the SA private key is active (not revoked/disabled) against Google OAuth2.
		if _, _, err := c.AccessToken(ctx); err != nil {
			return JWTClaims{}, fmt.Errorf("verify service_account key against Google OAuth2: %w", err)
		}
		return JWTClaims{Email: c.ClientEmail, EmailVerified: true}, nil
	}
	now := c.nowFn()
	tok, err := c.fetchCachedOrMintIDToken(ctx, "", now)
	if err != nil {
		return JWTClaims{}, err
	}
	claims, err := cachedTokenClaims(tok)
	if err != nil {
		return JWTClaims{}, err
	}
	if !isGoogleOIDCIssuer(claims.Iss) {
		return JWTClaims{}, fmt.Errorf("OIDC id_token issuer %q is not Google", claims.Iss)
	}
	if !claims.EmailVerified {
		return JWTClaims{}, errors.New("OIDC id_token email_verified claim is false or missing")
	}
	if err := validatePrincipalEmail(claims.Email); err != nil {
		return JWTClaims{}, fmt.Errorf("OIDC id_token email invalid: %w", err)
	}
	if !IsUnexpired(claims.Exp, now) {
		return JWTClaims{}, errors.New("OIDC id_token is expired")
	}
	return claims, nil
}

func (c *Credentials) fetchCachedOrMintIDToken(ctx context.Context, serviceURI string, now time.Time) (cachedToken, error) {
	cacheKey := cacheKeySAID(serviceURI)
	if c.Type == TypeAuthorizedUser {
		cacheKey = cacheKeyUserID
	}

	var updates map[string]cachedToken
	var err error
	if c.Type == TypeAuthorizedUser {
		updates, err = c.refreshAuthorizedUserSingleflight(ctx, cacheKey, now, IDTokenSkewBuffer)
	} else {
		updates, err = c.doTokenFlight(ctx, cacheKey, flightKeySAID(serviceURI), now, IDTokenSkewBuffer, func(fetchCtx context.Context) (map[string]cachedToken, error) {
			tok, err := c.exchangeServiceAccountIDToken(fetchCtx, serviceURI)
			if err != nil {
				return nil, err
			}
			return map[string]cachedToken{cacheKey: tok}, nil
		})
	}
	if err != nil {
		return cachedToken{}, err
	}
	tok := updates[cacheKey]
	if tok.token == "" {
		return cachedToken{}, errors.New("OAuth token refresh response did not include an id_token; re-run: gcloud auth application-default login")
	}
	return tok, nil
}

func (c *Credentials) refreshAuthorizedUserSingleflight(ctx context.Context, wantCacheKey string, now time.Time, minValidity time.Duration) (map[string]cachedToken, error) {
	return c.doTokenFlight(ctx, wantCacheKey, flightKeyAuthorizedUser, now, minValidity, func(fetchCtx context.Context) (map[string]cachedToken, error) {
		accessTok, accessExp, idCached, err := c.refreshAuthorizedUser(fetchCtx)
		if err != nil {
			return nil, err
		}
		updates := make(map[string]cachedToken, 2)
		if accessTok != "" && !accessExp.IsZero() {
			updates[cacheKeyAccess] = cachedToken{token: accessTok, exp: accessExp}
		}
		if idCached.token != "" && !idCached.exp.IsZero() {
			updates[cacheKeyUserID] = idCached
		}
		return updates, nil
	})
}

func (c *Credentials) getValidCachedLocked(cacheKey string, now time.Time, minValidity time.Duration) (cachedToken, bool) {
	tok, ok := c.cache[cacheKey]
	if !ok || tok.token == "" || !tok.exp.After(now.Add(minValidity)) {
		return cachedToken{}, false
	}
	return tok, true
}

func (c *Credentials) doTokenFlight(
	ctx context.Context,
	cacheKey string,
	flightKey string,
	now time.Time,
	minValidity time.Duration,
	fetch func(fetchCtx context.Context) (map[string]cachedToken, error),
) (map[string]cachedToken, error) {
	return runDetachedFlight(
		ctx,
		&c.mu,
		c.tokenFlights,
		flightKey,
		func() (map[string]cachedToken, bool) {
			tok, ok := c.getValidCachedLocked(cacheKey, now, minValidity)
			if !ok {
				return nil, false
			}
			return map[string]cachedToken{cacheKey: tok}, true
		},
		fetch,
		func(updates map[string]cachedToken) {
			for k, v := range updates {
				c.cache[k] = v
			}
		},
	)
}

// runDetachedFlight checks cached state under mu, joins an active in-flight
// call if present, rejects already-canceled callers before starting network
// work, and otherwise runs fetch in a detached goroutine so leader cancellation
// never poisons concurrent waiters.
func runDetachedFlight[T any](
	ctx context.Context,
	mu *sync.Mutex,
	flights map[string]*detachedFlight[T],
	key string,
	checkCache func() (T, bool),
	fetch func(fetchCtx context.Context) (T, error),
	onSuccess func(T),
) (T, error) {
	mu.Lock()
	if val, ok := checkCache(); ok {
		mu.Unlock()
		return val, nil
	}
	if call, ok := flights[key]; ok {
		mu.Unlock()
		return waitDetachedFlight(ctx, call)
	}
	if err := ctx.Err(); err != nil {
		mu.Unlock()
		var zero T
		return zero, err
	}
	call := &detachedFlight[T]{done: make(chan struct{})}
	flights[key] = call
	mu.Unlock()

	go func() {
		fetchCtx, cancel := detachedRefreshContext(ctx)
		defer cancel()
		val, err := fetch(fetchCtx)

		mu.Lock()
		delete(flights, key)
		if err == nil && onSuccess != nil {
			onSuccess(val)
		}
		call.val = val
		call.err = err
		close(call.done)
		mu.Unlock()
	}()

	return waitDetachedFlight(ctx, call)
}

func waitDetachedFlight[T any](ctx context.Context, call *detachedFlight[T]) (T, error) {
	select {
	case <-call.done:
		return call.val, call.err
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	}
}

func cachedTokenClaims(tok cachedToken) (JWTClaims, error) {
	if tok.claims != nil {
		return *tok.claims, nil
	}
	return ParseJWTClaims(tok.token)
}

func (c *Credentials) validateIDTokenForService(tok cachedToken, serviceURI string, customAudiences []string, now time.Time) error {
	claims, err := cachedTokenClaims(tok)
	if err != nil {
		return fmt.Errorf("invalid OIDC id_token: %w", err)
	}
	if c.Type == TypeAuthorizedUser {
		return validateHumanIDTokenClaims(claims, customAudiences, now)
	}
	return validateServiceAccountIDTokenClaims(claims, serviceURI, now)
}

type oauthTokenResponse struct {
	AccessToken string `json:"access_token"`
	IDToken     string `json:"id_token"`
	ExpiresIn   int64  `json:"expires_in"`
	Error       string `json:"error"`
	ErrorDesc   string `json:"error_description"`
}

func tokenExpiry(now time.Time, expiresIn int64) time.Time {
	if expiresIn <= 0 {
		return now.Add(time.Hour)
	}
	if expiresIn > maxTokenExpirySeconds {
		expiresIn = maxTokenExpirySeconds
	}
	return now.Add(time.Duration(expiresIn) * time.Second)
}

func (c *Credentials) refreshAuthorizedUser(ctx context.Context) (string, time.Time, cachedToken, error) {
	form := url.Values{
		"client_id":     {c.ClientID},
		"client_secret": {c.clientSecret},
		"refresh_token": {c.refreshToken},
		"grant_type":    {"refresh_token"},
	}
	resp, err := c.postTokenForm(ctx, form)
	if err != nil {
		return "", time.Time{}, cachedToken{}, err
	}
	accessExp := tokenExpiry(c.nowFn(), resp.ExpiresIn)
	var idCached cachedToken
	if resp.IDToken != "" {
		// Only cache id_tokens that parse cleanly with a valid exp claim so a
		// malformed OAuth response cannot poison the token cache for an hour.
		if claims, err := ParseJWTClaims(resp.IDToken); err == nil && claims.Exp > 0 {
			claimsCopy := claims
			idCached = cachedToken{
				token:  resp.IDToken,
				exp:    time.Unix(claims.Exp, 0),
				claims: &claimsCopy,
			}
		}
	}
	return resp.AccessToken, accessExp, idCached, nil
}

func (c *Credentials) exchangeServiceAccountAccessTokenForScope(ctx context.Context, scope string) (string, time.Time, error) {
	assertion, err := SignServiceAccountJWT(
		c.privateKey, c.privateKeyID, c.ClientEmail, c.tokenURL, scope, "", c.nowFn(),
	)
	if err != nil {
		return "", time.Time{}, err
	}
	resp, err := c.postJWTBearer(ctx, assertion)
	if err != nil {
		return "", time.Time{}, err
	}
	if resp.AccessToken == "" {
		return "", time.Time{}, errors.New("service account token exchange returned empty access_token")
	}
	return resp.AccessToken, tokenExpiry(c.nowFn(), resp.ExpiresIn), nil
}

func (c *Credentials) exchangeServiceAccountIDToken(ctx context.Context, serviceURI string) (cachedToken, error) {
	assertion, err := SignServiceAccountJWT(
		c.privateKey, c.privateKeyID, c.ClientEmail, c.tokenURL, "", serviceURI, c.nowFn(),
	)
	if err != nil {
		return cachedToken{}, err
	}
	resp, err := c.postJWTBearer(ctx, assertion)
	if err != nil {
		return cachedToken{}, err
	}
	if resp.IDToken == "" {
		return cachedToken{}, errors.New("service account token exchange returned empty id_token")
	}
	claims, err := ParseJWTClaims(resp.IDToken)
	if err != nil {
		return cachedToken{}, fmt.Errorf("parse exchanged id_token: %w", err)
	}
	if claims.Exp <= 0 {
		return cachedToken{}, errors.New("exchanged id_token is missing a valid exp claim")
	}
	claimsCopy := claims
	return cachedToken{
		token:  resp.IDToken,
		exp:    time.Unix(claims.Exp, 0),
		claims: &claimsCopy,
	}, nil
}

func (c *Credentials) postJWTBearer(ctx context.Context, assertion string) (oauthTokenResponse, error) {
	form := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {assertion},
	}
	return c.postTokenForm(ctx, form)
}

func (c *Credentials) postTokenForm(ctx context.Context, form url.Values) (oauthTokenResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return oauthTokenResponse{}, fmt.Errorf("create token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	res, err := c.httpClient.Do(req)
	if err != nil {
		return oauthTokenResponse{}, fmt.Errorf("request OAuth token endpoint: %w", err)
	}
	defer res.Body.Close() //nolint:errcheck // body read errors are already checked; close is transport cleanup

	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return oauthTokenResponse{}, fmt.Errorf("read OAuth token response: %w", err)
	}
	var parsed oauthTokenResponse
	unmarshalErr := json.Unmarshal(body, &parsed)
	if res.StatusCode != http.StatusOK {
		if unmarshalErr == nil && parsed.Error != "" {
			return oauthTokenResponse{}, fmt.Errorf("OAuth token endpoint returned %d (%s: %s)",
				res.StatusCode, shellquote.Sanitize(parsed.Error), shellquote.Sanitize(parsed.ErrorDesc))
		}
		return oauthTokenResponse{}, fmt.Errorf("OAuth token endpoint returned HTTP %d", res.StatusCode)
	}
	if unmarshalErr != nil {
		return oauthTokenResponse{}, fmt.Errorf("parse OAuth token response: %w", unmarshalErr)
	}
	return parsed, nil
}
