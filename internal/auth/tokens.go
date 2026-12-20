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
	"time"

	"github.com/ryboe/gcpg/internal/shellquote"
)

const (
	singleflightRefreshTimeout = 20 * time.Second

	cacheKeyAccess          = "access"
	cacheKeyUserID          = "id:authorized_user"
	flightKeyAuthorizedUser = "flight:authorized_user"
	flightKeySAAccess       = "flight:sa:access"
)

func cacheKeySAID(serviceURI string) string  { return "id:sa:" + serviceURI }
func flightKeySAID(serviceURI string) string { return "flight:sa:id:" + serviceURI }

func detachedRefreshContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), singleflightRefreshTimeout)
}

// AccessToken returns a cached or freshly refreshed OAuth2 access token.
// Concurrent callers share a single in-flight refresh whose network call is
// detached from any individual caller's cancellation.
func (c *Credentials) AccessToken(ctx context.Context) (string, time.Time, error) {
	if tok, ok := c.getValidCached(cacheKeyAccess); ok {
		return tok.token, tok.exp, nil
	}
	var updates map[string]cachedToken
	var err error
	if c.Type == TypeAuthorizedUser {
		updates, err = c.refreshAuthorizedUserSingleflight(ctx)
	} else {
		updates, err = c.doTokenFlight(ctx, flightKeySAAccess, func(fetchCtx context.Context) (map[string]cachedToken, error) {
			tok, exp, err := c.exchangeServiceAccountAccessToken(fetchCtx)
			if err != nil {
				return nil, err
			}
			return map[string]cachedToken{cacheKeyAccess: {token: tok, exp: exp}}, nil
		})
	}
	if err != nil {
		return "", time.Time{}, err
	}
	tok := updates[cacheKeyAccess]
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
	tok, err := c.fetchCachedOrMintIDToken(ctx, serviceURI)
	if err != nil {
		return "", err
	}
	if err := c.validateIDTokenForService(tok, serviceURI, customAudiences); err != nil {
		return "", err
	}
	return tok, nil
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
	tok, err := c.fetchCachedOrMintIDToken(ctx, "")
	if err != nil {
		return JWTClaims{}, err
	}
	claims, err := ParseJWTClaims(tok)
	if err != nil {
		return JWTClaims{}, err
	}
	if !claims.EmailVerified {
		return JWTClaims{}, errors.New("OIDC id_token email_verified claim is false or missing")
	}
	if !IsUnexpired(claims.Exp, c.nowFn()) {
		return JWTClaims{}, errors.New("OIDC id_token is expired")
	}
	return claims, nil
}

func (c *Credentials) fetchCachedOrMintIDToken(ctx context.Context, serviceURI string) (string, error) {
	cacheKey := cacheKeySAID(serviceURI)
	if c.Type == TypeAuthorizedUser {
		cacheKey = cacheKeyUserID
	}
	if tok, ok := c.getValidCached(cacheKey); ok {
		return tok.token, nil
	}

	var updates map[string]cachedToken
	var err error
	if c.Type == TypeAuthorizedUser {
		updates, err = c.refreshAuthorizedUserSingleflight(ctx)
	} else {
		updates, err = c.doTokenFlight(ctx, flightKeySAID(serviceURI), func(fetchCtx context.Context) (map[string]cachedToken, error) {
			tok, exp, err := c.exchangeServiceAccountIDToken(fetchCtx, serviceURI)
			if err != nil {
				return nil, err
			}
			return map[string]cachedToken{cacheKey: {token: tok, exp: exp}}, nil
		})
	}
	if err != nil {
		return "", err
	}
	tok := updates[cacheKey]
	if tok.token == "" {
		return "", errors.New("OAuth token refresh response did not include an id_token; re-run: gcloud auth application-default login")
	}
	return tok.token, nil
}

func (c *Credentials) refreshAuthorizedUserSingleflight(ctx context.Context) (map[string]cachedToken, error) {
	return c.doTokenFlight(ctx, flightKeyAuthorizedUser, func(fetchCtx context.Context) (map[string]cachedToken, error) {
		accessTok, accessExp, idTok, idExp, err := c.refreshAuthorizedUser(fetchCtx)
		if err != nil {
			return nil, err
		}
		updates := make(map[string]cachedToken, 2)
		if accessTok != "" && !accessExp.IsZero() {
			updates[cacheKeyAccess] = cachedToken{token: accessTok, exp: accessExp}
		}
		if idTok != "" && !idExp.IsZero() {
			updates[cacheKeyUserID] = cachedToken{token: idTok, exp: idExp}
		}
		return updates, nil
	})
}

func (c *Credentials) getValidCached(cacheKey string) (cachedToken, bool) {
	now := c.nowFn()
	c.mu.Lock()
	defer c.mu.Unlock()
	tok, ok := c.cache[cacheKey]
	if !ok || tok.token == "" || !tok.exp.After(now.Add(IDTokenSkewBuffer)) {
		return cachedToken{}, false
	}
	return tok, true
}

func (c *Credentials) doTokenFlight(
	ctx context.Context,
	flightKey string,
	fetch func(fetchCtx context.Context) (map[string]cachedToken, error),
) (map[string]cachedToken, error) {
	c.mu.Lock()
	if call, ok := c.inflight[flightKey]; ok {
		c.mu.Unlock()
		return waitInflight(ctx, call)
	}
	call := &inflightCall{done: make(chan struct{})}
	c.inflight[flightKey] = call
	c.mu.Unlock()

	go func() {
		fetchCtx, cancel := detachedRefreshContext(ctx)
		defer cancel()
		updates, err := fetch(fetchCtx)

		c.mu.Lock()
		delete(c.inflight, flightKey)
		if err == nil {
			for k, v := range updates {
				c.cache[k] = v
			}
		}
		call.updates = updates
		call.err = err
		close(call.done)
		c.mu.Unlock()
	}()

	return waitInflight(ctx, call)
}

func waitInflight(ctx context.Context, call *inflightCall) (map[string]cachedToken, error) {
	select {
	case <-call.done:
		return call.updates, call.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *Credentials) validateIDTokenForService(tok, serviceURI string, customAudiences []string) error {
	now := c.nowFn()
	if c.Type == TypeAuthorizedUser {
		_, err := ValidateHumanIDToken(tok, customAudiences, now)
		return err
	}
	_, err := ValidateServiceAccountIDToken(tok, serviceURI, now)
	return err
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
	return now.Add(time.Duration(expiresIn) * time.Second)
}

func (c *Credentials) refreshAuthorizedUser(ctx context.Context) (string, time.Time, string, time.Time, error) {
	form := url.Values{
		"client_id":     {c.ClientID},
		"client_secret": {c.clientSecret},
		"refresh_token": {c.refreshToken},
		"grant_type":    {"refresh_token"},
	}
	resp, err := c.postTokenForm(ctx, form)
	if err != nil {
		return "", time.Time{}, "", time.Time{}, err
	}
	accessExp := tokenExpiry(c.nowFn(), resp.ExpiresIn)
	var idExp time.Time
	if resp.IDToken != "" {
		if claims, err := ParseJWTClaims(resp.IDToken); err == nil && claims.Exp > 0 {
			idExp = time.Unix(claims.Exp, 0)
		} else {
			idExp = accessExp
		}
	}
	return resp.AccessToken, accessExp, resp.IDToken, idExp, nil
}

func (c *Credentials) exchangeServiceAccountAccessToken(ctx context.Context) (string, time.Time, error) {
	assertion, err := SignServiceAccountJWT(
		c.privateKey, c.privateKeyID, c.ClientEmail, c.tokenURL, cloudPlatformScope, "", c.nowFn(),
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

func (c *Credentials) exchangeServiceAccountIDToken(ctx context.Context, serviceURI string) (string, time.Time, error) {
	assertion, err := SignServiceAccountJWT(
		c.privateKey, c.privateKeyID, c.ClientEmail, c.tokenURL, "", serviceURI, c.nowFn(),
	)
	if err != nil {
		return "", time.Time{}, err
	}
	resp, err := c.postJWTBearer(ctx, assertion)
	if err != nil {
		return "", time.Time{}, err
	}
	if resp.IDToken == "" {
		return "", time.Time{}, errors.New("service account token exchange returned empty id_token")
	}
	claims, err := ParseJWTClaims(resp.IDToken)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("parse exchanged id_token: %w", err)
	}
	return resp.IDToken, time.Unix(claims.Exp, 0), nil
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
