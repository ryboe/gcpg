package auth

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/ryboe/gcpg/internal/shellquote"
)

// PrincipalInfo holds the IAM principal email, derived Postgres username, and
// any non-fatal warning (such as exceeding PostgreSQL's 63-byte identifier limit).
type PrincipalInfo struct {
	Email           string
	PGUser          string
	IAMMember       string // "user:<email>" or "serviceAccount:<email>"
	UsernameWarning string
}

// ResolvePrincipal resolves the IAM principal email and PostgreSQL PGUSER.
// Concurrent callers deduplicate /userinfo requests via singleflight locking
// without leader cancellation poisoning waiters.
func (c *Credentials) ResolvePrincipal(ctx context.Context) (PrincipalInfo, error) {
	if c.Type == TypeServiceAccount {
		return serviceAccountPrincipal(c.ClientEmail), nil
	}
	email, err := c.resolveHumanEmailSingleflight(ctx)
	if err != nil {
		return PrincipalInfo{}, err
	}
	return humanPrincipal(email), nil
}

func (c *Credentials) resolveHumanEmailSingleflight(ctx context.Context) (string, error) {
	return runDetachedFlight(
		ctx,
		&c.mu,
		c.emailFlights,
		"email",
		func() (string, bool) {
			if c.cachedEmail == "" {
				return "", false
			}
			return c.cachedEmail, true
		},
		c.fetchUserinfoEmail,
		func(email string) {
			c.cachedEmail = email
		},
	)
}

func humanPrincipal(email string) PrincipalInfo {
	return PrincipalInfo{
		Email:           email,
		PGUser:          email,
		IAMMember:       "user:" + email,
		UsernameWarning: checkPGUserLength(email),
	}
}

func serviceAccountPrincipal(clientEmail string) PrincipalInfo {
	pgUser := strings.TrimSuffix(clientEmail, ".gserviceaccount.com")
	return PrincipalInfo{
		Email:           clientEmail,
		PGUser:          pgUser,
		IAMMember:       "serviceAccount:" + clientEmail,
		UsernameWarning: checkPGUserLength(pgUser),
	}
}

func checkPGUserLength(pgUser string) string {
	if len(pgUser) > maxPGUserBytes {
		return fmt.Sprintf("IAM PostgreSQL username %q is %d bytes (exceeds PostgreSQL's 63-byte identifier limit)", pgUser, len(pgUser))
	}
	return ""
}

type userinfoResponse struct {
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
}

func (c *Credentials) fetchUserinfoEmail(ctx context.Context) (string, error) {
	accessTok, _, err := c.AccessToken(ctx)
	if err != nil {
		return "", fmt.Errorf("obtain access token for userinfo: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.userinfoURL, nil)
	if err != nil {
		return "", fmt.Errorf("create userinfo request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessTok)

	res, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("call OIDC userinfo: %w", err)
	}
	defer res.Body.Close() //nolint:errcheck // body read errors are already checked; close is transport cleanup

	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("OIDC userinfo returned HTTP %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("read OIDC userinfo response: %w", err)
	}
	var info userinfoResponse
	if err := json.Unmarshal(body, &info); err != nil {
		return "", fmt.Errorf("decode OIDC userinfo response: %w", err)
	}
	if !info.EmailVerified {
		return "", errors.New("OIDC userinfo email_verified claim is false or missing")
	}
	if err := validatePrincipalEmail(info.Email); err != nil {
		return "", fmt.Errorf("OIDC userinfo returned invalid email: %w", err)
	}
	return info.Email, nil
}

func validatePrincipalEmail(email string) error {
	if email == "" {
		return errors.New("email address is empty")
	}
	if shellquote.Sanitize(email) != email || strings.ContainsAny(email, " \t\r\n") {
		return errors.New("email address contains control characters or whitespace")
	}
	local, domain, ok := strings.Cut(email, "@")
	if !ok || local == "" || domain == "" || strings.ContainsRune(domain, '@') {
		return errors.New("email address is malformed")
	}
	return nil
}
