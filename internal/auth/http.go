package auth

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// DefaultTokenURL is Google's OAuth2 token endpoint.
	DefaultTokenURL = "https://oauth2.googleapis.com/token"
	// DefaultUserinfoURL is Google's OIDC userinfo endpoint.
	DefaultUserinfoURL = "https://openidconnect.googleapis.com/v1/userinfo"
	// DefaultADCClientID is Google's shared authorized_user ADC OAuth client ID.
	DefaultADCClientID = "764086051850-6qr4p6gpi6hn506pt8ejuq83di341hur.apps.googleusercontent.com"
)

// ErrRedirectBlocked is returned when an HTTP 3xx redirect is encountered on a
// Bearer-authenticated request.
var ErrRedirectBlocked = errors.New("HTTP redirect blocked on Bearer-authenticated request")

// NewSecureHTTPClient returns an *http.Client that fails closed on any HTTP 3xx
// redirect so Authorization: Bearer tokens are never forwarded off-host.
func NewSecureHTTPClient(timeout time.Duration, transport http.RoundTripper) *http.Client {
	if transport == nil {
		transport = http.DefaultTransport
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     transport,
		CheckRedirect: blockAllRedirects,
	}
}

func blockAllRedirects(_ *http.Request, _ []*http.Request) error {
	return ErrRedirectBlocked
}

// ValidateRelayURI enforces that a Cloud Run relay service URI strictly uses
// https:// with a valid *.run.app hostname and no userinfo, query, or fragment.
func ValidateRelayURI(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, errors.New("relay service.uri is empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse relay service.uri: %w", err)
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("relay service.uri %q must use https://", raw)
	}
	if u.User != nil {
		return nil, fmt.Errorf("relay service.uri %q must not contain userinfo", raw)
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, fmt.Errorf("relay service.uri %q must not contain query or fragment", raw)
	}
	host := strings.ToLower(u.Hostname())
	if !isRunAppHost(host) {
		return nil, fmt.Errorf("relay service.uri host %q must be a *.run.app hostname", host)
	}
	return u, nil
}

func isRunAppHost(host string) bool {
	if !strings.HasSuffix(host, ".run.app") {
		return false
	}
	prefix := strings.TrimSuffix(host, ".run.app")
	if prefix == "" || strings.HasPrefix(prefix, ".") || strings.HasSuffix(prefix, ".") {
		return false
	}
	return true
}
