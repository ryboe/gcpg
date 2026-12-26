package auth

import (
	"bytes"
	"crypto/rsa"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ryboe/gcpg/internal/shellquote"
)

const (
	TypeAuthorizedUser = "authorized_user"
	TypeServiceAccount = "service_account"
	TypeImpersonatedSA = "impersonated_service_account"

	maxCredFileBytes   = 1 << 20 // 1 MiB safety bound.
	cloudPlatformScope = "https://www.googleapis.com/auth/cloud-platform"
	maxPGUserBytes     = 63
)

type rawADCFile struct {
	Type         string `json:"type"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	RefreshToken string `json:"refresh_token"`
	ClientEmail  string `json:"client_email"`
	PrivateKey   string `json:"private_key"`
	PrivateKeyID string `json:"private_key_id"`
	TokenURI     string `json:"token_uri"`
}

// Options allows overriding OAuth/OIDC endpoints, default ADC fallback path,
// and HTTP transport in tests.
type Options struct {
	TokenURL       string
	UserinfoURL    string
	DefaultADCPath string
	HTTPClient     *http.Client
	Now            func() time.Time
}

type cachedToken struct {
	token  string
	exp    time.Time
	claims *JWTClaims
}

type detachedFlight[T any] struct {
	done chan struct{}
	val  T
	err  error
}

// Credentials is the unified in-memory credential loader supporting both
// authorized_user ADC and service_account JSON files with synchronized caching.
type Credentials struct {
	Path              string
	Type              string
	ClientID          string
	ClientEmail       string
	PermissionWarning string
	PermissionFixCmd  string

	rawJSON      []byte
	clientSecret string
	refreshToken string
	privateKey   *rsa.PrivateKey
	privateKeyID string
	tokenURL     string
	userinfoURL  string
	httpClient   *http.Client
	nowFn        func() time.Time

	mu           sync.Mutex
	cache        map[string]cachedToken
	tokenFlights map[string]*detachedFlight[map[string]cachedToken]
	cachedEmail  string
	emailFlights map[string]*detachedFlight[string]
}

// ResolveCredentialPath resolves the credential JSON path using the precedence:
// 1. GOOGLE_APPLICATION_CREDENTIALS env var
// 2. instance credentials_path from config.yaml (~ expanded)
// 3. $CLOUDSDK_CONFIG/application_default_credentials.json or ~/.config/gcloud/application_default_credentials.json.
func ResolveCredentialPath(configCredsPath string) (string, error) {
	return resolveCredentialPath(configCredsPath, os.Getenv, os.UserHomeDir)
}

func resolveCredentialPath(
	configCredsPath string,
	getenv func(string) string,
	userHome func() (string, error),
) (string, error) {
	return resolveCredentialPathWithDefault(configCredsPath, "", getenv, userHome)
}

type credentialSource int

const (
	credSourceDefaultADC credentialSource = iota
	credSourceEnvVar
	credSourceConfigPath
)

func resolveCredentialPathWithDefault(
	configCredsPath, defaultADCPath string,
	getenv func(string) string,
	userHome func() (string, error),
) (string, error) {
	path, _, err := resolveCredentialLocation(configCredsPath, defaultADCPath, getenv, userHome)
	return path, err
}

func resolveCredentialLocation(
	configCredsPath, defaultADCPath string,
	getenv func(string) string,
	userHome func() (string, error),
) (string, credentialSource, error) {
	if envPath := getenv("GOOGLE_APPLICATION_CREDENTIALS"); envPath != "" {
		path, err := expandHomeWith(envPath, userHome)
		return path, credSourceEnvVar, err
	}
	if configCredsPath != "" {
		path, err := expandHomeWith(configCredsPath, userHome)
		return path, credSourceConfigPath, err
	}
	if defaultADCPath != "" {
		path, err := expandHomeWith(defaultADCPath, userHome)
		return path, credSourceDefaultADC, err
	}
	if cfgDir := getenv("CLOUDSDK_CONFIG"); cfgDir != "" {
		expanded, err := expandHomeWith(cfgDir, userHome)
		if err != nil {
			return "", credSourceDefaultADC, err
		}
		return filepath.Join(expanded, "application_default_credentials.json"), credSourceDefaultADC, nil
	}
	home, err := userHome()
	if err != nil {
		return "", credSourceDefaultADC, fmt.Errorf("resolve home directory for default ADC: %w", err)
	}
	return filepath.Join(home, ".config", "gcloud", "application_default_credentials.json"), credSourceDefaultADC, nil
}

func expandHomeWith(path string, userHome func() (string, error)) (string, error) {
	if path == "~" {
		return userHome()
	}
	if strings.HasPrefix(path, "~/") {
		home, err := userHome()
		if err != nil {
			return "", fmt.Errorf("expand home directory in %q: %w", path, err)
		}
		return filepath.Join(home, path[2:]), nil
	}
	return path, nil
}

// Load reads and parses the resolved credential JSON file once into memory.
// It inspects file.Stat() on the open descriptor and records a non-blocking
// permission warning if mode.Perm()&0o077 != 0.
func Load(configCredsPath string, opts Options) (*Credentials, error) {
	path, source, err := resolveCredentialLocation(configCredsPath, opts.DefaultADCPath, os.Getenv, os.UserHomeDir)
	if err != nil {
		return nil, err
	}
	data, warnMsg, fixCmd, err := readCredentialFile(path, source)
	if err != nil {
		return nil, err
	}
	creds, err := ParseJSON(data, path, opts)
	if err != nil {
		return nil, err
	}
	creds.PermissionWarning = warnMsg
	creds.PermissionFixCmd = fixCmd
	return creds, nil
}

func readCredentialFile(path string, source credentialSource) (data []byte, warnMsg, fixCmd string, err error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, "", "", formatMissingCredentialsError(path, source)
		}
		return nil, "", "", fmt.Errorf("open credentials file %s: %w", shellquote.Sanitize(path), err)
	}
	defer func() {
		if cerr := f.Close(); err == nil && cerr != nil {
			err = fmt.Errorf("close credentials file %s: %w", shellquote.Sanitize(path), cerr)
		}
	}()

	info, err := f.Stat()
	if err != nil {
		return nil, "", "", fmt.Errorf("stat credentials file %s: %w", shellquote.Sanitize(path), err)
	}
	if !info.Mode().IsRegular() {
		return nil, "", "", fmt.Errorf("credentials path %s is not a regular file", shellquote.Sanitize(path))
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		fixCmd = shellquote.FormatChmodCommand("600", path)
		warnMsg = fmt.Sprintf("credential file %s has mode %04o (accessible to group/others); run: %s",
			shellquote.Sanitize(path), perm, fixCmd)
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxCredFileBytes+1))
	if err != nil {
		return nil, "", "", fmt.Errorf("read credentials file %s: %w", shellquote.Sanitize(path), err)
	}
	if len(raw) > maxCredFileBytes {
		return nil, "", "", fmt.Errorf("credentials file %s exceeds maximum size", shellquote.Sanitize(path))
	}
	return raw, warnMsg, fixCmd, nil
}

func formatMissingCredentialsError(path string, source credentialSource) error {
	safePath := shellquote.Sanitize(path)
	switch source {
	case credSourceEnvVar:
		return fmt.Errorf("credentials file %s not found; check or unset GOOGLE_APPLICATION_CREDENTIALS", safePath)
	case credSourceConfigPath:
		return fmt.Errorf("credentials file %s not found; check credentials_path in config.yaml", safePath)
	default:
		return fmt.Errorf("credentials file %s not found; run: gcloud auth application-default login", safePath)
	}
}

// ParseJSON parses raw ADC / Service Account JSON bytes into Credentials.
func ParseJSON(data []byte, sourcePath string, opts Options) (*Credentials, error) {
	var raw rawADCFile
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse credentials JSON: %w", err)
	}
	switch raw.Type {
	case TypeImpersonatedSA:
		return nil, errors.New("impersonated_service_account ADC files are not supported (service account impersonation is out of scope)")
	case TypeAuthorizedUser:
		return buildAuthorizedUserCreds(data, sourcePath, raw, opts)
	case TypeServiceAccount:
		return buildServiceAccountCreds(data, sourcePath, raw, opts)
	default:
		return nil, fmt.Errorf("unsupported credentials type %q: expected authorized_user or service_account", raw.Type)
	}
}

func buildAuthorizedUserCreds(data []byte, sourcePath string, raw rawADCFile, opts Options) (*Credentials, error) {
	if raw.ClientID == "" || raw.RefreshToken == "" {
		return nil, errors.New("authorized_user credentials JSON is missing client_id or refresh_token")
	}
	return newCredentialsBase(data, sourcePath, raw, nil, opts), nil
}

func buildServiceAccountCreds(data []byte, sourcePath string, raw rawADCFile, opts Options) (*Credentials, error) {
	if raw.ClientEmail == "" || raw.PrivateKey == "" {
		return nil, errors.New("service_account credentials JSON is missing client_email or private_key")
	}
	if err := validatePrincipalEmail(raw.ClientEmail); err != nil {
		return nil, fmt.Errorf("invalid service_account client_email: %w", err)
	}
	if opts.TokenURL == "" && raw.TokenURI != "" {
		if err := validateHTTPSTokenURI(raw.TokenURI); err != nil {
			return nil, fmt.Errorf("invalid service_account token_uri: %w", err)
		}
	}
	key, err := ParseRSAPrivateKey(raw.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("invalid service_account private_key: %w", err)
	}
	return newCredentialsBase(data, sourcePath, raw, key, opts), nil
}

func validateHTTPSTokenURI(rawURI string) error {
	u, err := url.Parse(rawURI)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("token_uri %q must use https:// with a non-empty host", rawURI)
	}
	if u.User != nil {
		return fmt.Errorf("token_uri %q must not contain userinfo", rawURI)
	}
	if u.Port() != "" {
		return fmt.Errorf("token_uri %q must not specify a custom port", rawURI)
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return fmt.Errorf("token_uri %q must not contain query or fragment", rawURI)
	}
	if u.Path == "" || u.Path == "/" || strings.Contains(u.Path, "..") {
		return fmt.Errorf("token_uri %q must have a valid token path", rawURI)
	}
	if !isTrustedGoogleTokenHost(strings.ToLower(u.Hostname())) {
		return fmt.Errorf("token_uri host %q is not a trusted Google OAuth2 endpoint", u.Hostname())
	}
	return nil
}

func isTrustedGoogleTokenHost(host string) bool {
	switch host {
	case "oauth2.googleapis.com", "www.googleapis.com", "accounts.google.com":
		return true
	default:
		return false
	}
}

func newCredentialsBase(data []byte, sourcePath string, raw rawADCFile, key *rsa.PrivateKey, opts Options) *Credentials {
	tokenURL := opts.TokenURL
	if tokenURL == "" {
		if key != nil && raw.TokenURI != "" {
			tokenURL = raw.TokenURI
		} else {
			tokenURL = DefaultTokenURL
		}
	}
	userinfoURL := opts.UserinfoURL
	if userinfoURL == "" {
		userinfoURL = DefaultUserinfoURL
	}
	client := opts.HTTPClient
	if client == nil {
		client = NewSecureHTTPClient(20*time.Second, nil)
	} else {
		// Always clone and enforce fail-closed CheckRedirect so Bearer tokens and
		// SA JWT assertions are never forwarded across HTTP 3xx redirects.
		copied := *client
		copied.CheckRedirect = blockAllRedirects
		client = &copied
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Credentials{
		Path:         sourcePath,
		Type:         raw.Type,
		ClientID:     raw.ClientID,
		ClientEmail:  raw.ClientEmail,
		rawJSON:      bytes.Clone(data),
		clientSecret: raw.ClientSecret,
		refreshToken: raw.RefreshToken,
		privateKey:   key,
		privateKeyID: raw.PrivateKeyID,
		tokenURL:     tokenURL,
		userinfoURL:  userinfoURL,
		httpClient:   client,
		nowFn:        nowFn,
		cache:        make(map[string]cachedToken),
		tokenFlights: make(map[string]*detachedFlight[map[string]cachedToken]),
		emailFlights: make(map[string]*detachedFlight[string]),
	}
}

// IsAuthorizedUser reports whether the loaded credentials are user ADC.
func (c *Credentials) IsAuthorizedUser() bool {
	return c.Type == TypeAuthorizedUser
}

// DesiredRelayAudience returns the OAuth client_id that should be present in
// Cloud Run's customAudiences for this caller (empty for service_account callers).
func (c *Credentials) DesiredRelayAudience() string {
	if c.Type == TypeAuthorizedUser {
		return c.ClientID
	}
	return ""
}

// RawJSON returns a defensive copy of the original credentials JSON bytes.
func (c *Credentials) RawJSON() []byte {
	return bytes.Clone(c.rawJSON)
}

// JSONWithQuotaProject returns an in-memory copy of the credential JSON with
// quota_project_id set to targetProject for authorized_user ADC (used for
// alloydbconn, which lacks a WithQuotaProject option), or stripped if present
// on a service_account JSON so stale quota projects cannot trigger
// USER_PROJECT_DENIED.
func (c *Credentials) JSONWithQuotaProject(targetProject string) ([]byte, error) {
	if c.Type == TypeAuthorizedUser {
		if targetProject == "" {
			return c.RawJSON(), nil
		}
		return rewriteQuotaProjectJSON(c.rawJSON, targetProject, true)
	}
	return rewriteQuotaProjectJSON(c.rawJSON, "", false)
}

func rewriteQuotaProjectJSON(raw []byte, targetProject string, setQuota bool) ([]byte, error) {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("decode credentials JSON for quota_project_id handling: %w", err)
	}
	if setQuota {
		obj["quota_project_id"] = targetProject
	} else {
		if _, hasQuota := obj["quota_project_id"]; !hasQuota {
			return bytes.Clone(raw), nil
		}
		delete(obj, "quota_project_id")
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return nil, fmt.Errorf("encode credentials JSON after quota_project_id update: %w", err)
	}
	return out, nil
}
