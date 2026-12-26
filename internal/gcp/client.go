package gcp

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ryboe/gcpg/internal/auth"
	"github.com/ryboe/gcpg/internal/shellquote"
)

const (
	DefaultSQLAdminBaseURL = "https://sqladmin.googleapis.com"
	DefaultAlloyDBBaseURL  = "https://alloydb.googleapis.com"
	DefaultComputeBaseURL  = "https://compute.googleapis.com"
	DefaultCloudRunBaseURL = "https://run.googleapis.com"
	DefaultIAMBaseURL      = "https://iam.googleapis.com"
	DefaultCRMBaseURL      = "https://cloudresourcemanager.googleapis.com"

	maxAPIResponseBytes   = 16 << 20 // 16 MiB bound on control-plane JSON bodies.
	defaultPollInterval   = 1500 * time.Millisecond
	defaultLROTimeout     = 5 * time.Minute
	defaultRetryBaseDelay = 250 * time.Millisecond
	maxRetryDelay         = 4 * time.Second
	maxRetryAfterDelay    = 10 * time.Second
	maxTransientAttempts  = 4
)

// Endpoints holds base URLs for every GCP REST API used by gcpg.
type Endpoints struct {
	SQLAdmin string
	AlloyDB  string
	Compute  string
	CloudRun string
	IAM      string
	CRM      string
}

func defaultEndpoints() Endpoints {
	return Endpoints{
		SQLAdmin: DefaultSQLAdminBaseURL,
		AlloyDB:  DefaultAlloyDBBaseURL,
		Compute:  DefaultComputeBaseURL,
		CloudRun: DefaultCloudRunBaseURL,
		IAM:      DefaultIAMBaseURL,
		CRM:      DefaultCRMBaseURL,
	}
}

// ClientOptions configures a GCP REST Client (primarily for offline tests).
type ClientOptions struct {
	Endpoints      Endpoints
	HTTPClient     *http.Client
	PollInterval   time.Duration
	RetryBaseDelay time.Duration
}

// Client is a thin net/http + encoding/json/v2 REST client for GCP APIs.
type Client struct {
	creds          *auth.Credentials
	endpoints      Endpoints
	httpClient     *http.Client
	pollInterval   time.Duration
	retryBaseDelay time.Duration
}

// NewClient constructs a GCP REST client backed by creds.
func NewClient(creds *auth.Credentials, opts ClientOptions) *Client {
	ep := mergeEndpoints(defaultEndpoints(), opts.Endpoints)
	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = auth.NewSecureHTTPClient(30*time.Second, nil)
	}
	poll := opts.PollInterval
	if poll <= 0 {
		poll = defaultPollInterval
	}
	retryBase := opts.RetryBaseDelay
	if retryBase <= 0 {
		if opts.PollInterval > 0 && opts.PollInterval < defaultRetryBaseDelay {
			retryBase = opts.PollInterval
		} else {
			retryBase = defaultRetryBaseDelay
		}
	}
	return &Client{
		creds:          creds,
		endpoints:      ep,
		httpClient:     httpClient,
		pollInterval:   poll,
		retryBaseDelay: retryBase,
	}
}

func mergeEndpoints(base, override Endpoints) Endpoints {
	if override.SQLAdmin != "" {
		base.SQLAdmin = strings.TrimRight(override.SQLAdmin, "/")
	}
	if override.AlloyDB != "" {
		base.AlloyDB = strings.TrimRight(override.AlloyDB, "/")
	}
	if override.Compute != "" {
		base.Compute = strings.TrimRight(override.Compute, "/")
	}
	if override.CloudRun != "" {
		base.CloudRun = strings.TrimRight(override.CloudRun, "/")
	}
	if override.IAM != "" {
		base.IAM = strings.TrimRight(override.IAM, "/")
	}
	if override.CRM != "" {
		base.CRM = strings.TrimRight(override.CRM, "/")
	}
	return base
}

// APIError represents an error returned by a Google Cloud REST endpoint.
type APIError struct {
	StatusCode int
	Status     string
	Reason     string
	Reasons    []string
	Violations []string
	Message    string
}

// HasReason reports whether any parsed error detail or legacy error entry matches want.
func (e *APIError) HasReason(want string) bool {
	if e == nil || want == "" {
		return false
	}
	return e.Reason == want || slices.Contains(e.Reasons, want)
}

func (e *APIError) Error() string {
	msg := shellquote.Sanitize(e.Message)
	if e.Reason != "" {
		return fmt.Sprintf("GCP API HTTP %d (%s): %s", e.StatusCode, shellquote.Sanitize(e.Reason), msg)
	}
	if e.Status != "" {
		return fmt.Sprintf("GCP API HTTP %d (%s): %s", e.StatusCode, shellquote.Sanitize(e.Status), msg)
	}
	return fmt.Sprintf("GCP API HTTP %d: %s", e.StatusCode, msg)
}

// IsNotFound reports whether err is a GCP 404 NOT_FOUND error.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

// IsConflict reports whether err is a 409 CONFLICT or 412 PRECONDITION_FAILED error.
func IsConflict(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && (apiErr.StatusCode == http.StatusConflict || apiErr.StatusCode == http.StatusPreconditionFailed)
}

// IsServiceDisabled reports whether err indicates a GCP API is disabled on the project.
func IsServiceDisabled(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	if apiErr.StatusCode != http.StatusForbidden {
		return false
	}
	if apiErr.HasReason("SERVICE_DISABLED") || apiErr.HasReason("accessNotConfigured") {
		return true
	}
	lower := strings.ToLower(apiErr.Message)
	return strings.Contains(lower, "has not been used in project") ||
		strings.Contains(lower, "it is disabled")
}

// IsUserProjectDenied reports whether err indicates the caller lacks
// serviceusage.services.use on the quota/billing project (X-Goog-User-Project).
func IsUserProjectDenied(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden {
		return false
	}
	if apiErr.HasReason("USER_PROJECT_DENIED") {
		return true
	}
	return strings.Contains(apiErr.Message, "USER_PROJECT_DENIED") ||
		strings.Contains(strings.ToLower(apiErr.Message), "serviceusage.services.use")
}

// IsPermissionDenied reports whether err is an IAM 403 error (excluding SERVICE_DISABLED).
func IsPermissionDenied(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.StatusCode == http.StatusForbidden && !IsServiceDisabled(err)
}

// IsLocationPolicyViolated reports whether err indicates a region is blocked by
// an organization resource-location policy (constraints/gcp.resourceLocations).
func IsLocationPolicyViolated(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	switch apiErr.StatusCode {
	case http.StatusBadRequest, http.StatusForbidden, http.StatusPreconditionFailed:
	default:
		return false
	}
	if apiErr.HasReason("LOCATION_POLICY_VIOLATED") {
		return true
	}
	for _, v := range apiErr.Violations {
		if strings.Contains(v, "constraints/gcp.resourceLocations") {
			return true
		}
	}
	return strings.Contains(apiErr.Message, "constraints/gcp.resourceLocations")
}

type gcpErrorEnvelope struct {
	Error struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Status  string `json:"status"`
		Errors  []struct {
			Reason string `json:"reason"`
		} `json:"errors"`
		Details []struct {
			Reason     string            `json:"reason"`
			Metadata   map[string]string `json:"metadata"`
			Violations []struct {
				Type        string `json:"type"`
				Description string `json:"description"`
			} `json:"violations"`
		} `json:"details"`
	} `json:"error"`
}

func (c *Client) doJSON(ctx context.Context, method, fullURL, quotaProject string, reqBody, respOut any) error {
	var rawBody []byte
	if reqBody != nil {
		var err error
		rawBody, err = json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal GCP request body: %w", err)
		}
	}

	for attempt := range maxTransientAttempts {
		retryAfter, retryable, err := c.doJSONOnce(ctx, method, fullURL, quotaProject, rawBody, respOut)
		if err == nil {
			return nil
		}
		if !retryable || attempt == maxTransientAttempts-1 || ctx.Err() != nil {
			return err
		}
		if sleepErr := sleepContext(ctx, c.retryDelay(attempt, retryAfter)); sleepErr != nil {
			return sleepErr
		}
	}
	return ctx.Err()
}

func (c *Client) doJSONOnce(ctx context.Context, method, fullURL, quotaProject string, rawBody []byte, respOut any) (retryAfter string, retryable bool, err error) {
	accessTok, _, err := c.creds.AccessToken(ctx)
	if err != nil {
		return "", false, fmt.Errorf("authenticate control-plane request: %w", err)
	}

	var bodyReader io.Reader
	if rawBody != nil {
		bodyReader = bytes.NewReader(rawBody)
	}

	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return "", false, fmt.Errorf("create GCP request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessTok)
	if rawBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if quotaProject != "" && c.creds.IsAuthorizedUser() {
		req.Header.Set("X-Goog-User-Project", quotaProject)
	}

	res, err := c.httpClient.Do(req)
	if err != nil {
		canRetry := isRetryableTransportError(method, fullURL, err)
		return "", canRetry, fmt.Errorf("execute GCP request %s: %w", sanitizeURLForError(fullURL), err)
	}
	defer res.Body.Close() //nolint:errcheck // body read errors are already checked; close is transport cleanup

	respBytes, err := io.ReadAll(io.LimitReader(res.Body, maxAPIResponseBytes))
	if err != nil {
		canRetry := isRetryableTransportError(method, fullURL, err)
		return "", canRetry, fmt.Errorf("read GCP response: %w", err)
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		apiErr := parseAPIError(res.StatusCode, respBytes)
		return res.Header.Get("Retry-After"), isRetryableHTTPStatus(method, fullURL, res.StatusCode), apiErr
	}
	if respOut == nil || len(bytes.TrimSpace(respBytes)) == 0 {
		return "", false, nil
	}
	if err := json.Unmarshal(respBytes, respOut); err != nil {
		return "", false, fmt.Errorf("decode GCP JSON response from %s: %w", sanitizeURLForError(fullURL), err)
	}
	return "", false, nil
}

func isIdempotentRequest(method, fullURL string) bool {
	switch method {
	case http.MethodGet, http.MethodDelete:
		return true
	case http.MethodPost:
		return strings.HasSuffix(sanitizeURLForError(fullURL), ":testIamPermissions")
	default:
		return false
	}
}

func isRetryableHTTPStatus(method, fullURL string, statusCode int) bool {
	switch statusCode {
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		return true
	case http.StatusInternalServerError, http.StatusBadGateway, http.StatusGatewayTimeout:
		return isIdempotentRequest(method, fullURL) || method == http.MethodPatch
	default:
		return false
	}
}

func isRetryableTransportError(method, fullURL string, err error) bool {
	if !isIdempotentRequest(method, fullURL) {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, auth.ErrRedirectBlocked) {
		return false
	}
	return true
}

func (c *Client) retryDelay(attempt int, retryAfterHeader string) time.Duration {
	if d, ok := parseRetryAfter(retryAfterHeader, time.Now()); ok {
		return d
	}
	shift := min(attempt, 6)
	base := min(c.retryBaseDelay<<shift, maxRetryDelay)
	if base <= 1 {
		return base
	}
	half := base / 2
	return half + time.Duration(rand.Int64N(int64(base-half+1)))
}

func parseRetryAfter(header string, now time.Time) (time.Duration, bool) {
	trimmed := strings.TrimSpace(header)
	if trimmed == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(trimmed); err == nil {
		if secs <= 0 {
			return 0, true
		}
		return min(time.Duration(secs)*time.Second, maxRetryAfterDelay), true
	}
	if ts, err := http.ParseTime(trimmed); err == nil {
		d := ts.Sub(now)
		if d <= 0 {
			return 0, true
		}
		return min(d, maxRetryAfterDelay), true
	}
	return 0, false
}

func parseAPIError(statusCode int, body []byte) *APIError {
	apiErr := &APIError{
		StatusCode: statusCode,
	}
	var env gcpErrorEnvelope
	if err := json.Unmarshal(body, &env); err == nil && (env.Error.Message != "" || env.Error.Status != "") {
		apiErr.Status = env.Error.Status
		apiErr.Message = env.Error.Message
		collectEnvelopeReasonsAndViolations(apiErr, &env)
		return apiErr
	}
	apiErr.Message = strings.TrimSpace(string(body))
	if len(apiErr.Message) > 300 {
		apiErr.Message = apiErr.Message[:300]
	}
	return apiErr
}

func collectEnvelopeReasonsAndViolations(apiErr *APIError, env *gcpErrorEnvelope) {
	for _, d := range env.Error.Details {
		if d.Reason != "" {
			if apiErr.Reason == "" {
				apiErr.Reason = d.Reason
			}
			apiErr.Reasons = append(apiErr.Reasons, d.Reason)
		}
		for _, v := range d.Violations {
			if v.Type != "" {
				apiErr.Violations = append(apiErr.Violations, v.Type)
			}
		}
		for _, mv := range d.Metadata {
			if strings.Contains(mv, "constraints/") {
				apiErr.Violations = append(apiErr.Violations, mv)
			}
		}
	}
	for _, e := range env.Error.Errors {
		if e.Reason != "" {
			if apiErr.Reason == "" {
				apiErr.Reason = e.Reason
			}
			apiErr.Reasons = append(apiErr.Reasons, e.Reason)
		}
	}
}

func sanitizeURLForError(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid-url>"
	}
	return u.Scheme + "://" + u.Host + u.Path
}

func appendQuery(baseURL string, params url.Values) string {
	if len(params) == 0 {
		return baseURL
	}
	if strings.Contains(baseURL, "?") {
		return baseURL + "&" + params.Encode()
	}
	return baseURL + "?" + params.Encode()
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func ensureDeadline(ctx context.Context, fallback time.Duration) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, fallback)
}

func listPages[Page, Item any](
	ctx context.Context,
	c *Client,
	baseURL, quotaProject, pageParam string,
	pageSize int,
	extract func(Page) ([]Item, string),
) ([]Item, error) {
	var all []Item
	pageToken := ""
	for {
		params := url.Values{}
		if pageParam != "" && pageSize > 0 {
			params.Set(pageParam, strconv.Itoa(pageSize))
		}
		if pageToken != "" {
			params.Set("pageToken", pageToken)
		}
		var page Page
		if err := c.doJSON(ctx, http.MethodGet, appendQuery(baseURL, params), quotaProject, nil, &page); err != nil {
			return nil, err
		}
		items, next := extract(page)
		all = append(all, items...)
		if next == "" {
			return all, nil
		}
		pageToken = next
	}
}

func pollOperation[Op any](
	ctx context.Context,
	c *Client,
	endpoint, quotaProject string,
	isDone func(Op) bool,
	checkErr func(Op) error,
) (Op, error) {
	waitCtx, cancel := ensureDeadline(ctx, defaultLROTimeout)
	defer cancel()

	var zero Op
	for {
		if err := sleepContext(waitCtx, c.pollInterval); err != nil {
			return zero, err
		}
		var cur Op
		if err := c.doJSON(waitCtx, http.MethodGet, endpoint, quotaProject, nil, &cur); err != nil {
			return zero, err
		}
		if isDone(cur) {
			return cur, checkErr(cur)
		}
	}
}
