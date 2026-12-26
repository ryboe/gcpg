package gcp

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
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

	maxAPIResponseBytes = 16 << 20 // 16 MiB bound on control-plane JSON bodies.
	defaultPollInterval = 1500 * time.Millisecond
	defaultLROTimeout   = 5 * time.Minute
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
	Endpoints    Endpoints
	HTTPClient   *http.Client
	PollInterval time.Duration
}

// Client is a thin net/http + encoding/json/v2 REST client for GCP APIs.
type Client struct {
	creds        *auth.Credentials
	endpoints    Endpoints
	httpClient   *http.Client
	pollInterval time.Duration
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
	return &Client{
		creds:        creds,
		endpoints:    ep,
		httpClient:   httpClient,
		pollInterval: poll,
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
	accessTok, _, err := c.creds.AccessToken(ctx)
	if err != nil {
		return fmt.Errorf("authenticate control-plane request: %w", err)
	}

	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal GCP request body: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return fmt.Errorf("create GCP request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessTok)
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if quotaProject != "" && c.creds.IsAuthorizedUser() {
		req.Header.Set("X-Goog-User-Project", quotaProject)
	}

	res, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("execute GCP request %s: %w", sanitizeURLForError(fullURL), err)
	}
	defer res.Body.Close() //nolint:errcheck // body read errors are already checked; close is transport cleanup

	respBytes, err := io.ReadAll(io.LimitReader(res.Body, maxAPIResponseBytes))
	if err != nil {
		return fmt.Errorf("read GCP response: %w", err)
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return parseAPIError(res.StatusCode, respBytes)
	}
	if respOut == nil || len(bytes.TrimSpace(respBytes)) == 0 {
		return nil
	}
	if err := json.Unmarshal(respBytes, respOut); err != nil {
		return fmt.Errorf("decode GCP JSON response from %s: %w", sanitizeURLForError(fullURL), err)
	}
	return nil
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
	baseURL, quotaProject string,
	extract func(Page) ([]Item, string),
) ([]Item, error) {
	var all []Item
	pageToken := ""
	for {
		params := url.Values{}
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
) error {
	waitCtx, cancel := ensureDeadline(ctx, defaultLROTimeout)
	defer cancel()

	for {
		if err := sleepContext(waitCtx, c.pollInterval); err != nil {
			return err
		}
		var cur Op
		if err := c.doJSON(waitCtx, http.MethodGet, endpoint, quotaProject, nil, &cur); err != nil {
			return err
		}
		if isDone(cur) {
			return checkErr(cur)
		}
	}
}
