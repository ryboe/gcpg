package gcp

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/ryboe/gcpg/internal/shellquote"
)

// FlexInt64 decodes GCP REST protobuf int64 fields encoded as either JSON
// strings (standard protojson, e.g. "2") or JSON numbers (e.g. 2).
type FlexInt64 int64

// UnmarshalJSON parses either a quoted or unquoted base-10 int64 JSON value.
func (n *FlexInt64) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "" || s == "null" {
		*n = 0
		return nil
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return fmt.Errorf("parse int64 %q: %w", string(data), err)
	}
	*n = FlexInt64(v)
	return nil
}

// CloudRunService represents a Cloud Run Admin API v2 Service resource.
// NOTE: InvokerIamDisabled and MinInstanceCount deliberately avoid omitzero on
// PATCH payloads so reconciling true->false or >0->0 always serializes cleanly.
type CloudRunService struct {
	Name               string                        `json:"name,omitzero"`
	Labels             map[string]string             `json:"labels,omitzero"`
	Ingress            string                        `json:"ingress,omitzero"`
	InvokerIAMDisabled bool                          `json:"invokerIamDisabled"`
	CustomAudiences    []string                      `json:"customAudiences,omitzero"`
	Template           *CloudRunRevision             `json:"template,omitzero"`
	Traffic            []CloudRunTrafficTarget       `json:"traffic,omitzero"`
	TrafficStatuses    []CloudRunTrafficTargetStatus `json:"trafficStatuses,omitzero"`
	URI                string                        `json:"uri,omitzero"`
	Etag               string                        `json:"etag,omitzero"`
	Generation         FlexInt64                     `json:"generation,omitzero"`
	ObservedGeneration FlexInt64                     `json:"observedGeneration,omitzero"`
	Reconciling        bool                          `json:"reconciling,omitzero"`
	TerminalCondition  *CloudRunCondition            `json:"terminalCondition,omitzero"`
	Conditions         []CloudRunCondition           `json:"conditions,omitzero"`
}

type CloudRunTrafficTarget struct {
	Type     string `json:"type,omitzero"`
	Revision string `json:"revision,omitzero"`
	Percent  int    `json:"percent,omitzero"`
	Tag      string `json:"tag,omitzero"`
}

type CloudRunTrafficTargetStatus struct {
	Type     string `json:"type,omitzero"`
	Revision string `json:"revision,omitzero"`
	Percent  int    `json:"percent,omitzero"`
	Tag      string `json:"tag,omitzero"`
	URI      string `json:"uri,omitzero"`
}

type CloudRunRevision struct {
	ServiceAccount                string              `json:"serviceAccount,omitzero"`
	Timeout                       string              `json:"timeout,omitzero"`
	MaxInstanceRequestConcurrency int                 `json:"maxInstanceRequestConcurrency,omitzero"`
	Scaling                       *CloudRunScaling    `json:"scaling,omitzero"`
	VPCAccess                     *CloudRunVPCAccess  `json:"vpcAccess,omitzero"`
	Containers                    []CloudRunContainer `json:"containers,omitzero"`
}

type CloudRunScaling struct {
	MinInstanceCount int `json:"minInstanceCount"`
	MaxInstanceCount int `json:"maxInstanceCount,omitzero"`
}

type CloudRunVPCAccess struct {
	Egress            string                     `json:"egress,omitzero"`
	NetworkInterfaces []CloudRunNetworkInterface `json:"networkInterfaces,omitzero"`
}

type CloudRunNetworkInterface struct {
	Network    string   `json:"network,omitzero"`
	Subnetwork string   `json:"subnetwork,omitzero"`
	Tags       []string `json:"tags,omitzero"`
}

type CloudRunContainer struct {
	Image        string             `json:"image,omitzero"`
	Command      []string           `json:"command,omitzero"`
	Args         []string           `json:"args,omitzero"`
	Env          []CloudRunEnvVar   `json:"env,omitzero"`
	Resources    *CloudRunResources `json:"resources,omitzero"`
	StartupProbe *CloudRunProbe     `json:"startupProbe,omitzero"`
}

type CloudRunEnvVar struct {
	Name        string         `json:"name"`
	Value       string         `json:"value"`
	ValueSource map[string]any `json:"valueSource,omitzero"`
}

type CloudRunResources struct {
	Limits          map[string]string `json:"limits,omitzero"`
	CPUIdle         bool              `json:"cpuIdle"`
	StartupCPUBoost bool              `json:"startupCpuBoost"`
}

type CloudRunProbe struct {
	HTTPGet *CloudRunHTTPGetAction `json:"httpGet,omitzero"`
}

type CloudRunHTTPGetAction struct {
	Path string `json:"path"`
	Port int    `json:"port,omitzero"`
}

type CloudRunCondition struct {
	Type    string `json:"type"`
	State   string `json:"state"`
	Status  string `json:"status"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

// IsReady reports whether a Cloud Run condition represents Ready/Succeeded.
// Cloud Run v2 uses state == "CONDITION_SUCCEEDED" (or legacy status == "TRUE").
func (c *CloudRunCondition) IsReady() bool {
	if c == nil {
		return false
	}
	return c.State == "CONDITION_SUCCEEDED" || strings.EqualFold(c.Status, "TRUE")
}

type cloudRunLocation struct {
	LocationID string `json:"locationId"`
	Name       string `json:"name"`
}

type listCloudRunLocationsResponse struct {
	Locations     []cloudRunLocation `json:"locations"`
	NextPageToken string             `json:"nextPageToken"`
}

type listCloudRunServicesResponse struct {
	Services      []CloudRunService `json:"services"`
	NextPageToken string            `json:"nextPageToken"`
}

type cloudRunOperation struct {
	Name     string           `json:"name"`
	Done     bool             `json:"done"`
	Response *CloudRunService `json:"response,omitzero"`
	Error    *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type testIAMPermissionsRequest struct {
	Permissions []string `json:"permissions"`
}

type testIAMPermissionsResponse struct {
	Permissions []string `json:"permissions"`
}

// ListCloudRunLocations returns available Cloud Run regions for project.
// Cloud Run exposes projects.locations.list on the v1 REST path.
func (c *Client) ListCloudRunLocations(ctx context.Context, project string) ([]string, error) {
	base := fmt.Sprintf("%s/v1/projects/%s/locations", c.endpoints.CloudRun, url.PathEscape(project))
	return listPages(ctx, c, base, project, "pageSize", 500, func(p listCloudRunLocationsResponse) ([]string, string) {
		regions := make([]string, 0, len(p.Locations))
		for _, loc := range p.Locations {
			if loc.LocationID != "" {
				regions = append(regions, loc.LocationID)
			}
		}
		return regions, p.NextPageToken
	})
}

// ListCloudRunServices lists Cloud Run v2 services in (project, region).
func (c *Client) ListCloudRunServices(ctx context.Context, project, region string) ([]CloudRunService, error) {
	base := fmt.Sprintf("%s/v2/projects/%s/locations/%s/services",
		c.endpoints.CloudRun, url.PathEscape(project), url.PathEscape(region))
	return listPages(ctx, c, base, project, "pageSize", 1000, func(p listCloudRunServicesResponse) ([]CloudRunService, string) {
		return p.Services, p.NextPageToken
	})
}

// GetCloudRunService fetches a Cloud Run v2 service.
func (c *Client) GetCloudRunService(ctx context.Context, project, region, serviceID string) (CloudRunService, error) {
	endpoint := fmt.Sprintf("%s/v2/projects/%s/locations/%s/services/%s",
		c.endpoints.CloudRun, url.PathEscape(project), url.PathEscape(region), url.PathEscape(serviceID))
	var svc CloudRunService
	if err := c.doJSON(ctx, http.MethodGet, endpoint, project, nil, &svc); err != nil {
		return CloudRunService{}, err
	}
	return svc, nil
}

// CreateCloudRunService creates a Cloud Run v2 service, waits for the LRO, and
// returns the reconciled service.
func (c *Client) CreateCloudRunService(ctx context.Context, project, region, serviceID string, svc CloudRunService) (CloudRunService, error) {
	waitCtx, cancel := ensureDeadline(ctx, defaultLROTimeout)
	defer cancel()

	base := fmt.Sprintf("%s/v2/projects/%s/locations/%s/services",
		c.endpoints.CloudRun, url.PathEscape(project), url.PathEscape(region))
	params := url.Values{"serviceId": {serviceID}}
	var op cloudRunOperation
	if err := c.doJSON(waitCtx, http.MethodPost, appendQuery(base, params), project, svc, &op); err != nil {
		return CloudRunService{}, err
	}
	return c.finishCloudRunServiceMutation(waitCtx, project, region, serviceID, op)
}

// PatchCloudRunService patches a Cloud Run v2 service with an explicit
// updateMask and etag, waits for the LRO, and returns the reconciled service.
func (c *Client) PatchCloudRunService(ctx context.Context, project, region, serviceID string, svc CloudRunService, updateMask []string) (CloudRunService, error) {
	waitCtx, cancel := ensureDeadline(ctx, defaultLROTimeout)
	defer cancel()

	base := fmt.Sprintf("%s/v2/projects/%s/locations/%s/services/%s",
		c.endpoints.CloudRun, url.PathEscape(project), url.PathEscape(region), url.PathEscape(serviceID))
	params := url.Values{}
	if len(updateMask) > 0 {
		params.Set("updateMask", strings.Join(updateMask, ","))
	}
	var op cloudRunOperation
	if err := c.doJSON(waitCtx, http.MethodPatch, appendQuery(base, params), project, svc, &op); err != nil {
		return CloudRunService{}, err
	}
	return c.finishCloudRunServiceMutation(waitCtx, project, region, serviceID, op)
}

func (c *Client) finishCloudRunServiceMutation(ctx context.Context, project, region, serviceID string, op cloudRunOperation) (CloudRunService, error) {
	finalOp, err := c.waitCloudRunOperation(ctx, project, op)
	if err != nil {
		return CloudRunService{}, err
	}
	var minGeneration FlexInt64
	if finalOp.Response != nil {
		minGeneration = finalOp.Response.Generation
	}
	return c.waitCloudRunServiceReady(ctx, project, region, serviceID, minGeneration)
}

// DeleteCloudRunService deletes a Cloud Run v2 service and waits for the LRO.
func (c *Client) DeleteCloudRunService(ctx context.Context, project, region, serviceID string) error {
	endpoint := fmt.Sprintf("%s/v2/projects/%s/locations/%s/services/%s",
		c.endpoints.CloudRun, url.PathEscape(project), url.PathEscape(region), url.PathEscape(serviceID))
	var op cloudRunOperation
	if err := c.doJSON(ctx, http.MethodDelete, endpoint, project, nil, &op); err != nil {
		return err
	}
	_, err := c.waitCloudRunOperation(ctx, project, op)
	return err
}

// TestCloudRunPermissions tests resource-level IAM permissions on a Cloud Run service.
func (c *Client) TestCloudRunPermissions(ctx context.Context, project, region, serviceID string, perms []string) ([]string, error) {
	endpoint := fmt.Sprintf("%s/v2/projects/%s/locations/%s/services/%s:testIamPermissions",
		c.endpoints.CloudRun, url.PathEscape(project), url.PathEscape(region), url.PathEscape(serviceID))
	var resp testIAMPermissionsResponse
	if err := c.doJSON(ctx, http.MethodPost, endpoint, project, testIAMPermissionsRequest{Permissions: perms}, &resp); err != nil {
		return nil, err
	}
	return resp.Permissions, nil
}

func (c *Client) waitCloudRunOperation(ctx context.Context, project string, op cloudRunOperation) (cloudRunOperation, error) {
	if op.Name == "" || op.Done {
		return op, checkCloudRunOpError(op)
	}
	endpoint := fmt.Sprintf("%s/v2/%s", c.endpoints.CloudRun, strings.TrimLeft(op.Name, "/"))
	return pollOperation(ctx, c, endpoint, project, func(cur cloudRunOperation) bool { return cur.Done }, checkCloudRunOpError)
}

func checkCloudRunOpError(op cloudRunOperation) error {
	if op.Error == nil {
		return nil
	}
	httpCode, grpcStatus := grpcCodeToHTTPStatus(op.Error.Code)
	apiErr := &APIError{
		StatusCode: httpCode,
		Status:     grpcStatus,
		Message:    op.Error.Message,
	}
	return fmt.Errorf("cloud run operation %s failed: %w", shellquote.Sanitize(op.Name), apiErr)
}

func grpcCodeToHTTPStatus(code int) (httpCode int, status string) {
	switch code {
	case 3:
		return http.StatusBadRequest, "INVALID_ARGUMENT"
	case 4:
		return http.StatusGatewayTimeout, "DEADLINE_EXCEEDED"
	case 5:
		return http.StatusNotFound, "NOT_FOUND"
	case 6:
		return http.StatusConflict, "ALREADY_EXISTS"
	case 7:
		return http.StatusForbidden, "PERMISSION_DENIED"
	case 8:
		return http.StatusTooManyRequests, "RESOURCE_EXHAUSTED"
	case 9:
		return http.StatusPreconditionFailed, "FAILED_PRECONDITION"
	case 10:
		return http.StatusConflict, "ABORTED"
	case 13:
		return http.StatusInternalServerError, "INTERNAL"
	case 14:
		return http.StatusServiceUnavailable, "UNAVAILABLE"
	case 16:
		return http.StatusUnauthorized, "UNAUTHENTICATED"
	default:
		return http.StatusInternalServerError, fmt.Sprintf("GRPC_%d", code)
	}
}

func isCloudRunServiceSettled(svc CloudRunService, minGeneration FlexInt64) bool {
	if svc.Reconciling || svc.TerminalCondition == nil {
		return false
	}
	targetGen := max(svc.Generation, minGeneration)
	if targetGen > 0 && svc.ObservedGeneration < targetGen {
		return false
	}
	return true
}

func (c *Client) waitCloudRunServiceReady(ctx context.Context, project, region, serviceID string, minGeneration FlexInt64) (CloudRunService, error) {
	waitCtx, cancel := ensureDeadline(ctx, defaultLROTimeout)
	defer cancel()

	for {
		svc, err := c.GetCloudRunService(waitCtx, project, region, serviceID)
		if err != nil {
			return CloudRunService{}, err
		}
		if isCloudRunServiceSettled(svc, minGeneration) {
			if svc.TerminalCondition.IsReady() {
				return svc, nil
			}
			return svc, fmt.Errorf("cloud run service %s failed readiness (%s): %s",
				serviceID, shellquote.Sanitize(svc.TerminalCondition.Reason), shellquote.Sanitize(svc.TerminalCondition.Message))
		}
		if err := sleepContext(waitCtx, c.pollInterval); err != nil {
			return CloudRunService{}, err
		}
	}
}
