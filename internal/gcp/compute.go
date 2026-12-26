package gcp

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"github.com/ryboe/gcpg/internal/shellquote"
)

// Subnetwork represents a Compute Engine regional subnetwork.
type Subnetwork struct {
	Name           string `json:"name"`
	Region         string `json:"region"`
	Network        string `json:"network"`
	IPCidrRange    string `json:"ipCidrRange"`
	Purpose        string `json:"purpose"`
	StackType      string `json:"stackType"`
	IPv6AccessType string `json:"ipv6AccessType"`
	SelfLink       string `json:"selfLink"`
}

// ForwardingRule represents a Compute Engine regional forwarding rule (e.g. PSC endpoint).
type ForwardingRule struct {
	Name                string `json:"name"`
	Region              string `json:"region"`
	Network             string `json:"network"`
	Subnetwork          string `json:"subnetwork"`
	Target              string `json:"target"`
	IPAddress           string `json:"IPAddress"`
	PSCConnectionStatus string `json:"pscConnectionStatus"`
}

// Network represents a Compute Engine global VPC network resource.
type Network struct {
	Name                                  string `json:"name"`
	SelfLink                              string `json:"selfLink"`
	NetworkFirewallPolicyEnforcementOrder string `json:"networkFirewallPolicyEnforcementOrder"`
}

// Firewall represents a Compute Engine VPC firewall rule.
type Firewall struct {
	Name                  string         `json:"name,omitzero"`
	Network               string         `json:"network,omitzero"`
	Direction             string         `json:"direction,omitzero"`
	Priority              int            `json:"priority"`
	Description           string         `json:"description,omitzero"`
	TargetTags            []string       `json:"targetTags,omitzero"`
	TargetServiceAccounts []string       `json:"targetServiceAccounts,omitzero"`
	DestinationRanges     []string       `json:"destinationRanges,omitzero"`
	Allowed               []FirewallRule `json:"allowed,omitzero"`
	Denied                []FirewallRule `json:"denied,omitzero"`
	Disabled              bool           `json:"disabled"`
}

type firewallClearTargetSAPatch struct {
	Priority              int            `json:"priority"`
	Description           string         `json:"description,omitzero"`
	TargetTags            []string       `json:"targetTags,omitzero"`
	TargetServiceAccounts any            `json:"targetServiceAccounts"`
	DestinationRanges     []string       `json:"destinationRanges,omitzero"`
	Allowed               []FirewallRule `json:"allowed,omitzero"`
	Denied                []FirewallRule `json:"denied,omitzero"`
	Disabled              bool           `json:"disabled"`
}

// FirewallRule represents one allowed or denied protocol/ports entry.
type FirewallRule struct {
	IPProtocol string   `json:"IPProtocol"`
	Ports      []string `json:"ports,omitzero"`
}

// EffectiveFirewallsResponse represents Compute networks.getEffectiveFirewalls output.
type EffectiveFirewallsResponse struct {
	Firewalls       []Firewall                    `json:"firewalls"`
	FirewallPolicys []EffectiveFirewallPolicyItem `json:"firewallPolicys"`
}

// EffectiveFirewallPolicyItem represents a Global Network or Hierarchical
// firewall policy entry returned by networks.getEffectiveFirewalls.
type EffectiveFirewallPolicyItem struct {
	Name      string                        `json:"name"`
	ShortName string                        `json:"shortName"`
	Type      string                        `json:"type"`
	Priority  int                           `json:"priority"`
	Rules     []EffectiveFirewallPolicyRule `json:"rules"`
}

// FirewallPolicySecureTag matches Compute v1 FirewallPolicyRuleSecureTag.
type FirewallPolicySecureTag struct {
	Name  string `json:"name"`
	State string `json:"state"`
}

type EffectiveFirewallPolicyRule struct {
	Priority              int                       `json:"priority"`
	Direction             string                    `json:"direction"`
	Action                string                    `json:"action"`
	Description           string                    `json:"description"`
	Disabled              bool                      `json:"disabled"`
	TargetSecureTags      []FirewallPolicySecureTag `json:"targetSecureTags"`
	TargetServiceAccounts []string                  `json:"targetServiceAccounts"`
}

type computeOperation struct {
	Name                string `json:"name"`
	Status              string `json:"status"`
	HTTPErrorStatusCode int    `json:"httpErrorStatusCode,omitzero"`
	Error               *struct {
		Errors []struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
	} `json:"error"`
}

type listSubnetworksResponse struct {
	Items         []Subnetwork `json:"items"`
	NextPageToken string       `json:"nextPageToken"`
}

type listForwardingRulesResponse struct {
	Items         []ForwardingRule `json:"items"`
	NextPageToken string           `json:"nextPageToken"`
}

// ListSubnetworks lists Compute subnetworks in (project, region).
func (c *Client) ListSubnetworks(ctx context.Context, project, region string) ([]Subnetwork, error) {
	base := fmt.Sprintf("%s/compute/v1/projects/%s/regions/%s/subnetworks",
		c.endpoints.Compute, url.PathEscape(project), url.PathEscape(region))
	return listPages(ctx, c, base, project, "maxResults", 500, func(p listSubnetworksResponse) ([]Subnetwork, string) {
		return p.Items, p.NextPageToken
	})
}

// ListForwardingRules lists Compute regional forwarding rules in (project, region).
func (c *Client) ListForwardingRules(ctx context.Context, project, region string) ([]ForwardingRule, error) {
	base := fmt.Sprintf("%s/compute/v1/projects/%s/regions/%s/forwardingRules",
		c.endpoints.Compute, url.PathEscape(project), url.PathEscape(region))
	return listPages(ctx, c, base, project, "maxResults", 500, func(p listForwardingRulesResponse) ([]ForwardingRule, string) {
		return p.Items, p.NextPageToken
	})
}

// GetFirewall fetches a single VPC firewall rule by name.
func (c *Client) GetFirewall(ctx context.Context, project, name string) (Firewall, error) {
	endpoint := fmt.Sprintf("%s/compute/v1/projects/%s/global/firewalls/%s",
		c.endpoints.Compute, url.PathEscape(project), url.PathEscape(name))
	var fw Firewall
	if err := c.doJSON(ctx, http.MethodGet, endpoint, project, nil, &fw); err != nil {
		return Firewall{}, err
	}
	return fw, nil
}

// CreateFirewall creates a VPC firewall rule and waits for its global operation.
func (c *Client) CreateFirewall(ctx context.Context, project string, fw Firewall) error {
	endpoint := fmt.Sprintf("%s/compute/v1/projects/%s/global/firewalls",
		c.endpoints.Compute, url.PathEscape(project))
	var op computeOperation
	if err := c.doJSON(ctx, http.MethodPost, endpoint, project, fw, &op); err != nil {
		return err
	}
	return c.waitGlobalComputeOp(ctx, project, op)
}

// PatchFirewall updates a VPC firewall rule and waits for its global operation.
// When clearTargetServiceAccounts is true, the JSON Merge Patch payload sends
// `"targetServiceAccounts": null` so Compute Engine allows setting targetTags.
func (c *Client) PatchFirewall(ctx context.Context, project, name string, fw Firewall, clearTargetServiceAccounts bool) error {
	endpoint := fmt.Sprintf("%s/compute/v1/projects/%s/global/firewalls/%s",
		c.endpoints.Compute, url.PathEscape(project), url.PathEscape(name))
	var body any = fw
	if clearTargetServiceAccounts {
		body = firewallClearTargetSAPatch{
			Priority:              fw.Priority,
			Description:           fw.Description,
			TargetTags:            fw.TargetTags,
			TargetServiceAccounts: nil,
			DestinationRanges:     fw.DestinationRanges,
			Allowed:               fw.Allowed,
			Denied:                fw.Denied,
			Disabled:              fw.Disabled,
		}
	}
	var op computeOperation
	if err := c.doJSON(ctx, http.MethodPatch, endpoint, project, body, &op); err != nil {
		return err
	}
	return c.waitGlobalComputeOp(ctx, project, op)
}

// DeleteFirewall deletes a VPC firewall rule and waits for its global operation.
func (c *Client) DeleteFirewall(ctx context.Context, project, name string) error {
	endpoint := fmt.Sprintf("%s/compute/v1/projects/%s/global/firewalls/%s",
		c.endpoints.Compute, url.PathEscape(project), url.PathEscape(name))
	var op computeOperation
	if err := c.doJSON(ctx, http.MethodDelete, endpoint, project, nil, &op); err != nil {
		return err
	}
	return c.waitGlobalComputeOp(ctx, project, op)
}

// GetNetwork fetches a Compute Engine VPC network resource (used to read
// networkFirewallPolicyEnforcementOrder).
func (c *Client) GetNetwork(ctx context.Context, project, network string) (Network, error) {
	endpoint := fmt.Sprintf("%s/compute/v1/projects/%s/global/networks/%s",
		c.endpoints.Compute, url.PathEscape(project), url.PathEscape(network))
	var out Network
	if err := c.doJSON(ctx, http.MethodGet, endpoint, project, nil, &out); err != nil {
		return Network{}, err
	}
	return out, nil
}

// GetEffectiveFirewalls fetches effective VPC and global/hierarchical firewall rules.
func (c *Client) GetEffectiveFirewalls(ctx context.Context, project, network string) (EffectiveFirewallsResponse, error) {
	endpoint := fmt.Sprintf("%s/compute/v1/projects/%s/global/networks/%s/getEffectiveFirewalls",
		c.endpoints.Compute, url.PathEscape(project), url.PathEscape(network))
	var out EffectiveFirewallsResponse
	if err := c.doJSON(ctx, http.MethodGet, endpoint, project, nil, &out); err != nil {
		return EffectiveFirewallsResponse{}, err
	}
	return out, nil
}

// GetRegionalEffectiveFirewalls fetches regional network firewall policies
// effective on (project, region, network).
func (c *Client) GetRegionalEffectiveFirewalls(ctx context.Context, project, region, network string) (EffectiveFirewallsResponse, error) {
	base := fmt.Sprintf("%s/compute/v1/projects/%s/regions/%s/firewallPolicies/getEffectiveFirewalls",
		c.endpoints.Compute, url.PathEscape(project), url.PathEscape(region))
	networkRef := fmt.Sprintf("projects/%s/global/networks/%s", project, network)
	endpoint := appendQuery(base, url.Values{"network": {networkRef}})
	var out EffectiveFirewallsResponse
	if err := c.doJSON(ctx, http.MethodGet, endpoint, project, nil, &out); err != nil {
		return EffectiveFirewallsResponse{}, err
	}
	return out, nil
}

func (c *Client) waitGlobalComputeOp(ctx context.Context, project string, op computeOperation) error {
	if op.Name == "" || op.Status == "DONE" {
		return checkComputeOpError(op)
	}
	endpoint := fmt.Sprintf("%s/compute/v1/projects/%s/global/operations/%s",
		c.endpoints.Compute, url.PathEscape(project), url.PathEscape(op.Name))
	_, err := pollOperation(ctx, c, endpoint, project, func(cur computeOperation) bool { return cur.Status == "DONE" }, checkComputeOpError)
	return err
}

func checkComputeOpError(op computeOperation) error {
	if op.Error == nil || len(op.Error.Errors) == 0 {
		return nil
	}
	first := op.Error.Errors[0]
	reasons := make([]string, 0, len(op.Error.Errors))
	for _, e := range op.Error.Errors {
		if e.Code != "" {
			reasons = append(reasons, e.Code)
		}
	}
	statusCode := op.HTTPErrorStatusCode
	if statusCode == 0 {
		statusCode = computeErrorCodeToHTTPStatus(first.Code)
	}
	apiErr := &APIError{
		StatusCode: statusCode,
		Reason:     first.Code,
		Reasons:    reasons,
		Message:    first.Message,
	}
	return fmt.Errorf("compute operation %s failed: %w", shellquote.Sanitize(op.Name), apiErr)
}

func computeErrorCodeToHTTPStatus(code string) int {
	switch code {
	case "RESOURCE_ALREADY_EXISTS", "ALREADY_EXISTS", "CONFLICT":
		return http.StatusConflict
	case "RESOURCE_NOT_FOUND", "NOT_FOUND":
		return http.StatusNotFound
	case "CONDITION_NOT_MET", "PRECONDITION_FAILED":
		return http.StatusPreconditionFailed
	case "FORBIDDEN", "PERMISSION_DENIED", "ACCESS_NOT_CONFIGURED", "SERVICE_DISABLED":
		return http.StatusForbidden
	case "QUOTA_EXCEEDED", "RATE_LIMIT_EXCEEDED", "RESOURCE_EXHAUSTED":
		return http.StatusTooManyRequests
	case "INVALID_FIELD_VALUE", "INVALID_USAGE", "BAD_REQUEST":
		return http.StatusBadRequest
	default:
		return http.StatusInternalServerError
	}
}
