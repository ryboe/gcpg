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

// Firewall represents a Compute Engine VPC firewall rule.
type Firewall struct {
	Name              string         `json:"name,omitzero"`
	Network           string         `json:"network,omitzero"`
	Direction         string         `json:"direction,omitzero"`
	Priority          int            `json:"priority"`
	Description       string         `json:"description,omitzero"`
	TargetTags        []string       `json:"targetTags,omitzero"`
	DestinationRanges []string       `json:"destinationRanges,omitzero"`
	Allowed           []FirewallRule `json:"allowed,omitzero"`
	Denied            []FirewallRule `json:"denied,omitzero"`
	Disabled          bool           `json:"disabled"`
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
	Priority         int                       `json:"priority"`
	Direction        string                    `json:"direction"`
	Action           string                    `json:"action"`
	Description      string                    `json:"description"`
	Disabled         bool                      `json:"disabled"`
	TargetSecureTags []FirewallPolicySecureTag `json:"targetSecureTags"`
}

type computeOperation struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Error  *struct {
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
	return listPages(ctx, c, base, project, func(p listSubnetworksResponse) ([]Subnetwork, string) {
		return p.Items, p.NextPageToken
	})
}

// ListForwardingRules lists Compute regional forwarding rules in (project, region).
func (c *Client) ListForwardingRules(ctx context.Context, project, region string) ([]ForwardingRule, error) {
	base := fmt.Sprintf("%s/compute/v1/projects/%s/regions/%s/forwardingRules",
		c.endpoints.Compute, url.PathEscape(project), url.PathEscape(region))
	return listPages(ctx, c, base, project, func(p listForwardingRulesResponse) ([]ForwardingRule, string) {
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
func (c *Client) PatchFirewall(ctx context.Context, project, name string, fw Firewall) error {
	endpoint := fmt.Sprintf("%s/compute/v1/projects/%s/global/firewalls/%s",
		c.endpoints.Compute, url.PathEscape(project), url.PathEscape(name))
	var op computeOperation
	if err := c.doJSON(ctx, http.MethodPatch, endpoint, project, fw, &op); err != nil {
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

// GetEffectiveFirewalls fetches effective VPC and hierarchical firewall rules.
func (c *Client) GetEffectiveFirewalls(ctx context.Context, project, network string) (EffectiveFirewallsResponse, error) {
	endpoint := fmt.Sprintf("%s/compute/v1/projects/%s/global/networks/%s/getEffectiveFirewalls",
		c.endpoints.Compute, url.PathEscape(project), url.PathEscape(network))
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
	return pollOperation(ctx, c, endpoint, project, func(cur computeOperation) bool { return cur.Status == "DONE" }, checkComputeOpError)
}

func checkComputeOpError(op computeOperation) error {
	if op.Error == nil || len(op.Error.Errors) == 0 {
		return nil
	}
	e := op.Error.Errors[0]
	return fmt.Errorf("compute operation %s failed (%s): %s",
		shellquote.Sanitize(op.Name), shellquote.Sanitize(e.Code), shellquote.Sanitize(e.Message))
}
