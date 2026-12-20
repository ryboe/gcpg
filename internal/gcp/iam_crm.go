package gcp

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// ServiceAccount represents an IAM v1 ServiceAccount resource.
type ServiceAccount struct {
	Name        string `json:"name"`
	ProjectID   string `json:"projectId"`
	Email       string `json:"email"`
	DisplayName string `json:"displayName"`
	Disabled    bool   `json:"disabled"`
}

type createServiceAccountRequest struct {
	AccountID      string `json:"accountId"`
	ServiceAccount struct {
		DisplayName string `json:"displayName,omitzero"`
		Description string `json:"description,omitzero"`
	} `json:"serviceAccount"`
}

// GetServiceAccount fetches an IAM service account by email.
func (c *Client) GetServiceAccount(ctx context.Context, project, email string) (ServiceAccount, error) {
	endpoint := fmt.Sprintf("%s/v1/projects/%s/serviceAccounts/%s",
		c.endpoints.IAM, url.PathEscape(project), url.PathEscape(email))
	var sa ServiceAccount
	if err := c.doJSON(ctx, http.MethodGet, endpoint, project, nil, &sa); err != nil {
		return ServiceAccount{}, err
	}
	return sa, nil
}

// CreateServiceAccount creates a zero-role IAM service account in project.
func (c *Client) CreateServiceAccount(ctx context.Context, project, accountID, displayName, description string) (ServiceAccount, error) {
	endpoint := fmt.Sprintf("%s/v1/projects/%s/serviceAccounts",
		c.endpoints.IAM, url.PathEscape(project))
	var req createServiceAccountRequest
	req.AccountID = accountID
	req.ServiceAccount.DisplayName = displayName
	req.ServiceAccount.Description = description

	var sa ServiceAccount
	if err := c.doJSON(ctx, http.MethodPost, endpoint, project, req, &sa); err != nil {
		return ServiceAccount{}, err
	}
	return sa, nil
}

// Project represents a Cloud Resource Manager v3 Project resource.
type Project struct {
	Name      string `json:"name"`      // "projects/<project-number>"
	ProjectID string `json:"projectId"` // "<project-id>"
}

// Number extracts the numeric project ID from Name ("projects/<number>").
func (p Project) Number() string {
	return strings.TrimPrefix(p.Name, "projects/")
}

// GetProject fetches project metadata (including numeric project number).
func (c *Client) GetProject(ctx context.Context, projectID string) (Project, error) {
	endpoint := fmt.Sprintf("%s/v3/projects/%s", c.endpoints.CRM, url.PathEscape(projectID))
	var out Project
	if err := c.doJSON(ctx, http.MethodGet, endpoint, projectID, nil, &out); err != nil {
		return Project{}, err
	}
	return out, nil
}

// TestProjectPermissions checks project-level IAM permissions via CRM v3.
func (c *Client) TestProjectPermissions(ctx context.Context, projectID string, perms []string) ([]string, error) {
	endpoint := fmt.Sprintf("%s/v3/projects/%s:testIamPermissions", c.endpoints.CRM, url.PathEscape(projectID))
	var resp testIAMPermissionsResponse
	if err := c.doJSON(ctx, http.MethodPost, endpoint, projectID, testIAMPermissionsRequest{Permissions: perms}, &resp); err != nil {
		return nil, err
	}
	return resp.Permissions, nil
}
