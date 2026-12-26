package gcp

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
)

// CloudSQLInstance represents the Cloud SQL Admin API v1 instance resource.
type CloudSQLInstance struct {
	Name                     string              `json:"name"`
	Project                  string              `json:"project"`
	Region                   string              `json:"region"`
	DatabaseVersion          string              `json:"databaseVersion"`
	State                    string              `json:"state"`
	ConnectionName           string              `json:"connectionName"`
	DNSName                  string              `json:"dnsName"`
	DNSNames                 []CloudSQLDNSName   `json:"dnsNames"`
	IPAddresses              []CloudSQLIPAddress `json:"ipAddresses"`
	PSCServiceAttachmentLink string              `json:"pscServiceAttachmentLink"`
	Settings                 CloudSQLSettings    `json:"settings"`
}

type CloudSQLDNSName struct {
	Name           string `json:"name"`
	ConnectionType string `json:"connectionType"`
	DNSScope       string `json:"dnsScope"`
	RecordManager  string `json:"recordManager"`
}

type CloudSQLIPAddress struct {
	Type      string `json:"type"`
	IPAddress string `json:"ipAddress"`
}

type CloudSQLSettings struct {
	IPConfiguration CloudSQLIPConfig       `json:"ipConfiguration"`
	DatabaseFlags   []CloudSQLDatabaseFlag `json:"databaseFlags"`
}

type CloudSQLIPConfig struct {
	PrivateNetwork string `json:"privateNetwork"`
}

type CloudSQLDatabaseFlag struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type listCloudSQLResponse struct {
	Items         []CloudSQLInstance `json:"items"`
	NextPageToken string             `json:"nextPageToken"`
}

// GetCloudSQLInstance fetches a single Cloud SQL instance via SQL Admin REST v1.
func (c *Client) GetCloudSQLInstance(ctx context.Context, project, instance string) (CloudSQLInstance, error) {
	endpoint := fmt.Sprintf("%s/v1/projects/%s/instances/%s",
		c.endpoints.SQLAdmin, url.PathEscape(project), url.PathEscape(instance))
	var out CloudSQLInstance
	if err := c.doJSON(ctx, http.MethodGet, endpoint, project, nil, &out); err != nil {
		return CloudSQLInstance{}, err
	}
	return out, nil
}

// ListCloudSQLInstances lists all Cloud SQL instances in a project (paginated).
func (c *Client) ListCloudSQLInstances(ctx context.Context, project string) ([]CloudSQLInstance, error) {
	base := fmt.Sprintf("%s/v1/projects/%s/instances", c.endpoints.SQLAdmin, url.PathEscape(project))
	return listPages(ctx, c, base, project, "maxResults", 1000, func(p listCloudSQLResponse) ([]CloudSQLInstance, string) {
		return p.Items, p.NextPageToken
	})
}
