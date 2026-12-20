package gcp

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
)

// AlloyDBCluster represents an AlloyDB Admin API v1 cluster resource.
type AlloyDBCluster struct {
	Name          string               `json:"name"`
	State         string               `json:"state"`
	Network       string               `json:"network"`
	NetworkConfig AlloyDBNetworkConfig `json:"networkConfig"`
}

type AlloyDBNetworkConfig struct {
	Network string `json:"network"`
}

// AlloyDBInstance represents an AlloyDB Admin API v1 instance resource.
type AlloyDBInstance struct {
	Name              string                   `json:"name"`
	State             string                   `json:"state"`
	InstanceType      string                   `json:"instanceType"`
	IPAddress         string                   `json:"ipAddress"`
	DatabaseFlags     map[string]string        `json:"databaseFlags"`
	PSCInstanceConfig AlloyDBPSCInstanceConfig `json:"pscInstanceConfig"`
	PSCInstanceInfo   AlloyDBPSCInstanceInfo   `json:"pscInstanceInfo"`
}

type AlloyDBPSCInstanceConfig struct {
	ServiceAttachmentLink string                    `json:"serviceAttachmentLink"`
	PSCDNSName            string                    `json:"pscDnsName"`
	PSCAutoConnections    []AlloyDBPSCAutoConnEntry `json:"pscAutoConnections"`
}

type AlloyDBPSCAutoConnEntry struct {
	ConsumerNetwork string `json:"consumerNetwork"`
	ConsumerProject string `json:"consumerProject"`
	IPAddress       string `json:"ipAddress"`
	Status          string `json:"status"`
}

type AlloyDBPSCInstanceInfo struct {
	PSCAutoDNSNames []string `json:"pscAutoDnsNames"`
}

type listAlloyDBClustersResponse struct {
	Clusters      []AlloyDBCluster `json:"clusters"`
	NextPageToken string           `json:"nextPageToken"`
}

type listAlloyDBInstancesResponse struct {
	Instances     []AlloyDBInstance `json:"instances"`
	NextPageToken string            `json:"nextPageToken"`
}

// GetAlloyDBCluster fetches an AlloyDB cluster via AlloyDB Admin REST v1.
func (c *Client) GetAlloyDBCluster(ctx context.Context, project, region, cluster string) (AlloyDBCluster, error) {
	endpoint := fmt.Sprintf("%s/v1/projects/%s/locations/%s/clusters/%s",
		c.endpoints.AlloyDB, url.PathEscape(project), url.PathEscape(region), url.PathEscape(cluster))
	var out AlloyDBCluster
	if err := c.doJSON(ctx, http.MethodGet, endpoint, project, nil, &out); err != nil {
		return AlloyDBCluster{}, err
	}
	return out, nil
}

// GetAlloyDBInstance fetches an AlloyDB instance via AlloyDB Admin REST v1.
func (c *Client) GetAlloyDBInstance(ctx context.Context, project, region, cluster, instance string) (AlloyDBInstance, error) {
	endpoint := fmt.Sprintf("%s/v1/projects/%s/locations/%s/clusters/%s/instances/%s",
		c.endpoints.AlloyDB, url.PathEscape(project), url.PathEscape(region), url.PathEscape(cluster), url.PathEscape(instance))
	var out AlloyDBInstance
	if err := c.doJSON(ctx, http.MethodGet, endpoint, project, nil, &out); err != nil {
		return AlloyDBInstance{}, err
	}
	return out, nil
}

// ListAlloyDBClusters lists all AlloyDB clusters in (project, region).
func (c *Client) ListAlloyDBClusters(ctx context.Context, project, region string) ([]AlloyDBCluster, error) {
	base := fmt.Sprintf("%s/v1/projects/%s/locations/%s/clusters",
		c.endpoints.AlloyDB, url.PathEscape(project), url.PathEscape(region))
	return listPages(ctx, c, base, project, func(p listAlloyDBClustersResponse) ([]AlloyDBCluster, string) {
		return p.Clusters, p.NextPageToken
	})
}

// ListAlloyDBInstances lists all AlloyDB instances in a cluster.
func (c *Client) ListAlloyDBInstances(ctx context.Context, project, region, cluster string) ([]AlloyDBInstance, error) {
	base := fmt.Sprintf("%s/v1/projects/%s/locations/%s/clusters/%s/instances",
		c.endpoints.AlloyDB, url.PathEscape(project), url.PathEscape(region), url.PathEscape(cluster))
	return listPages(ctx, c, base, project, func(p listAlloyDBInstancesResponse) ([]AlloyDBInstance, string) {
		return p.Instances, p.NextPageToken
	})
}
