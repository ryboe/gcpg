package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/ryboe/gcpg/internal/auth"
	"github.com/ryboe/gcpg/internal/config"
	"github.com/ryboe/gcpg/internal/gcp"
)

type flightEntry[V any] struct {
	done chan struct{}
	val  V
	err  error
}

type singleflightCache[V any] struct {
	mu      sync.Mutex
	entries map[string]*flightEntry[V]
}

func (c *singleflightCache[V]) do(key string, fn func() (V, error)) (V, error) {
	c.mu.Lock()
	if c.entries == nil {
		c.entries = make(map[string]*flightEntry[V])
	}
	if entry, ok := c.entries[key]; ok {
		c.mu.Unlock()
		<-entry.done
		return entry.val, entry.err
	}
	entry := &flightEntry[V]{done: make(chan struct{})}
	c.entries[key] = entry
	c.mu.Unlock()

	entry.val, entry.err = fn()
	close(entry.done)
	return entry.val, entry.err
}

func (c *singleflightCache[V]) seed(key string, val V) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]*flightEntry[V])
	}
	if _, exists := c.entries[key]; exists {
		return
	}
	done := make(chan struct{})
	close(done)
	c.entries[key] = &flightEntry[V]{done: done, val: val}
}

type credCache struct {
	flights singleflightCache[*auth.Credentials]
}

func newCredCache() *credCache {
	return &credCache{}
}

func resolveCredCacheKey(rc *runContext, configCredsPath string) (string, error) {
	var (
		resolved string
		err      error
	)
	if os.Getenv("GOOGLE_APPLICATION_CREDENTIALS") == "" && configCredsPath == "" && rc.app.AuthOptions.DefaultADCPath != "" {
		resolved, err = config.ExpandHome(rc.app.AuthOptions.DefaultADCPath)
	} else {
		resolved, err = auth.ResolveCredentialPath(configCredsPath)
	}
	if err != nil {
		return "", err
	}
	return filepath.Clean(resolved), nil
}

func (c *credCache) load(rc *runContext, configCredsPath string) (*auth.Credentials, error) {
	key, err := resolveCredCacheKey(rc, configCredsPath)
	if err != nil {
		return nil, err
	}
	return c.flights.do(key, func() (*auth.Credentials, error) {
		return rc.loadCredentials(configCredsPath)
	})
}

func (c *credCache) seed(rc *runContext, configCredsPath string, creds *auth.Credentials) {
	if creds == nil {
		return
	}
	key, err := resolveCredCacheKey(rc, configCredsPath)
	if err != nil || key == "" {
		return
	}
	c.flights.seed(key, creds)
}

type statusEvalCache struct {
	creds     *credCache
	relays    singleflightCache[gcp.CloudRunService]
	subnets   singleflightCache[[]gcp.Subnetwork]
	runPerms  singleflightCache[[]string]
	projPerms singleflightCache[[]string]
}

func newStatusEvalCache() *statusEvalCache {
	return &statusEvalCache{creds: newCredCache()}
}

func (c *statusEvalCache) getCloudRunService(ctx context.Context, client *gcp.Client, credKey, project, region, serviceID string) (gcp.CloudRunService, error) {
	key := credKey + "\x00" + project + "\x00" + region + "\x00" + serviceID
	return c.relays.do(key, func() (gcp.CloudRunService, error) {
		return client.GetCloudRunService(ctx, project, region, serviceID)
	})
}

func (c *statusEvalCache) listSubnetworks(ctx context.Context, client *gcp.Client, credKey, project, region string) ([]gcp.Subnetwork, error) {
	key := credKey + "\x00" + project + "\x00" + region
	return c.subnets.do(key, func() ([]gcp.Subnetwork, error) {
		return client.ListSubnetworks(ctx, project, region)
	})
}

func (c *statusEvalCache) testCloudRunPermissions(ctx context.Context, client *gcp.Client, credKey, project, region, serviceID string, perms []string) ([]string, error) {
	key := credKey + "\x00" + project + "\x00" + region + "\x00" + serviceID + "\x00" + strings.Join(perms, ",")
	return c.runPerms.do(key, func() ([]string, error) {
		return client.TestCloudRunPermissions(ctx, project, region, serviceID, perms)
	})
}

func (c *statusEvalCache) testProjectPermissions(ctx context.Context, client *gcp.Client, credKey, project string, perms []string) ([]string, error) {
	key := credKey + "\x00" + project + "\x00" + strings.Join(perms, ",")
	return c.projPerms.do(key, func() ([]string, error) {
		return client.TestProjectPermissions(ctx, project, perms)
	})
}
