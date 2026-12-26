package tunnel

import (
	"context"
	"fmt"
	"net"
	"time"

	"cloud.google.com/go/alloydbconn"
	gauth "cloud.google.com/go/auth"
	"cloud.google.com/go/cloudsqlconn"

	"github.com/ryboe/gcpg/internal/auth"
	"github.com/ryboe/gcpg/internal/relay"
	"github.com/ryboe/gcpg/internal/uri"
)

const (
	cloudSQLLoginScope        = "https://www.googleapis.com/auth/sqlservice.login"
	alloyDBLoginScope         = "https://www.googleapis.com/auth/alloydb.login"
	connectorLoginMinValidity = 5 * time.Minute // exceeds cloudsqlconn's 4m30s IAM cert refresh buffer
)

type credsTokenProvider struct {
	creds       *auth.Credentials
	scope       string
	minValidity time.Duration
}

func (p credsTokenProvider) Token(ctx context.Context) (*gauth.Token, error) {
	tok, exp, err := p.creds.ScopedAccessToken(ctx, p.scope, p.minValidity)
	if err != nil {
		return nil, err
	}
	return &gauth.Token{
		Value:  tok,
		Type:   "Bearer",
		Expiry: exp,
	}, nil
}

func newConnectorAuthCredentials(creds *auth.Credentials, scope, quotaProject string, minValidity time.Duration) *gauth.Credentials {
	opts := &gauth.CredentialsOptions{
		TokenProvider: credsTokenProvider{
			creds:       creds,
			scope:       scope,
			minValidity: minValidity,
		},
	}
	if quotaProject != "" && creds.IsAuthorizedUser() {
		opts.QuotaProjectIDProvider = gauth.CredentialsPropertyFunc(func(context.Context) (string, error) {
			return quotaProject, nil
		})
	}
	return gauth.NewCredentials(opts)
}

// ConnectorDialer wraps a single reused cloudsqlconn.Dialer or alloydbconn.Dialer.
type ConnectorDialer struct {
	dialFn  UpstreamDialFunc
	closeFn func() error
}

// NewCustomConnectorDialer constructs a ConnectorDialer backed by custom
// callbacks (used in offline CLI tests to stub cloudsqlconn/alloydbconn).
func NewCustomConnectorDialer(dialFn UpstreamDialFunc, closeFn func() error) *ConnectorDialer {
	return &ConnectorDialer{dialFn: dialFn, closeFn: closeFn}
}

// Dial opens an end-to-end mTLS database connection through the Go connector.
func (d *ConnectorDialer) Dial(ctx context.Context) (net.Conn, error) {
	return d.dialFn(ctx)
}

// Close closes the underlying Go connector dialer.
func (d *ConnectorDialer) Close() error {
	if d.closeFn == nil {
		return nil
	}
	return d.closeFn()
}

// BuildPSCRewriteMap builds a PSC DNS -> discovered endpoint IP map when a
// unique forwarding rule IP was found for dt in its consumer VPC.
func BuildPSCRewriteMap(dt relay.DiscoveredTarget) map[string]string {
	if dt.Connectivity != relay.ModePSC || dt.UniquePSCEndpoint == "" {
		return nil
	}
	m := make(map[string]string, len(dt.PSCDNSNames))
	for _, dns := range dt.PSCDNSNames {
		m[dns] = dt.UniquePSCEndpoint
	}
	return m
}

// NewConnectorDialer initializes a single reused Cloud SQL or AlloyDB Go
// connector Dialer routed through relayDialer via WithDialFunc.
func NewConnectorDialer(ctx context.Context, creds *auth.Credentials, dt relay.DiscoveredTarget, relayDialer *RelayDialer) (*ConnectorDialer, error) {
	if dt.Target.Type == uri.TypeCloudSQL {
		return newCloudSQLConnector(ctx, creds, dt, relayDialer)
	}
	return newAlloyDBConnector(ctx, creds, dt, relayDialer)
}

func newCloudSQLConnector(ctx context.Context, creds *auth.Credentials, dt relay.DiscoveredTarget, relayDialer *RelayDialer) (*ConnectorDialer, error) {
	apiCreds := newConnectorAuthCredentials(creds, "", dt.Target.Project, auth.IDTokenSkewBuffer)
	loginCreds := newConnectorAuthCredentials(creds, cloudSQLLoginScope, "", connectorLoginMinValidity)
	opts := []cloudsqlconn.Option{
		cloudsqlconn.WithIAMAuthNCredentials(apiCreds, loginCreds),
		cloudsqlconn.WithIAMAuthN(),
		cloudsqlconn.WithBuiltInMetrics(false),
		cloudsqlconn.WithLazyRefresh(),
		cloudsqlconn.WithDialFunc(relayDialer.Dial),
		cloudsqlconn.WithDefaultDialOptions(cloudSQLIPOption(dt.Connectivity)),
	}
	if creds.IsAuthorizedUser() {
		opts = append(opts, cloudsqlconn.WithQuotaProject(dt.Target.Project))
	}

	d, err := cloudsqlconn.NewDialer(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("create Cloud SQL connector dialer: %w", err)
	}
	connName := dt.Target.String()
	return &ConnectorDialer{
		dialFn: func(dialCtx context.Context) (net.Conn, error) {
			return d.Dial(dialCtx, connName)
		},
		closeFn: d.Close,
	}, nil
}

func cloudSQLIPOption(mode relay.ConnectivityMode) cloudsqlconn.DialOption {
	if mode == relay.ModePSC {
		return cloudsqlconn.WithPSC()
	}
	return cloudsqlconn.WithPrivateIP()
}

func newAlloyDBConnector(ctx context.Context, creds *auth.Credentials, dt relay.DiscoveredTarget, relayDialer *RelayDialer) (*ConnectorDialer, error) {
	apiCreds := newConnectorAuthCredentials(creds, "", dt.Target.Project, auth.IDTokenSkewBuffer)
	loginCreds := newConnectorAuthCredentials(creds, alloyDBLoginScope, "", connectorLoginMinValidity)
	opts := []alloydbconn.Option{
		alloydbconn.WithCredentials(apiCreds),
		alloydbconn.WithIAMAuthNCredentials(loginCreds),
		alloydbconn.WithIAMAuthN(),
		alloydbconn.WithOptOutOfBuiltInTelemetry(),
		alloydbconn.WithLazyRefresh(),
		alloydbconn.WithDialFunc(relayDialer.Dial),
		alloydbconn.WithDefaultDialOptions(alloyDBIPOption(dt.Connectivity)),
	}
	d, err := alloydbconn.NewDialer(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("create AlloyDB connector dialer: %w", err)
	}
	instURI := dt.Target.String()
	return &ConnectorDialer{
		dialFn: func(dialCtx context.Context) (net.Conn, error) {
			return d.Dial(dialCtx, instURI)
		},
		closeFn: d.Close,
	}, nil
}

func alloyDBIPOption(mode relay.ConnectivityMode) alloydbconn.DialOption {
	if mode == relay.ModePSC {
		return alloydbconn.WithPSC()
	}
	return alloydbconn.WithPrivateIP()
}
