package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/ryboe/gcpg/internal/auth"
	"github.com/ryboe/gcpg/internal/config"
	"github.com/ryboe/gcpg/internal/gcp"
	"github.com/ryboe/gcpg/internal/pgoptions"
	"github.com/ryboe/gcpg/internal/relay"
	"github.com/ryboe/gcpg/internal/shellquote"
	"github.com/ryboe/gcpg/internal/tunnel"
	"github.com/ryboe/gcpg/internal/uri"
)

type connectCmd struct {
	Target    string  `arg:"" help:"Database friendly name or connection URI."`
	DBName    string  `name:"db-name" help:"Override PostgreSQL database name."`
	PGOptions *string `name:"pg-options" help:"Override space-separated PostgreSQL GUC key=value options (empty string clears configured pg_options)."`

	explicitClientArgs []string
}

func (c *connectCmd) Run(rc *runContext) error {
	_, rt, err := rc.resolveTarget(c.Target)
	if err != nil {
		return err
	}
	dbName := effectiveDBName(rt.DBName, c.DBName)
	rawPGOpts := effectivePGOptions(rt.PGOptions, c.PGOptions)
	startupOpts, err := pgoptions.Parse(rawPGOpts)
	if err != nil {
		return err
	}

	clientBin, clientArgs := resolveClientCommand(rt.Client, c.explicitClientArgs)
	resolvedBinPath, err := verifyClientExecutable(clientBin)
	if err != nil {
		return err
	}

	baseEnv := os.Environ()
	warnStrippedPGOptions(rc.app, baseEnv, targetCLIArg(rt))

	session, err := openTunnelSession(rc, rt, 0, nil, startupOpts)
	if err != nil {
		return err
	}
	defer session.Close()

	env := buildSanitizedPGEnv(baseEnv, session.Proxy.Port(), session.Principal.PGUser, dbName)
	exitCode, err := runChildClient(rc.ctx, resolvedBinPath, clientArgs, env, rc.app.Stdin, rc.app.Stdout, rc.app.Stderr, rc.app.IsTTY())
	if err != nil {
		return err
	}
	if exitCode != 0 {
		return &ExitCodeError{Code: exitCode, Silent: true}
	}
	return nil
}

type proxyCmd struct {
	Target    string  `arg:"" help:"Database friendly name or connection URI."`
	DBName    string  `name:"db-name" help:"Override PostgreSQL database name."`
	PGOptions *string `name:"pg-options" help:"Override space-separated PostgreSQL GUC key=value options (empty string clears configured pg_options)."`
	Port      *int    `name:"port" help:"Local 127.0.0.1 TCP port to bind (default: deterministic per-target port in 20000-31999; 0 for ephemeral)."`
}

func (c *proxyCmd) Run(rc *runContext) error {
	_, rt, err := rc.resolveTarget(c.Target)
	if err != nil {
		return err
	}
	dbName := effectiveDBName(rt.DBName, c.DBName)
	rawPGOpts := effectivePGOptions(rt.PGOptions, c.PGOptions)
	startupOpts, err := pgoptions.Parse(rawPGOpts)
	if err != nil {
		return err
	}
	canonPGOpts, err := pgoptions.Canonical(rawPGOpts)
	if err != nil {
		return err
	}
	listenPort := resolveProxyPort(c.Port, rt, dbName, canonPGOpts)
	ln, err := tunnel.BindLoopback(listenPort)
	if err != nil {
		return err
	}

	session, err := openTunnelSession(rc, rt, listenPort, ln, startupOpts)
	if err != nil {
		_ = ln.Close()
		return err
	}
	defer session.Close()

	w := rc.app.Stdout
	_, _ = fmt.Fprintln(w, rc.app.formatBold(w, fmt.Sprintf("Listening on 127.0.0.1:%d", session.Proxy.Port())))
	_, _ = fmt.Fprintf(w, "  %s %s\n", rc.app.formatDim(w, "target:    "), formatProxyTarget(rt))
	_, _ = fmt.Fprintf(w, "  %s 127.0.0.1\n", rc.app.formatDim(w, "host:      "))
	_, _ = fmt.Fprintf(w, "  %s %d\n", rc.app.formatDim(w, "port:      "), session.Proxy.Port())
	_, _ = fmt.Fprintf(w, "  %s %s\n", rc.app.formatDim(w, "user:      "), shellquote.Sanitize(session.Principal.PGUser))
	_, _ = fmt.Fprintf(w, "  %s %s\n", rc.app.formatDim(w, "dbname:    "), shellquote.Sanitize(dbName))
	if rawPGOpts != "" {
		_, _ = fmt.Fprintf(w, "  %s %s\n", rc.app.formatDim(w, "pg_options:"), shellquote.Sanitize(rawPGOpts))
	}
	_, _ = fmt.Fprintf(w, "  %s disable (end-to-end mTLS handled upstream by gcpg)\n", rc.app.formatDim(w, "sslmode:   "))

	sigCtx, stop := signal.NotifyContext(rc.ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	<-sigCtx.Done()
	return nil
}

func resolveProxyPort(explicitPort *int, rt config.ResolvedTarget, dbName, canonPGOpts string) int {
	if explicitPort != nil {
		return *explicitPort
	}
	return tunnel.DefaultProxyPort(rt.URI.String(), dbName, config.CanonicalCredentialsPath(rt.CredentialsPath), canonPGOpts)
}

func formatProxyTarget(rt config.ResolvedTarget) string {
	if rt.Name != "" {
		return fmt.Sprintf("%s (%s)", rt.Name, rt.URI.String())
	}
	return rt.URI.String()
}

type tunnelSession struct {
	Principal auth.PrincipalInfo
	Proxy     *tunnel.LocalProxy
	Dialer    *tunnel.ConnectorDialer
	cancel    context.CancelFunc
}

func (s *tunnelSession) Close() {
	if s.cancel != nil {
		s.cancel()
	}
	if s.Proxy != nil {
		_ = s.Proxy.Close()
	}
	if s.Dialer != nil {
		_ = s.Dialer.Close()
	}
}

func effectiveDBName(defaultName, override string) string {
	if override != "" {
		return override
	}
	return defaultName
}

func effectivePGOptions(defaultOpts string, override *string) string {
	if override != nil {
		return *override
	}
	return defaultOpts
}

func warnStrippedPGOptions(app *App, env []string, target string) {
	val, ok := lookupEnvSlice(env, "PGOPTIONS")
	if !ok || strings.TrimSpace(val) == "" {
		return
	}
	msg := fmt.Sprintf(
		"Warning: ignoring inherited PGOPTIONS=%s; configure pg_options in config.yaml or pass --pg-options='key=value ...' (e.g. gcpg connect %s --pg-options='default_transaction_read_only=on').",
		shellquote.Quote(val), shellquote.Quote(target),
	)
	_, _ = fmt.Fprintln(app.Stderr, app.formatWarning(app.Stderr, msg))
}

func lookupEnvSlice(env []string, wantKey string) (string, bool) {
	for i := len(env) - 1; i >= 0; i-- {
		k, v, ok := strings.Cut(env[i], "=")
		if ok && k == wantKey {
			return v, true
		}
	}
	return "", false
}

func openTunnelSession(rc *runContext, rt config.ResolvedTarget, listenPort int, listener *net.TCPListener, startupOpts []pgoptions.Pair) (*tunnelSession, error) {
	creds, err := rc.loadCredentials(rt.CredentialsPath)
	if err != nil {
		return nil, err
	}
	warnCredPermissions(rc.app, creds)

	client := rc.newGCPClient(creds)

	// Phase 1a: Resolve principal email and discover DB metadata in parallel.
	type principalRes struct {
		info auth.PrincipalInfo
		err  error
	}
	pCh := make(chan principalRes, 1)
	go func() {
		info, pErr := creds.ResolvePrincipal(rc.ctx)
		pCh <- principalRes{info: info, err: pErr}
	}()

	dt, dbErr := relay.DiscoverTarget(rc.ctx, client, rt.URI)
	pRes := <-pCh
	if pRes.err != nil {
		return nil, fmt.Errorf("resolve IAM principal: %w", pRes.err)
	}
	if dbErr != nil {
		return nil, dbErr
	}
	if err := validateTargetConnectable(dt, rt); err != nil {
		return nil, err
	}
	if pRes.info.UsernameWarning != "" {
		_, _ = fmt.Fprintln(rc.app.Stderr, rc.app.formatWarning(rc.app.Stderr, "Warning: "+shellquote.Sanitize(pRes.info.UsernameWarning)))
	}

	// Phase 1b: Discover and verify the Cloud Run relay for (VPC, region).
	svc, err := resolveAndVerifyRelay(rc.ctx, client, creds, dt, rt)
	if err != nil {
		return nil, err
	}

	connDialer, err := newConnectorDialer(rc, creds, dt, svc)
	if err != nil {
		return nil, err
	}

	proxy, err := tunnel.ListenLocal(connDialer.Dial, tunnel.LocalProxyOptions{
		Port:           listenPort,
		Listener:       listener,
		ExpectedUser:   pRes.info.PGUser,
		StartupOptions: startupOpts,
		OnError: func(e error) {
			_, _ = fmt.Fprintf(rc.app.Stderr, "%s %s\n", rc.app.formatError(rc.app.Stderr, "gcpg tunnel error:"), shellquote.Sanitize(e.Error()))
		},
	})
	if err != nil {
		_ = connDialer.Close()
		return nil, err
	}

	serveCtx, cancelServe := context.WithCancel(rc.ctx)
	go proxy.Serve(serveCtx)

	return &tunnelSession{
		Principal: pRes.info,
		Proxy:     proxy,
		Dialer:    connDialer,
		cancel:    cancelServe,
	}, nil
}

func validateTargetConnectable(dt relay.DiscoveredTarget, rt config.ResolvedTarget) error {
	label := targetCLIArg(rt)
	if !dt.IsHealthyState() {
		return fmt.Errorf("database %q is in state %q (expected RUNNABLE/READY); ensure the instance is running before connecting",
			label, shellquote.Sanitize(dt.State))
	}
	if len(dt.PrivateIPs) == 0 {
		return fmt.Errorf("database %q has no discovered private or PSC endpoint IP; inspect connectivity with `gcpg status %s`",
			label, shellquote.Quote(label))
	}
	if !dt.IAMAuthEnabled {
		replicaNote := ""
		if dt.Target.Type == uri.TypeCloudSQL {
			replicaNote = " and its read replicas"
		}
		if fixCmd := iamFlagFixCommand(dt); fixCmd != "" {
			return fmt.Errorf(
				"IAM database authentication is disabled on %q; enable it first (warning: restarts the instance%s and replaces all flags with this snapshot — update via Terraform/IaC if managed there):\n  %s",
				label, replicaNote, fixCmd,
			)
		}
		return fmt.Errorf("IAM database authentication is disabled on %q; enable IAM authentication on the instance before connecting", label)
	}
	return nil
}

func resolveAndVerifyRelay(ctx context.Context, client *gcp.Client, creds *auth.Credentials, dt relay.DiscoveredTarget, rt config.ResolvedTarget) (gcp.CloudRunService, error) {
	serviceID := relay.ServiceName(dt.VPC)
	targetLabel := targetCLIArg(rt)
	svc, err := client.GetCloudRunService(ctx, dt.Target.Project, dt.Target.Region, serviceID)
	if err != nil {
		if gcp.IsNotFound(err) {
			return gcp.CloudRunService{}, fmt.Errorf("relay %q not found in %s/%s; create it first with:\n  %s",
				serviceID, dt.Target.Project, dt.Target.Region, gcp.RelayCreateCommand(targetLabel))
		}
		return gcp.CloudRunService{}, fmt.Errorf("fetch Cloud Run relay %s: %w", serviceID, err)
	}
	if !svc.TerminalCondition.IsReady() {
		msg := "not ready"
		if svc.TerminalCondition != nil && svc.TerminalCondition.Message != "" {
			msg = svc.TerminalCondition.Message
		}
		return gcp.CloudRunService{}, fmt.Errorf("relay %q is not ready (%s); inspect with `gcpg relay status %s` or reconcile with:\n  %s",
			serviceID, shellquote.Sanitize(msg), shellquote.Quote(targetLabel), gcp.RelayCreateCommand(targetLabel))
	}
	if _, err := auth.ValidateRelayURI(svc.URI); err != nil {
		return gcp.CloudRunService{}, fmt.Errorf("relay %q has invalid service URI: %w; inspect with `gcpg relay status %s`",
			serviceID, err, shellquote.Quote(targetLabel))
	}
	if svc.InvokerIAMDisabled {
		return gcp.CloudRunService{}, fmt.Errorf("refusing to connect through relay %q because invokerIamDisabled is true; reconcile with:\n  %s",
			serviceID, gcp.RelayCreateCommand(targetLabel))
	}
	if trafficIssue := relay.AuditServiceTraffic(svc); trafficIssue != "" {
		return gcp.CloudRunService{}, fmt.Errorf("refusing to connect through relay %q because %s; reconcile with:\n  %s",
			serviceID, trafficIssue, gcp.RelayCreateCommand(targetLabel))
	}
	if missing := findMissingTargetEndpoints(relay.ParseServiceAllowedTargets(&svc), dt); len(missing) > 0 {
		return gcp.CloudRunService{}, fmt.Errorf("relay %q GCPG_ALLOWED_TARGETS is missing %s; reconcile with:\n  %s",
			serviceID, sanitizeJoin(missing, ", "), gcp.RelayCreateCommand(targetLabel))
	}
	// Verify OIDC id_token upfront so missing customAudiences fails fast with remediation.
	if _, err := creds.RelayIDToken(ctx, svc.URI, svc.CustomAudiences); err != nil {
		if errors.Is(err, auth.ErrAudienceMismatch) {
			return gcp.CloudRunService{}, fmt.Errorf("%w\nReconcile relay customAudiences with:\n  %s", err, gcp.RelayCreateCommand(targetLabel))
		}
		return gcp.CloudRunService{}, err
	}
	return svc, nil
}

func newConnectorDialer(rc *runContext, creds *auth.Credentials, dt relay.DiscoveredTarget, svc gcp.CloudRunService) (*tunnel.ConnectorDialer, error) {
	if rc.app.ConnectorDialer != nil {
		return rc.app.ConnectorDialer(rc.ctx, creds, dt, svc)
	}
	relayDialer, err := tunnel.NewRelayDialer(tunnel.RelayDialerConfig{
		ServiceURI:      svc.URI,
		CustomAudiences: svc.CustomAudiences,
		Creds:           creds,
		PSCDNSRewrite:   tunnel.BuildPSCRewriteMap(dt),
	})
	if err != nil {
		return nil, err
	}
	return tunnel.NewConnectorDialer(rc.ctx, creds, dt, relayDialer)
}

func resolveClientCommand(defaultClient string, explicitArgs []string) (bin string, args []string) {
	if len(explicitArgs) > 0 {
		return explicitArgs[0], explicitArgs[1:]
	}
	return defaultClient, nil
}

func verifyClientExecutable(bin string) (string, error) {
	if strings.TrimSpace(bin) == "" {
		return "", errors.New("client executable path cannot be empty")
	}
	if strings.ContainsRune(bin, '/') {
		expanded, err := config.ExpandHome(bin)
		if err != nil {
			return "", fmt.Errorf("expand client executable path %s: %w", shellquote.Sanitize(bin), err)
		}
		info, err := os.Stat(expanded)
		if err != nil {
			return "", fmt.Errorf("client executable %s not found: %w", shellquote.Sanitize(expanded), err)
		}
		if info.IsDir() || info.Mode().Perm()&0o111 == 0 {
			return "", fmt.Errorf("client path %s is not an executable file", shellquote.Sanitize(expanded))
		}
		return expanded, nil
	}
	found, err := exec.LookPath(bin)
	if err != nil {
		return "", fmt.Errorf("client executable %q not found in $PATH: %w", shellquote.Sanitize(bin), err)
	}
	return found, nil
}

// buildSanitizedPGEnv strips ALL inherited PG* variables and sets only the
// explicit loopback tunnel connection variables.
func buildSanitizedPGEnv(baseEnv []string, port int, pgUser, dbName string) []string {
	out := make([]string, 0, len(baseEnv)+5)
	for _, kv := range baseEnv {
		key, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(key, "PG") {
			continue
		}
		out = append(out, kv)
	}
	out = append(out,
		"PGHOST=127.0.0.1",
		"PGPORT="+strconv.Itoa(port),
		"PGUSER="+pgUser,
		"PGDATABASE="+dbName,
		"PGSSLMODE=disable",
	)
	return out
}

func runChildClient(ctx context.Context, bin string, args, env []string, stdin io.Reader, stdout, stderr io.Writer, isTTY bool) (int, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = env
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	// Use signal.Notify (NEVER signal.Ignore!) so the child inherits SIG_DFL
	// for SIGINT and Ctrl-C cancels queries inside psql without killing gcpg.
	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	if err := cmd.Start(); err != nil {
		return 1, fmt.Errorf("start client %s: %w", shellquote.Sanitize(bin), err)
	}

	stopForward := make(chan struct{})
	go func() {
		for {
			select {
			case <-stopForward:
				return
			case sig := <-sigCh:
				if cmd.Process == nil {
					continue
				}
				if sig == syscall.SIGTERM || (sig == syscall.SIGINT && !isTTY) {
					_ = cmd.Process.Signal(sig)
				}
				// When stdin is an interactive TTY, the terminal foreground
				// process group delivers SIGINT directly to the child (e.g. psql).
			}
		}
	}()

	waitErr := cmd.Wait()
	close(stopForward)

	if waitErr == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		return posixExitCode(exitErr.ProcessState), nil
	}
	return 1, fmt.Errorf("wait for client %s: %w", shellquote.Sanitize(bin), waitErr)
}

func posixExitCode(ps *os.ProcessState) int {
	if ps == nil {
		return 1
	}
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	code := ps.ExitCode()
	if code < 0 {
		return 1
	}
	return code
}
