package cli

import (
	"bufio"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/alecthomas/kong"

	"github.com/ryboe/gcpg/internal/auth"
	"github.com/ryboe/gcpg/internal/config"
	"github.com/ryboe/gcpg/internal/gcp"
	"github.com/ryboe/gcpg/internal/relay"
	"github.com/ryboe/gcpg/internal/shellquote"
	"github.com/ryboe/gcpg/internal/tunnel"
	"github.com/ryboe/gcpg/internal/uri"
)

// ExitCodeError lets command handlers return a specific exit code while still
// optionally emitting structured output (e.g., `gcpg status --json` or child exit codes).
type ExitCodeError struct {
	Code   int
	Silent bool
	Err    error
}

func (e *ExitCodeError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("exit status %d", e.Code)
}

func (e *ExitCodeError) Unwrap() error {
	return e.Err
}

// App encapsulates I/O streams and dependency hooks for testability.
type App struct {
	Version             string
	Commit              string
	OfficialPinnedImage string
	OfficialImageRepo   string

	Stdin       io.Reader
	Stdout      io.Writer
	Stderr      io.Writer
	IsTTY       func() bool
	IsOutputTTY func(io.Writer) bool

	AuthOptions     auth.Options
	GCPOptions      gcp.ClientOptions
	ConnectorDialer func(ctx context.Context, creds *auth.Credentials, dt relay.DiscoveredTarget, svc gcp.CloudRunService) (*tunnel.ConnectorDialer, error)
}

// DefaultApp builds an App wired to standard OS streams.
func DefaultApp(version, commit string) *App {
	a := &App{
		Version:             version,
		Commit:              commit,
		OfficialPinnedImage: relay.DefaultPinnedImage,
		OfficialImageRepo:   relay.OfficialImageRepo,
		Stdin:               os.Stdin,
		Stdout:              os.Stdout,
		Stderr:              os.Stderr,
		IsOutputTTY:         writerIsTerminal,
	}
	a.IsTTY = a.stdinIsTerminal
	return a
}

func (a *App) stdinIsTerminal() bool {
	return readerIsTerminal(a.Stdin)
}

func readerIsTerminal(r io.Reader) bool {
	f, ok := r.(fdHolder)
	if !ok {
		return false
	}
	return fdIsTerminal(f.Fd())
}

type rootCLI struct {
	ConfigPath string           `name:"config" help:"Path to config.yaml."`
	Version    kong.VersionFlag `name:"version" help:"Print gcpg build version and commit."`

	Config  configCmd  `cmd:"" name:"config" help:"Manage configured database instances in config.yaml."`
	Status  statusCmd  `cmd:"" help:"Run preflight GCP/IAM/relay readiness checks."`
	Connect connectCmd `cmd:"" help:"Open a tunnel and run a Postgres client (default: psql; use '-- <cmd> [args...]' for a custom command)."`
	Proxy   proxyCmd   `cmd:"" help:"Expose a database locally on 127.0.0.1 for GUI clients."`
	Relay   relayCmd   `cmd:"" help:"Manage Cloud Run relay services and VPC egress firewalls."`
}

// Run parses CLI args, executes the selected command, and returns a POSIX exit code.
func (a *App) Run(ctx context.Context, args []string) int {
	a.ensureDefaults()

	cleanedArgs, connectClientArgs, err := splitAndValidateConnectArgs(args)
	if err != nil {
		a.printError(err)
		return 2
	}

	var cli rootCLI
	verStr := formatVersion(a.Version, a.Commit)
	parser, err := kong.New(
		&cli,
		kong.Name("gcpg"),
		kong.Description("Secure CLI for connecting to private-IP Cloud SQL and AlloyDB PostgreSQL."),
		kong.Writers(a.Stdout, a.Stderr),
		kong.Vars{"version": verStr},
		kong.Exit(func(code int) {
			panic(kongExit{code: code})
		}),
	)
	if err != nil {
		a.printError(err)
		return 1
	}

	var kctx *kong.Context
	var exited *kongExit
	func() {
		defer func() {
			if r := recover(); r != nil {
				if ke, ok := r.(kongExit); ok {
					exited = &ke
					return
				}
				panic(r)
			}
		}()
		kctx, err = parser.Parse(cleanedArgs)
	}()
	if exited != nil {
		return exited.code
	}
	if err != nil {
		a.printError(err)
		return 2
	}

	// Inject validated post-'--' client args directly into connectCmd.
	cli.Connect.explicitClientArgs = connectClientArgs

	rc := &runContext{
		ctx:        ctx,
		app:        a,
		configFlag: cli.ConfigPath,
	}
	if runErr := kctx.Run(rc); runErr != nil {
		var exitErr *ExitCodeError
		if errors.As(runErr, &exitErr) {
			if !exitErr.Silent && exitErr.Err != nil {
				a.printError(exitErr.Err)
			}
			return exitErr.Code
		}
		a.printError(runErr)
		return 1
	}
	return 0
}

func (a *App) printError(err error) {
	_, _ = fmt.Fprintf(a.Stderr, "%s %v\n", a.formatError(a.Stderr, "Error:"), err)
}

type kongExit struct {
	code int
}

type runContext struct {
	ctx        context.Context
	app        *App
	configFlag string
}

func (rc *runContext) loadConfig() (*config.LoadedConfig, error) {
	path, err := config.ResolvePath(rc.configFlag)
	if err != nil {
		return nil, err
	}
	return config.Load(path)
}

func (rc *runContext) loadCredentials(configCredsPath string) (*auth.Credentials, error) {
	return auth.Load(configCredsPath, rc.app.AuthOptions)
}

func (rc *runContext) newGCPClient(creds *auth.Credentials) *gcp.Client {
	return gcp.NewClient(creds, rc.app.GCPOptions)
}

func (rc *runContext) resolveTarget(rawTarget string) (*config.LoadedConfig, config.ResolvedTarget, error) {
	loaded, err := rc.loadConfig()
	if err != nil {
		return nil, config.ResolvedTarget{}, err
	}
	rt, err := loaded.ResolveTarget(rawTarget)
	if err != nil {
		return nil, config.ResolvedTarget{}, err
	}
	return loaded, rt, nil
}

type targetContext struct {
	Loaded     *config.LoadedConfig
	Resolved   config.ResolvedTarget
	Creds      *auth.Credentials
	Client     *gcp.Client
	Discovered relay.DiscoveredTarget
}

func (rc *runContext) loadDiscoveredTarget(rawTarget string, warnPerms bool) (targetContext, error) {
	return rc.loadDiscoveredTargetWithOptions(rawTarget, warnPerms, relay.DiscoverOptions{})
}

func (rc *runContext) loadDiscoveredTargetWithOptions(rawTarget string, warnPerms bool, opts relay.DiscoverOptions) (targetContext, error) {
	loaded, rt, err := rc.resolveTarget(rawTarget)
	if err != nil {
		return targetContext{}, err
	}
	creds, err := rc.loadCredentials(rt.CredentialsPath)
	if err != nil {
		return targetContext{}, err
	}
	if warnPerms {
		warnCredPermissions(rc.app, creds)
	}
	client := rc.newGCPClient(creds)
	dt, err := relay.DiscoverTargetWithOptions(rc.ctx, client, rt.URI, opts)
	if err != nil {
		return targetContext{}, err
	}
	return targetContext{
		Loaded:     loaded,
		Resolved:   rt,
		Creds:      creds,
		Client:     client,
		Discovered: dt,
	}, nil
}

func (rc *runContext) loadRelayByVPC(project, region, vpc string, warnPerms bool) (targetContext, error) {
	if err := uri.ValidateProjectID(project); err != nil {
		return targetContext{}, err
	}
	if err := uri.ValidateResourceSegment("region", region); err != nil {
		return targetContext{}, err
	}
	if err := uri.ValidateResourceSegment("vpc", vpc); err != nil {
		return targetContext{}, err
	}
	creds, err := rc.loadCredentials("")
	if err != nil {
		return targetContext{}, err
	}
	if warnPerms {
		warnCredPermissions(rc.app, creds)
	}
	loaded, _ := rc.loadConfig()
	client := rc.newGCPClient(creds)
	projNum := relay.ResolveProjectNumberBestEffort(rc.ctx, client, project)
	return targetContext{
		Loaded: loaded,
		Creds:  creds,
		Client: client,
		Discovered: relay.DiscoveredTarget{
			Target: uri.Target{
				Project: project,
				Region:  region,
			},
			ProjectNumber: projNum,
			VPC:           vpc,
		},
	}, nil
}

func (a *App) ensureDefaults() {
	if a.Stdin == nil {
		a.Stdin = os.Stdin
	}
	if a.Stdout == nil {
		a.Stdout = os.Stdout
	}
	if a.Stderr == nil {
		a.Stderr = os.Stderr
	}
	if a.IsTTY == nil {
		a.IsTTY = a.stdinIsTerminal
	}
	if a.IsOutputTTY == nil {
		a.IsOutputTTY = writerIsTerminal
	}
	if a.OfficialPinnedImage == "" {
		a.OfficialPinnedImage = relay.DefaultPinnedImage
	}
	if a.OfficialImageRepo == "" {
		a.OfficialImageRepo = relay.OfficialImageRepo
	}
}

func formatVersion(version, commit string) string {
	if version == "" {
		version = "dev"
	}
	if commit != "" {
		return fmt.Sprintf("gcpg %s (%s)", version, commit)
	}
	return fmt.Sprintf("gcpg %s", version)
}

// splitAndValidateConnectArgs guards `gcpg connect` against Kong's passthrough
// quirk by explicitly separating `-- <cmd> [args...]` before Kong parsing and
// rejecting bare trailing positional arguments after `<target>` without `--`.
func splitAndValidateConnectArgs(args []string) (cleaned, clientArgs []string, err error) {
	connectIdx := findConnectSubcommand(args)
	if connectIdx < 0 {
		return args, nil, nil
	}

	dashIdx := -1
	for i := connectIdx + 1; i < len(args); i++ {
		if args[i] == "--" {
			dashIdx = i
			break
		}
	}

	beforeDash := args
	if dashIdx >= 0 {
		beforeDash = args[:dashIdx]
		clientArgs = args[dashIdx+1:]
		if len(clientArgs) == 0 {
			return nil, nil, errors.New("expected a client command after '--' (e.g. gcpg connect <target> -- psql -c 'SELECT 1')")
		}
	}

	if hasExtraConnectPositionals(beforeDash[connectIdx+1:]) {
		return nil, nil, errors.New("unexpected positional arguments after <target>: use '--' before an explicit client command (e.g. gcpg connect <target> -- psql ...)")
	}
	return beforeDash, clientArgs, nil
}

func findConnectSubcommand(args []string) int {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return -1
		}
		if a == "--config" {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		if a == "connect" {
			return i
		}
		return -1
	}
	return -1
}

func isKnownConnectFlag(arg string) (known, takesValue bool) {
	switch arg {
	case "--db-name", "--pg-options", "--config":
		return true, true
	case "-h", "--help", "--version":
		return true, false
	}
	for _, prefix := range []string{"--db-name=", "--pg-options=", "--config="} {
		if strings.HasPrefix(arg, prefix) {
			return true, false
		}
	}
	return false, false
}

func hasExtraConnectPositionals(subArgs []string) bool {
	posCount := 0
	for i := 0; i < len(subArgs); i++ {
		a := subArgs[i]
		if strings.HasPrefix(a, "-") && a != "-" {
			known, takesValue := isKnownConnectFlag(a)
			if !known {
				// Delegate unknown flags to Kong so space-separated flag values
				// (e.g. `gcpg connect my-db --port 5432`) report unknown flags
				// instead of an extra-positional `--` error.
				return false
			}
			if takesValue {
				i++
			}
			continue
		}
		posCount++
		if posCount > 1 {
			return true
		}
	}
	return false
}

func writeJSON(w io.Writer, v any) error {
	data, err := json.Marshal(v, jsontext.WithIndent("  "))
	if err != nil {
		return fmt.Errorf("marshal JSON output: %w", err)
	}
	_, err = fmt.Fprintf(w, "%s\n", data)
	return err
}

func writeTable(w io.Writer, headers []string, rows [][]string) error {
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, strings.Join(headers, "\t")); err != nil {
		return err
	}
	for _, row := range rows {
		if _, err := fmt.Fprintln(tw, strings.Join(row, "\t")); err != nil {
			return err
		}
	}
	return tw.Flush()
}

func confirmInteractive(app *App, prompt string) (bool, error) {
	if _, err := fmt.Fprint(app.Stderr, app.formatBold(app.Stderr, prompt+" [y/N]: ")); err != nil {
		return false, err
	}
	reader := bufio.NewReader(app.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "y" || ans == "yes", nil
}

func writeEmptyList(app *App, asJSON bool, headers []string, emptyHint string) error {
	if asJSON {
		return writeJSON(app.Stdout, []struct{}{})
	}
	if err := writeTable(app.Stdout, headers, nil); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(app.Stderr, emptyHint)
	return nil
}

func warnCredPermissions(app *App, creds *auth.Credentials) {
	if creds != nil && creds.PermissionWarning != "" {
		_, _ = fmt.Fprintln(app.Stderr, app.formatWarning(app.Stderr, "Warning: "+creds.PermissionWarning))
	}
}

func sanitizeJoin(items []string, sep string) string {
	clean := make([]string, len(items))
	for i, s := range items {
		clean[i] = shellquote.Sanitize(s)
	}
	return strings.Join(clean, sep)
}

func targetCLIArg(rt config.ResolvedTarget) string {
	if rt.Name != "" {
		return rt.Name
	}
	return rt.URI.String()
}

func dedupStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
