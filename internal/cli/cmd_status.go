package cli

import (
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/ryboe/gcpg/internal/auth"
	"github.com/ryboe/gcpg/internal/config"
	"github.com/ryboe/gcpg/internal/shellquote"
)

type statusCmd struct {
	Target string `arg:"" optional:"" help:"Optional target friendly name or connection URI."`
	JSON   bool   `name:"json" help:"Output structured JSON array."`
}

type statusResultJSON struct {
	Target       string            `json:"target"`
	Name         string            `json:"name"`
	Type         string            `json:"type"`
	Project      string            `json:"project"`
	Region       string            `json:"region"`
	VPC          string            `json:"vpc"`
	Connectivity string            `json:"connectivity"`
	Ready        bool              `json:"ready"`
	Checks       []statusCheckJSON `json:"checks"`
}

type statusCheckJSON struct {
	Name        string   `json:"name"`
	OK          bool     `json:"ok"`
	Detail      string   `json:"detail"`
	FixCommands []string `json:"fix_commands"`
}

func (c *statusCmd) Run(rc *runContext) error {
	loaded, err := rc.loadConfig()
	if err != nil {
		return err
	}

	targets, emptyHint, err := resolveStatusTargets(loaded, c.Target)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		return writeEmptyList(rc.app, c.JSON, statusHeaders(), emptyHint)
	}

	results := evaluateTargetsConcurrently(rc, targets)
	allReady := true
	for _, r := range results {
		if !r.Ready {
			allReady = false
			break
		}
	}

	if c.JSON {
		if err := writeJSON(rc.app.Stdout, results); err != nil {
			return err
		}
	} else if err := renderStatusHuman(rc.app, results); err != nil {
		return err
	}
	if !allReady {
		return &ExitCodeError{Code: 1, Silent: true}
	}
	return nil
}

func resolveStatusTargets(loaded *config.LoadedConfig, rawTarget string) ([]config.ResolvedTarget, string, error) {
	if rawTarget != "" {
		rt, err := loaded.ResolveTarget(rawTarget)
		if err != nil {
			return nil, "", err
		}
		return []config.ResolvedTarget{rt}, "", nil
	}
	if loaded.IsEmpty() {
		return nil, fmt.Sprintf("No instances configured in %s. Run `gcpg config add <name> --connection-uri=<uri>` to add one.", loaded.Path), nil
	}
	targets := make([]config.ResolvedTarget, 0, len(loaded.Config.Instances))
	for _, inst := range loaded.Config.Instances {
		rt, err := loaded.ResolveTarget(inst.Name)
		if err != nil {
			return nil, "", err
		}
		targets = append(targets, rt)
	}
	return targets, "", nil
}

type statusCredCache struct {
	mu      sync.Mutex
	entries map[string]*statusCredEntry
}

type statusCredEntry struct {
	done  chan struct{}
	creds *auth.Credentials
	err   error
}

func newStatusCredCache() *statusCredCache {
	return &statusCredCache{entries: make(map[string]*statusCredEntry)}
}

func (c *statusCredCache) load(rc *runContext, configCredsPath string) (*auth.Credentials, error) {
	key, err := auth.ResolveCredentialPath(configCredsPath)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	if entry, ok := c.entries[key]; ok {
		c.mu.Unlock()
		<-entry.done
		return entry.creds, entry.err
	}
	entry := &statusCredEntry{done: make(chan struct{})}
	c.entries[key] = entry
	c.mu.Unlock()

	entry.creds, entry.err = rc.loadCredentials(configCredsPath)
	close(entry.done)
	return entry.creds, entry.err
}

func evaluateTargetsConcurrently(rc *runContext, targets []config.ResolvedTarget) []statusResultJSON {
	results := make([]statusResultJSON, len(targets))
	credCache := newStatusCredCache()
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup

	for i, rt := range targets {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = evaluateSingleTarget(rc, credCache, rt)
		})
	}
	wg.Wait()
	return results
}

func evaluateSingleTarget(rc *runContext, credCache *statusCredCache, rt config.ResolvedTarget) statusResultJSON {
	res := statusResultJSON{
		Target:  rt.URI.String(),
		Name:    rt.Name,
		Type:    string(rt.URI.Type),
		Project: rt.URI.Project,
		Region:  rt.URI.Region,
		Checks:  make([]statusCheckJSON, 0, 5),
	}

	creds, principal, credCheck := runCredentialsCheck(rc, credCache, rt)
	res.Checks = append(res.Checks, credCheck)
	if !credCheck.OK || creds == nil {
		res.Ready = false
		return res
	}

	client := rc.newGCPClient(creds)
	dt, dbCheck := runDatabaseCheck(rc.ctx, client, rt, principal)
	res.Checks = append(res.Checks, dbCheck)
	res.VPC = dt.VPC
	res.Connectivity = string(dt.Connectivity)

	if dt.VPC == "" {
		res.Ready = false
		return res
	}

	relaySvc, relayCheck := runRelayCheck(rc.ctx, client, creds, principal, dt, rt)
	res.Checks = append(res.Checks, relayCheck)

	fwCheck := runFirewallCheck(rc.ctx, client, principal, dt, rt)
	res.Checks = append(res.Checks, fwCheck)

	iamCheck := runIAMCheck(rc.ctx, client, creds, principal, dt, relaySvc)
	res.Checks = append(res.Checks, iamCheck)

	res.Ready = allChecksOK(res.Checks)
	return res
}

func allChecksOK(checks []statusCheckJSON) bool {
	if len(checks) == 0 {
		return false
	}
	for _, c := range checks {
		if !c.OK {
			return false
		}
	}
	return true
}

func statusHeaders() []string {
	return []string{"TARGET", "TYPE", "VPC", "MODE", "READY", "SUMMARY"}
}

type statusFixEntry struct {
	label string
	check string
	cmd   string
}

func renderStatusHuman(app *App, results []statusResultJSON) error {
	w := app.Stdout
	rows := make([][]string, 0, len(results))
	var fixes []statusFixEntry

	for _, r := range results {
		label := r.Name
		if label == "" {
			label = r.Target
		}
		readyStr := "yes"
		if !r.Ready {
			readyStr = "no"
		}
		vpcCell := r.VPC
		if vpcCell == "" {
			vpcCell = "-"
		}
		modeCell := r.Connectivity
		if modeCell == "" {
			modeCell = "-"
		}
		rows = append(rows, []string{
			shellquote.Sanitize(label),
			shellquote.Sanitize(r.Type),
			shellquote.Sanitize(vpcCell),
			shellquote.Sanitize(modeCell),
			readyStr,
			shellquote.Sanitize(summarizeChecks(r.Checks)),
		})

		for _, chk := range r.Checks {
			for _, cmd := range chk.FixCommands {
				fixes = append(fixes, statusFixEntry{label: label, check: chk.Name, cmd: cmd})
			}
		}
	}

	if err := writeTable(w, statusHeaders(), rows); err != nil {
		return err
	}
	grouped := groupStatusFixes(fixes)
	if len(grouped) > 0 {
		_, _ = fmt.Fprintf(w, "\n%s\n", app.formatBold(w, "Suggested fix commands:"))
		for _, fx := range grouped {
			tag := app.formatDim(w, formatStatusFixTag(fx, len(results)))
			_, _ = fmt.Fprintf(w, "  %s %s\n", tag, shellquote.Sanitize(fx.cmd))
		}
		if hasDatabaseFlagsFix(grouped) {
			warn := app.formatWarning(w, "Warning: --database-flags restarts the database instance (and Cloud SQL read replicas) and replaces all flags with this snapshot; update via Terraform/IaC if managed there.")
			_, _ = fmt.Fprintf(w, "  %s\n", warn)
		}
	}
	note := app.formatDim(w, "Note: `gcpg status` verifies GCP, IAM, relay, and firewall readiness; in-Postgres role grants (CREATE USER / GRANT) are verified on connect.")
	_, _ = fmt.Fprintf(w, "\n%s\n", note)
	return nil
}

type groupedStatusFix struct {
	labels []string
	checks []string
	cmd    string
}

func groupStatusFixes(fixes []statusFixEntry) []groupedStatusFix {
	if len(fixes) == 0 {
		return nil
	}
	var out []groupedStatusFix
	idxByCmd := make(map[string]int, len(fixes))
	for _, fx := range fixes {
		idx, exists := idxByCmd[fx.cmd]
		if !exists {
			idx = len(out)
			idxByCmd[fx.cmd] = idx
			out = append(out, groupedStatusFix{cmd: fx.cmd})
		}
		if !slices.Contains(out[idx].labels, fx.label) {
			out[idx].labels = append(out[idx].labels, fx.label)
		}
		if !slices.Contains(out[idx].checks, fx.check) {
			out[idx].checks = append(out[idx].checks, fx.check)
		}
	}
	return out
}

func formatStatusFixTag(g groupedStatusFix, totalTargets int) string {
	labelsPart := sanitizeJoin(g.labels, ", ")
	if totalTargets > 1 && len(g.labels) == totalTargets {
		labelsPart = "all"
	}
	checksPart := sanitizeJoin(g.checks, ", ")
	return fmt.Sprintf("[%s/%s]", labelsPart, checksPart)
}

func hasDatabaseFlagsFix(fixes []groupedStatusFix) bool {
	for _, fx := range fixes {
		if strings.Contains(fx.cmd, "--database-flags=") {
			return true
		}
	}
	return false
}

func summarizeChecks(checks []statusCheckJSON) string {
	var failed []string
	var notes []string
	for _, c := range checks {
		if !c.OK {
			failed = append(failed, fmt.Sprintf("%s: %s", c.Name, c.Detail))
		} else if strings.Contains(c.Detail, "warning:") || strings.Contains(c.Detail, "audit:") {
			notes = append(notes, fmt.Sprintf("%s: %s", c.Name, c.Detail))
		}
	}
	if len(failed) > 0 {
		return strings.Join(failed, " | ")
	}
	if len(notes) > 0 {
		return "ok (" + strings.Join(notes, " | ") + ")"
	}
	return "ok"
}
