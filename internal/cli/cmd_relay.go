package cli

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"github.com/ryboe/gcpg/internal/auth"
	"github.com/ryboe/gcpg/internal/gcp"
	"github.com/ryboe/gcpg/internal/relay"
	"github.com/ryboe/gcpg/internal/shellquote"
	"github.com/ryboe/gcpg/internal/uri"
)

type relayCmd struct {
	Create  relayCreateCmd  `cmd:"" help:"Idempotently create or reconcile a Cloud Run relay and VPC firewalls."`
	List    relayListCmd    `cmd:"" help:"List gcpg-managed Cloud Run relays."`
	Status  relayStatusCmd  `cmd:"" help:"Show detailed health, audiences, allowlist, and firewall status for a relay."`
	Destroy relayDestroyCmd `cmd:"" help:"Idempotently destroy a Cloud Run relay service and clean up VPC egress firewalls."`
}

type relayCreateCmd struct {
	Target string `arg:"" help:"Database friendly name or connection URI."`
	VPC    string `name:"vpc" help:"Explicit consumer VPC name when a PSC database has forwarding rules in multiple VPCs."`
	Subnet string `name:"subnet" help:"Explicit VPC subnetwork name for Direct VPC Egress."`
	Image  string `name:"image" help:"Digest-pinned container image override (<repo>@sha256:<64-hex>)."`
}

func (c *relayCreateCmd) Run(rc *runContext) error {
	if c.Image != "" {
		if err := relay.ValidateDigestPinnedImage(c.Image); err != nil {
			return err
		}
	}
	if c.VPC != "" {
		if err := uri.ValidateResourceSegment("vpc", c.VPC); err != nil {
			return err
		}
	}

	tc, err := rc.loadDiscoveredTargetWithOptions(c.Target, true, relay.DiscoverOptions{PreferredVPC: c.VPC})
	if err != nil {
		return err
	}
	dt := tc.Discovered

	res, err := relay.ReconcileRelay(rc.ctx, tc.Client, tc.Creds, dt, relay.CreateOptions{
		ExplicitSubnet:      c.Subnet,
		ExplicitImage:       c.Image,
		OfficialPinnedImage: rc.app.OfficialPinnedImage,
		OfficialRepo:        rc.app.OfficialImageRepo,
	})
	if err != nil {
		return err
	}

	if res.ImageNotice != "" {
		_, _ = fmt.Fprintln(rc.app.Stderr, shellquote.Sanitize(res.ImageNotice))
	}
	for _, warn := range res.Warnings {
		_, _ = fmt.Fprintln(rc.app.Stderr, rc.app.formatWarning(rc.app.Stderr, "Warning: "+shellquote.Sanitize(warn)))
	}
	action := "Verified (no drift)"
	if res.CreatedService {
		action = "Created"
	} else if res.UpdatedService {
		action = "Updated"
	}
	w := rc.app.Stdout
	_, _ = fmt.Fprintln(w, rc.app.formatBold(w, fmt.Sprintf("%s Cloud Run relay %s (%s/%s)",
		action, shellquote.Sanitize(res.ServiceID), shellquote.Sanitize(dt.Target.Project), shellquote.Sanitize(res.Region))))
	_, _ = fmt.Fprintf(w, "  %s %s\n", rc.app.formatDim(w, "uri:            "), shellquote.Sanitize(res.Service.URI))
	_, _ = fmt.Fprintf(w, "  %s %s\n", rc.app.formatDim(w, "vpc:            "), shellquote.Sanitize(res.VPC))
	_, _ = fmt.Fprintf(w, "  %s %s\n", rc.app.formatDim(w, "subnet:         "), shellquote.Sanitize(res.SubnetName))
	_, _ = fmt.Fprintf(w, "  %s %s\n", rc.app.formatDim(w, "service_account:"), shellquote.Sanitize(relay.ServiceAccountEmail(dt.Target.Project)))
	_, _ = fmt.Fprintf(w, "  %s %s\n", rc.app.formatDim(w, "allowed_targets:"), sanitizeJoin(res.Endpoints.AllowedTargets, ", "))
	if res.CreatedService {
		printRelayCreateNextSteps(rc.app, w, dt.Target.Project, res.Region, res.ServiceID)
	}
	return nil
}

func printRelayCreateNextSteps(app *App, w io.Writer, project, region, serviceID string) {
	_, _ = fmt.Fprintf(w, "\n%s\n", app.formatDim(w, "Next steps: grant teammates relay access (replace user:<EMAIL> or use group:<GROUP_EMAIL>) and run `gcpg status`:"))
	_, _ = fmt.Fprintf(w, "  %s\n", gcp.GrantCloudRunServiceRoleCommand(project, region, serviceID, "user:<EMAIL>", "roles/run.invoker"))
	_, _ = fmt.Fprintf(w, "  %s\n", gcp.GrantCloudRunServiceRoleCommand(project, region, serviceID, "user:<EMAIL>", "roles/run.viewer"))
}

type relayListCmd struct {
	Project string `name:"project" help:"Optional GCP project ID to scan across all Cloud Run regions."`
	JSON    bool   `name:"json" help:"Output structured JSON array."`
}

type relayListItemJSON struct {
	Project        string `json:"project"`
	VPC            string `json:"vpc"`
	Region         string `json:"region"`
	Service        string `json:"service"`
	URI            string `json:"uri"`
	Image          string `json:"image"`
	Status         string `json:"status"`
	Subnet         string `json:"subnet"`
	ServiceAccount string `json:"service_account"`
}

func (c *relayListCmd) Run(rc *runContext) error {
	if c.Project != "" {
		return c.runForProject(rc)
	}
	loaded, err := rc.loadConfig()
	if err != nil {
		return err
	}
	if loaded.IsEmpty() {
		hint := fmt.Sprintf("No instances configured in %s. Pass --project=<project-id> or run `gcpg config add` first.", loaded.Path)
		return writeEmptyList(rc.app, c.JSON, relayListHeaders(), hint)
	}

	type scanTask struct {
		project   string
		region    string
		credsPath string
	}
	seenTuples := make(map[scanTask]struct{})
	var tasks []scanTask

	for _, inst := range loaded.Config.Instances {
		parsed, err := uri.Parse(inst.ConnectionURI)
		if err != nil {
			return err
		}
		key := scanTask{project: parsed.Project, region: parsed.Region, credsPath: inst.CredentialsPath}
		if _, done := seenTuples[key]; done {
			continue
		}
		seenTuples[key] = struct{}{}
		tasks = append(tasks, key)
	}

	credsCache := newCredCache()
	var (
		warnMu       sync.Mutex
		warnedCreds  = make(map[string]struct{})
		errOnce      sync.Once
		firstErr     error
		wg           sync.WaitGroup
		sem          = make(chan struct{}, 4)
		perTaskItems = make([][]relayListItemJSON, len(tasks))
	)
	scanCtx, cancelScan := context.WithCancel(rc.ctx)
	defer cancelScan()

	for i, task := range tasks {
		wg.Go(func() {
			select {
			case <-scanCtx.Done():
				return
			case sem <- struct{}{}:
			}
			defer func() { <-sem }()
			if scanCtx.Err() != nil {
				return
			}

			creds, err := credsCache.load(rc, task.credsPath)
			if err != nil {
				errOnce.Do(func() {
					firstErr = err
					cancelScan()
				})
				return
			}
			if !c.JSON {
				warnMu.Lock()
				if _, seen := warnedCreds[creds.Path]; !seen {
					warnedCreds[creds.Path] = struct{}{}
					warnCredPermissions(rc.app, creds)
				}
				warnMu.Unlock()
			}
			client := rc.newGCPClient(creds)
			svcs, err := relay.ListManagedRelaysInRegion(scanCtx, client, task.project, task.region)
			if err != nil {
				if gcp.IsServiceDisabled(err) {
					return
				}
				errOnce.Do(func() {
					firstErr = fmt.Errorf("list relays in %s/%s: %w", task.project, task.region, err)
					cancelScan()
				})
				return
			}
			taskItems := make([]relayListItemJSON, 0, len(svcs))
			for _, svc := range svcs {
				taskItems = append(taskItems, toRelayListItem(task.project, task.region, svc))
			}
			perTaskItems[i] = taskItems
		})
	}
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}

	seenRelays := make(map[string]struct{})
	var items []relayListItemJSON
	for _, taskItems := range perTaskItems {
		for _, item := range taskItems {
			dedupKey := item.Project + "/" + item.Region + "/" + item.Service
			if _, dup := seenRelays[dedupKey]; dup {
				continue
			}
			seenRelays[dedupKey] = struct{}{}
			items = append(items, item)
		}
	}

	return outputRelayList(rc.app, items, c.JSON)
}

func (c *relayListCmd) runForProject(rc *runContext) error {
	creds, err := rc.loadCredentials("")
	if err != nil {
		return err
	}
	if !c.JSON {
		warnCredPermissions(rc.app, creds)
	}
	client := rc.newGCPClient(creds)
	svcs, err := relay.ListManagedRelaysInProject(rc.ctx, client, c.Project)
	if err != nil {
		return err
	}
	items := make([]relayListItemJSON, 0, len(svcs))
	for _, svc := range svcs {
		reg := relay.ExtractServiceRegion(svc.Name)
		items = append(items, toRelayListItem(c.Project, reg, svc))
	}
	return outputRelayList(rc.app, items, c.JSON)
}

func toRelayListItem(project, region string, svc gcp.CloudRunService) relayListItemJSON {
	status := "NOT_READY"
	if svc.TerminalCondition.IsReady() {
		status = "READY"
	}
	image := ""
	subnet := ""
	sa := ""
	if svc.Template != nil {
		sa = svc.Template.ServiceAccount
		if len(svc.Template.Containers) > 0 {
			image = svc.Template.Containers[0].Image
		}
		if svc.Template.VPCAccess != nil && len(svc.Template.VPCAccess.NetworkInterfaces) > 0 {
			subnet = relay.ExtractSubnetworkName(svc.Template.VPCAccess.NetworkInterfaces[0].Subnetwork)
		}
	}
	return relayListItemJSON{
		Project:        project,
		VPC:            svc.Labels[relay.VPCLabelKey],
		Region:         region,
		Service:        relay.ExtractServiceShortName(svc.Name),
		URI:            svc.URI,
		Image:          image,
		Status:         status,
		Subnet:         subnet,
		ServiceAccount: sa,
	}
}

func outputRelayList(app *App, items []relayListItemJSON, asJSON bool) error {
	slices.SortFunc(items, func(a, b relayListItemJSON) int {
		if a.Project != b.Project {
			return strings.Compare(a.Project, b.Project)
		}
		if a.Region != b.Region {
			return strings.Compare(a.Region, b.Region)
		}
		return strings.Compare(a.Service, b.Service)
	})
	if asJSON {
		return writeJSON(app.Stdout, items)
	}
	rows := make([][]string, 0, len(items))
	for _, it := range items {
		rows = append(rows, []string{
			shellquote.Sanitize(it.Project),
			shellquote.Sanitize(it.VPC),
			shellquote.Sanitize(it.Region),
			shellquote.Sanitize(it.Service),
			shellquote.Sanitize(it.URI),
			shellquote.Sanitize(it.Image),
			shellquote.Sanitize(it.Status),
			shellquote.Sanitize(it.Subnet),
			shellquote.Sanitize(it.ServiceAccount),
		})
	}
	return writeTable(app.Stdout, relayListHeaders(), rows)
}

func relayListHeaders() []string {
	return []string{"PROJECT", "VPC", "REGION", "SERVICE", "URI", "IMAGE", "STATUS", "SUBNET", "SERVICE_ACCOUNT"}
}

type relayStatusCmd struct {
	Target  string `arg:"" optional:"" help:"Database friendly name or connection URI."`
	Project string `name:"project" help:"GCP project ID (for inspecting an orphaned relay without a database target; requires --region and --vpc)."`
	Region  string `name:"region" help:"GCP region (requires --project and --vpc)."`
	VPC     string `name:"vpc" help:"VPC network name (requires --project and --region)."`
	JSON    bool   `name:"json" help:"Output structured JSON object."`
}

func resolveRelayTargetContext(rc *runContext, target, project, region, vpc string, warnPerms bool) (tc targetContext, hasDBTarget bool, err error) {
	hasExplicit := project != "" || region != "" || vpc != ""
	if target != "" && hasExplicit {
		return targetContext{}, false, fmt.Errorf("cannot combine <target> with --project/--region/--vpc")
	}
	if target == "" && !hasExplicit {
		return targetContext{}, false, fmt.Errorf("specify <target> or all of --project, --region, and --vpc")
	}
	if hasExplicit {
		if project == "" || region == "" || vpc == "" {
			return targetContext{}, false, fmt.Errorf("--project, --region, and --vpc must all be specified together when <target> is omitted")
		}
		tc, err = rc.loadRelayByVPC(project, region, vpc, warnPerms)
		return tc, false, err
	}
	tc, err = rc.loadDiscoveredTarget(target, warnPerms)
	return tc, true, err
}

type relayFirewallStatusJSON struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

type relayStatusJSON struct {
	Project           string                    `json:"project"`
	VPC               string                    `json:"vpc"`
	Region            string                    `json:"region"`
	Service           string                    `json:"service"`
	URI               string                    `json:"uri"`
	Image             string                    `json:"image"`
	ImagePinned       bool                      `json:"image_pinned"`
	ImageUpToDate     bool                      `json:"image_up_to_date"`
	ImageCustomMirror bool                      `json:"image_custom_mirror"`
	Status            string                    `json:"status"`
	Subnet            string                    `json:"subnet"`
	ServiceAccount    string                    `json:"service_account"`
	CustomAudiences   []string                  `json:"custom_audiences"`
	AllowedTargets    []string                  `json:"allowed_targets"`
	InvokerIAMEnabled bool                      `json:"invoker_iam_enabled"`
	TrafficLatest     bool                      `json:"traffic_latest"`
	TrafficIssue      string                    `json:"traffic_issue,omitzero"`
	Firewalls         []relayFirewallStatusJSON `json:"firewalls"`
	ShadowingRules    []string                  `json:"shadowing_rules"`
}

func (c *relayStatusCmd) Run(rc *runContext) error {
	tc, hasDBTarget, err := resolveRelayTargetContext(rc, c.Target, c.Project, c.Region, c.VPC, !c.JSON)
	if err != nil {
		return err
	}
	dt := tc.Discovered

	serviceID := relay.ServiceName(dt.VPC)
	svc, err := tc.Client.GetCloudRunService(rc.ctx, dt.Target.Project, dt.Target.Region, serviceID)
	if err != nil {
		if gcp.IsNotFound(err) {
			if hasDBTarget {
				return fmt.Errorf("relay %s not found in %s/%s; run:\n  %s",
					serviceID, dt.Target.Project, dt.Target.Region, gcp.RelayCreateCommand(targetCLIArg(tc.Resolved)))
			}
			return fmt.Errorf("relay %s not found in %s/%s", serviceID, dt.Target.Project, dt.Target.Region)
		}
		return err
	}

	item := toRelayListItem(dt.Target.Project, dt.Target.Region, svc)
	digestPinned, upToDate, customMirror := relay.CompareDeployedImage(item.Image, rc.app.OfficialPinnedImage, rc.app.OfficialImageRepo)

	var audit relay.FirewallAuditResult
	if hasDBTarget {
		audit = relay.AuditFirewalls(rc.ctx, tc.Client, dt)
	} else {
		audit = relay.AuditFirewallsForVPC(rc.ctx, tc.Client, dt.Target.Project, dt.ProjectNumber, dt.Target.Region, dt.VPC, nil)
	}
	if audit.EffectiveErr != nil {
		return fmt.Errorf("check effective VPC firewalls on %s: %w", dt.VPC, audit.EffectiveErr)
	}

	trafficIssue := relay.AuditServiceTraffic(svc)
	out := relayStatusJSON{
		Project:           dt.Target.Project,
		VPC:               dt.VPC,
		Region:            dt.Target.Region,
		Service:           serviceID,
		URI:               svc.URI,
		Image:             item.Image,
		ImagePinned:       digestPinned,
		ImageUpToDate:     upToDate,
		ImageCustomMirror: customMirror,
		Status:            item.Status,
		Subnet:            item.Subnet,
		ServiceAccount:    item.ServiceAccount,
		CustomAudiences:   svc.CustomAudiences,
		AllowedTargets:    relay.ParseServiceAllowedTargets(&svc),
		InvokerIAMEnabled: !svc.InvokerIAMDisabled,
		TrafficLatest:     trafficIssue == "",
		TrafficIssue:      trafficIssue,
		Firewalls:         toRelayFirewallStatuses(audit.Rules),
		ShadowingRules:    audit.ShadowingRules,
	}

	if c.JSON {
		return writeJSON(rc.app.Stdout, out)
	}
	renderRelayStatusHuman(rc.app, out, tc.Creds, digestPinned, customMirror)
	return nil
}

func toRelayFirewallStatuses(rules []relay.FirewallRuleAudit) []relayFirewallStatusJSON {
	out := make([]relayFirewallStatusJSON, 0, len(rules))
	for _, r := range rules {
		out = append(out, relayFirewallStatusJSON{
			Name:   r.Name,
			Status: r.Status,
			Detail: r.Detail,
		})
	}
	return out
}

func renderRelayStatusHuman(app *App, out relayStatusJSON, creds *auth.Credentials, digestPinned, customMirror bool) {
	w := app.Stdout
	imageNote := formatRelayImageNote(app, w, digestPinned, customMirror, out.ImageUpToDate)
	statusText := formatRelayHealthStatus(app, w, shellquote.Sanitize(out.Status))
	invokerText := formatInvokerIAMStatus(app, w, out.InvokerIAMEnabled)

	_, _ = fmt.Fprintf(w, "Service:             %s (%s/%s)\n", shellquote.Sanitize(out.Service), shellquote.Sanitize(out.Project), shellquote.Sanitize(out.Region))
	_, _ = fmt.Fprintf(w, "Status:              %s\n", statusText)
	_, _ = fmt.Fprintf(w, "URI:                 %s\n", shellquote.Sanitize(out.URI))
	_, _ = fmt.Fprintf(w, "VPC / Subnet:        %s / %s\n", shellquote.Sanitize(out.VPC), shellquote.Sanitize(out.Subnet))
	_, _ = fmt.Fprintf(w, "Service Account:     %s\n", shellquote.Sanitize(out.ServiceAccount))
	_, _ = fmt.Fprintf(w, "Image:               %s (%s)\n", shellquote.Sanitize(out.Image), imageNote)
	_, _ = fmt.Fprintf(w, "Invoker IAM Enabled: %s\n", invokerText)
	if !out.TrafficLatest {
		trafficLine := fmt.Sprintf("Traffic Routing:     %s (run `gcpg relay create` to fix)", shellquote.Sanitize(out.TrafficIssue))
		_, _ = fmt.Fprintln(w, app.formatError(w, trafficLine))
	}
	_, _ = fmt.Fprintf(w, "Custom Audiences:    %s\n", sanitizeJoin(out.CustomAudiences, ", "))

	_, extra := relay.AuditCustomAudiences(out.CustomAudiences, creds)
	if len(extra) > 0 {
		auditLine := fmt.Sprintf("Audience Audit Note: extra/unrecognized entries: %s", sanitizeJoin(extra, ", "))
		_, _ = fmt.Fprintln(w, app.formatCaution(w, auditLine))
	}
	_, _ = fmt.Fprintf(w, "Allowed Targets:     %s\n", sanitizeJoin(out.AllowedTargets, ", "))
	_, _ = fmt.Fprintf(w, "Firewalls:\n")
	for _, fw := range out.Firewalls {
		paddedStatus := formatFirewallStatusPadded(app, w, shellquote.Sanitize(fw.Status))
		_, _ = fmt.Fprintf(w, "  - %-38s %s %s\n", shellquote.Sanitize(fw.Name), paddedStatus, shellquote.Sanitize(fw.Detail))
	}
	if len(out.ShadowingRules) > 0 {
		shadowLine := fmt.Sprintf("Shadowing Rules:     %s", sanitizeJoin(out.ShadowingRules, "; "))
		_, _ = fmt.Fprintln(w, app.formatWarning(w, shadowLine))
	}
}

func formatRelayImageNote(app *App, w io.Writer, digestPinned, customMirror, upToDate bool) string {
	switch {
	case !digestPinned:
		return app.formatError(w, "UNPINNED (missing @sha256: digest)")
	case customMirror && upToDate:
		return app.formatOK(w, "custom mirror (matches pinned digest)")
	case customMirror:
		return "custom mirror repository"
	case upToDate:
		return app.formatOK(w, "up-to-date")
	case relay.IsOfficialImageDevPlaceholder(app.OfficialPinnedImage):
		return app.formatDim(w, "pinned official image (dev build; latest digest unknown)")
	default:
		return app.formatCaution(w, "outdated official image (run `gcpg relay create` to update)")
	}
}

func formatRelayHealthStatus(app *App, w io.Writer, status string) string {
	if status == "READY" {
		return app.formatOK(w, status)
	}
	return app.formatError(w, status)
}

func formatInvokerIAMStatus(app *App, w io.Writer, enabled bool) string {
	if enabled {
		return app.formatOK(w, "true")
	}
	return app.formatError(w, "false")
}

func formatFirewallStatusPadded(app *App, w io.Writer, status string) string {
	padded := fmt.Sprintf("%-13s", status)
	switch status {
	case "OK":
		return app.formatOK(w, padded)
	case "ABSENT":
		return app.formatDim(w, padded)
	default:
		return app.formatError(w, padded)
	}
}

type relayDestroyCmd struct {
	Target  string `arg:"" optional:"" help:"Database friendly name or connection URI."`
	Project string `name:"project" help:"GCP project ID (for destroying an orphaned relay after its database was deleted; requires --region and --vpc)."`
	Region  string `name:"region" help:"GCP region (requires --project and --vpc)."`
	VPC     string `name:"vpc" help:"VPC network name (requires --project and --region)."`
	Force   bool   `name:"force" help:"Skip interactive confirmation."`
}

func (c *relayDestroyCmd) Run(rc *runContext) error {
	tc, _, err := resolveRelayTargetContext(rc, c.Target, c.Project, c.Region, c.VPC, true)
	if err != nil {
		return err
	}
	dt := tc.Discovered

	serviceID := relay.ServiceName(dt.VPC)
	svc, err := tc.Client.GetCloudRunService(rc.ctx, dt.Target.Project, dt.Target.Region, serviceID)
	if err != nil {
		if gcp.IsNotFound(err) {
			return c.reconcileAbsentRelay(rc, tc, serviceID)
		}
		return err
	}
	if !relay.IsManagedRelayService(svc) {
		return fmt.Errorf(
			"Cloud Run service %q in %s/%s is not labeled %s=%s (refusing to destroy a service not managed by gcpg, e.g. managed by Terraform)",
			serviceID, dt.Target.Project, dt.Target.Region, relay.ManagedByLabelKey, relay.ManagedByLabelValue,
		)
	}

	if !c.Force {
		proceed, err := confirmRelayDestruction(rc, tc, svc, serviceID)
		if err != nil {
			return err
		}
		if !proceed {
			return nil
		}
	}

	deletedService, err := deleteRelayService(rc.ctx, tc.Client, dt, serviceID)
	if err != nil {
		return err
	}

	return finishRelayFirewallCleanup(rc, tc, serviceID, deletedService)
}

func deleteRelayService(ctx context.Context, client *gcp.Client, dt relay.DiscoveredTarget, serviceID string) (bool, error) {
	if err := client.DeleteCloudRunService(ctx, dt.Target.Project, dt.Target.Region, serviceID); err != nil {
		if gcp.IsNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("delete Cloud Run relay %s: %w", serviceID, err)
	}
	return true, nil
}

func finishRelayFirewallCleanup(rc *runContext, tc targetContext, serviceID string, deletedService bool) error {
	dt := tc.Discovered
	remainingRegions, err := relay.DiscoverActiveRelayRegionsForVPC(rc.ctx, tc.Client, dt.Target.Project, dt.VPC)
	if err != nil {
		return fmt.Errorf("%s, but failed to check remaining regional relays on VPC %s: %w",
			relayDeleteStatePhrase(serviceID, deletedService), dt.VPC, err)
	}

	w := rc.app.Stdout
	if len(remainingRegions) > 0 {
		if _, err := relay.ReconcileVPCFirewallsForRegions(rc.ctx, tc.Client, dt.Target.Project, dt.ProjectNumber, dt.VPC, remainingRegions, "", nil); err != nil {
			return fmt.Errorf("%s, but failed to reconcile VPC firewalls for remaining regions %v: %w",
				relayDeleteStatePhrase(serviceID, deletedService), remainingRegions, err)
		}
		printRelayDestroySummary(rc.app, w, dt, serviceID, deletedService, remainingRegions)
		return nil
	}

	if err := relay.DeleteVPCFirewalls(rc.ctx, tc.Client, dt.Target.Project, dt.ProjectNumber, dt.VPC); err != nil {
		return fmt.Errorf("%s, but failed to delete VPC %s egress firewalls: %w",
			relayDeleteStatePhrase(serviceID, deletedService), dt.VPC, err)
	}
	printRelayDestroySummary(rc.app, w, dt, serviceID, deletedService, nil)
	return nil
}

func relayDeleteStatePhrase(serviceID string, deletedService bool) string {
	if deletedService {
		return fmt.Sprintf("relay %s deleted", serviceID)
	}
	return fmt.Sprintf("relay %s was already absent", serviceID)
}

func printRelayDestroySummary(app *App, w io.Writer, dt relay.DiscoveredTarget, serviceID string, deletedService bool, remainingRegions []string) {
	safeSvc := shellquote.Sanitize(serviceID)
	safeVPC := shellquote.Sanitize(dt.VPC)
	safeRegions := sanitizeJoin(remainingRegions, ", ")
	var msg string
	switch {
	case deletedService && len(remainingRegions) > 0:
		msg = fmt.Sprintf("Destroyed Cloud Run relay %s and pruned VPC %s egress firewalls (kept endpoints for regions: %s)",
			safeSvc, safeVPC, safeRegions)
	case deletedService:
		msg = fmt.Sprintf("Destroyed Cloud Run relay %s and deleted VPC %s egress firewalls", safeSvc, safeVPC)
	case len(remainingRegions) > 0:
		msg = fmt.Sprintf("Relay %s (%s/%s) was already absent; pruned VPC %s egress firewalls (kept endpoints for regions: %s)",
			safeSvc, dt.Target.Project, dt.Target.Region, safeVPC, safeRegions)
	default:
		msg = fmt.Sprintf("Relay %s (%s/%s) was already absent; deleted VPC %s egress firewalls",
			safeSvc, dt.Target.Project, dt.Target.Region, safeVPC)
	}
	_, _ = fmt.Fprintln(w, app.formatBold(w, msg))
	retained := fmt.Sprintf("Retained shared zero-role service account %s to avoid GCP 30-day soft-delete collisions.",
		relay.ServiceAccountEmail(dt.Target.Project))
	_, _ = fmt.Fprintln(w, app.formatDim(w, retained))
}

func (c *relayDestroyCmd) reconcileAbsentRelay(rc *runContext, tc targetContext, serviceID string) error {
	dt := tc.Discovered
	remainingRegions, err := relay.DiscoverActiveRelayRegionsForVPC(rc.ctx, tc.Client, dt.Target.Project, dt.VPC)
	if err != nil {
		return fmt.Errorf("relay %s is absent in %s/%s, but failed to check remaining regional relays on VPC %s: %w",
			serviceID, dt.Target.Project, dt.Target.Region, dt.VPC, err)
	}
	if len(remainingRegions) > 0 {
		return c.reconcileAbsentRelayWithRemainingRegions(rc, tc, serviceID, remainingRegions)
	}
	return c.cleanupOrphanedVPCFirewalls(rc, tc, serviceID)
}

func (c *relayDestroyCmd) cleanupOrphanedVPCFirewalls(rc *runContext, tc targetContext, serviceID string) error {
	dt := tc.Discovered
	orphaned, err := relay.ListManagedVPCFirewalls(rc.ctx, tc.Client, dt.Target.Project, dt.ProjectNumber, dt.VPC)
	if err != nil {
		return err
	}
	w := rc.app.Stdout
	if len(orphaned) == 0 {
		_, _ = fmt.Fprintf(w, "Relay %s (%s/%s) is already absent; nothing to destroy\n",
			serviceID, dt.Target.Project, dt.Target.Region)
		return nil
	}

	if !c.Force {
		proceed, err := confirmOrphanedFirewallCleanup(rc, dt, serviceID, orphaned)
		if err != nil {
			return err
		}
		if !proceed {
			return nil
		}
	}

	if err := relay.DeleteVPCFirewalls(rc.ctx, tc.Client, dt.Target.Project, dt.ProjectNumber, dt.VPC); err != nil {
		return fmt.Errorf("relay %s is absent in %s/%s, but failed to delete orphaned VPC %s egress firewalls: %w",
			serviceID, dt.Target.Project, dt.Target.Region, dt.VPC, err)
	}
	msg := fmt.Sprintf("Relay %s (%s/%s) was already absent; deleted orphaned VPC %s egress firewalls",
		serviceID, dt.Target.Project, dt.Target.Region, dt.VPC)
	_, _ = fmt.Fprintln(w, rc.app.formatBold(w, msg))
	return nil
}

func (c *relayDestroyCmd) reconcileAbsentRelayWithRemainingRegions(rc *runContext, tc targetContext, serviceID string, remainingRegions []string) error {
	dt := tc.Discovered
	plan, err := relay.PlanVPCFirewallsForRegions(rc.ctx, tc.Client, dt.Target.Project, dt.ProjectNumber, dt.VPC, remainingRegions, "", nil)
	if err != nil {
		return fmt.Errorf("relay %s is absent in %s/%s, but failed to plan VPC firewalls for remaining regions %v: %w",
			serviceID, dt.Target.Project, dt.Target.Region, remainingRegions, err)
	}
	drifted, err := relay.FirewallPlanDrifted(rc.ctx, tc.Client, dt.Target.Project, dt.ProjectNumber, dt.VPC, plan)
	if err != nil {
		return err
	}
	w := rc.app.Stdout
	if !drifted {
		_, _ = fmt.Fprintf(w, "Relay %s (%s/%s) is already absent; VPC %s egress firewalls are already converged for remaining regions (%s)\n",
			serviceID, dt.Target.Project, dt.Target.Region, dt.VPC, strings.Join(remainingRegions, ", "))
		return nil
	}

	if !c.Force {
		proceed, err := confirmRemainingFirewallReconcile(rc, dt, serviceID, remainingRegions)
		if err != nil {
			return err
		}
		if !proceed {
			return nil
		}
	}

	if err := relay.ApplyVPCFirewallPlan(rc.ctx, tc.Client, dt.Target.Project, dt.ProjectNumber, dt.VPC, plan); err != nil {
		return fmt.Errorf("relay %s is absent in %s/%s, but failed to reconcile VPC firewalls for remaining regions %v: %w",
			serviceID, dt.Target.Project, dt.Target.Region, remainingRegions, err)
	}
	msg := fmt.Sprintf("Relay %s (%s/%s) was already absent; reconciled VPC %s egress firewalls (kept endpoints for regions: %s)",
		serviceID, dt.Target.Project, dt.Target.Region, dt.VPC, strings.Join(remainingRegions, ", "))
	_, _ = fmt.Fprintln(w, rc.app.formatBold(w, msg))
	return nil
}

func confirmOrphanedFirewallCleanup(rc *runContext, dt relay.DiscoveredTarget, serviceID string, orphaned []string) (bool, error) {
	safeSvc := shellquote.Sanitize(serviceID)
	safeVPC := shellquote.Sanitize(dt.VPC)
	_, _ = fmt.Fprintf(rc.app.Stderr, "Cloud Run relay %s (%s/%s) is already absent, but %d orphaned VPC %s egress firewall rule(s) remain (%s).\n",
		safeSvc, dt.Target.Project, dt.Target.Region, len(orphaned), safeVPC, sanitizeJoin(orphaned, ", "))
	return confirmMutationPrompt(rc,
		fmt.Errorf("refusing to delete orphaned VPC %s egress firewalls on non-interactive stdin (pass --force to proceed)", safeVPC),
		fmt.Sprintf("Delete orphaned VPC %s egress firewalls?", safeVPC),
	)
}

func confirmRemainingFirewallReconcile(rc *runContext, dt relay.DiscoveredTarget, serviceID string, remainingRegions []string) (bool, error) {
	safeSvc := shellquote.Sanitize(serviceID)
	safeVPC := shellquote.Sanitize(dt.VPC)
	_, _ = fmt.Fprintf(rc.app.Stderr, "Cloud Run relay %s (%s/%s) is already absent, but VPC %s egress firewalls still need reconciliation for remaining regions (%s).\n",
		safeSvc, dt.Target.Project, dt.Target.Region, safeVPC, sanitizeJoin(remainingRegions, ", "))
	return confirmMutationPrompt(rc,
		fmt.Errorf("refusing to reconcile VPC %s egress firewalls on non-interactive stdin (pass --force to proceed)", safeVPC),
		fmt.Sprintf("Reconcile VPC %s egress firewalls?", safeVPC),
	)
}

func confirmMutationPrompt(rc *runContext, nonTTYErr error, prompt string) (bool, error) {
	if !rc.app.IsTTY() {
		return false, nonTTYErr
	}
	ok, err := confirmInteractive(rc.app, prompt)
	if err != nil {
		return false, err
	}
	if !ok {
		_, _ = fmt.Fprintln(rc.app.Stderr, "Aborted.")
		return false, nil
	}
	return true, nil
}

func confirmRelayDestruction(rc *runContext, tc targetContext, svc gcp.CloudRunService, serviceID string) (bool, error) {
	warnings := collectSharedRelayWarnings(rc, tc, svc)
	printRelayDestroyNotice(rc.app, rc.app.Stderr, tc.Discovered, serviceID, warnings)
	return confirmMutationPrompt(rc, nonInteractiveDestroyError(serviceID, len(warnings) > 0), fmt.Sprintf("Destroy Cloud Run relay %s?", serviceID))
}

func printRelayDestroyNotice(app *App, w io.Writer, dt relay.DiscoveredTarget, serviceID string, warnings []string) {
	safeSvc := shellquote.Sanitize(serviceID)
	safeVPC := shellquote.Sanitize(dt.VPC)
	_, _ = fmt.Fprintf(w, "About to destroy Cloud Run relay %s (%s/%s) on VPC %s.\n",
		safeSvc, dt.Target.Project, dt.Target.Region, safeVPC)
	impact := fmt.Sprintf("Warning: active gcpg sessions will be disconnected and per-service IAM bindings (e.g. roles/run.invoker, roles/run.viewer) on %s will be permanently deleted.", safeSvc)
	_, _ = fmt.Fprintln(w, app.formatWarning(w, impact))
	if len(warnings) == 0 {
		return
	}
	sharedHdr := fmt.Sprintf("Warning: relay %s (%s/%s) may be shared by other targets:", safeSvc, dt.Target.Project, dt.Target.Region)
	_, _ = fmt.Fprintln(w, app.formatWarning(w, sharedHdr))
	for _, warn := range warnings {
		_, _ = fmt.Fprintln(w, app.formatWarning(w, "  - "+shellquote.Sanitize(warn)))
	}
}

func nonInteractiveDestroyError(serviceID string, shared bool) error {
	if shared {
		return fmt.Errorf("refusing to destroy potentially shared relay %s on non-interactive stdin (pass --force to proceed)", serviceID)
	}
	return fmt.Errorf("refusing to destroy relay %s on non-interactive stdin (pass --force to proceed)", serviceID)
}

// collectSharedRelayWarnings checks BOTH local config.yaml peers (fail-safe on
// unreadable credentials/APIs) AND live GCP state (GCPG_ALLOWED_TARGETS +
// sibling DB discovery) so teammates' databases absent from local config.yaml
// still trigger confirmation warnings.
func collectSharedRelayWarnings(rc *runContext, tc targetContext, svc gcp.CloudRunService) []string {
	var warnings []string
	dt := tc.Discovered
	targetCanon := ""
	if dt.Target.Instance != "" {
		targetCanon = dt.Target.String()
	}

	// 1. Inspect other configured instances in local config.yaml in (project, region).
	if tc.Loaded != nil {
		credsCache := newCredCache()
		credsCache.seed(rc, tc.Resolved.CredentialsPath, tc.Creds)
		for _, inst := range tc.Loaded.Config.Instances {
			parsed, err := uri.Parse(inst.ConnectionURI)
			if err != nil {
				continue
			}
			if tc.Resolved.Name != "" && inst.Name == tc.Resolved.Name {
				continue
			}
			if targetCanon != "" && parsed.String() == targetCanon {
				warnings = append(warnings, fmt.Sprintf("local config %q (%s) shares VPC %q in %s", inst.Name, parsed.String(), dt.VPC, dt.Target.Region))
				continue
			}
			if parsed.Project != dt.Target.Project || parsed.Region != dt.Target.Region {
				continue
			}
			peerCreds, err := credsCache.load(rc, inst.CredentialsPath)
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("local config %q (%s): unable to load credentials to verify dependency (%v)", inst.Name, parsed.String(), err))
				continue
			}
			peerClient := rc.newGCPClient(peerCreds)
			peerDT, err := relay.DiscoverTarget(rc.ctx, peerClient, parsed)
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("local config %q (%s): unable to query API to verify dependency (%v)", inst.Name, parsed.String(), err))
				continue
			}
			if peerDT.VPC == dt.VPC {
				warnings = append(warnings, fmt.Sprintf("local config %q (%s) shares VPC %q in %s", inst.Name, parsed.String(), dt.VPC, dt.Target.Region))
			}
		}
	}

	// 2. Inspect live GCPG_ALLOWED_TARGETS on the Cloud Run service.
	ownEndpoints := dt.TargetEndpoints()
	for _, ep := range relay.ParseServiceAllowedTargets(&svc) {
		if !slices.Contains(ownEndpoints, ep) {
			warnings = append(warnings, fmt.Sprintf("live relay GCPG_ALLOWED_TARGETS includes another endpoint %s", shellquote.Sanitize(ep)))
		}
	}

	// 3. Re-discover live sibling DBs in (project, VPC, region).
	liveSet, discErr := relay.DiscoverVPCEndpoints(rc.ctx, tc.Client, dt.Target.Project, dt.ProjectNumber, dt.VPC, dt.Target.Region, dt.Target.Type)
	if discErr != nil {
		warnings = append(warnings, fmt.Sprintf("unable to enumerate all live sibling DBs in %s/%s: %s",
			shellquote.Sanitize(dt.VPC), dt.Target.Region, shellquote.Sanitize(discErr.Error())))
	} else {
		for _, name := range liveSet.InstanceNames {
			if name != targetCanon {
				warnings = append(warnings, fmt.Sprintf("live database %s shares VPC %q in %s",
					shellquote.Sanitize(name), shellquote.Sanitize(dt.VPC), dt.Target.Region))
			}
		}
	}

	return dedupStrings(warnings)
}
