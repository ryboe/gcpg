package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ryboe/gcpg/internal/auth"
	"github.com/ryboe/gcpg/internal/config"
	"github.com/ryboe/gcpg/internal/gcp"
	"github.com/ryboe/gcpg/internal/relay"
	"github.com/ryboe/gcpg/internal/shellquote"
	"github.com/ryboe/gcpg/internal/uri"
)

func runCredentialsCheck(rc *runContext, credCache *statusCredCache, rt config.ResolvedTarget) (*auth.Credentials, auth.PrincipalInfo, statusCheckJSON) {
	creds, err := credCache.load(rc, rt.CredentialsPath)
	if err != nil {
		return nil, auth.PrincipalInfo{}, statusCheckJSON{
			Name:        "credentials",
			OK:          false,
			Detail:      err.Error(),
			FixCommands: credentialFixCommands(nil, rt.CredentialsPath),
		}
	}
	principal, err := creds.ResolvePrincipal(rc.ctx)
	if err != nil {
		return creds, auth.PrincipalInfo{}, statusCheckJSON{
			Name:        "credentials",
			OK:          false,
			Detail:      fmt.Sprintf("resolve principal email: %v", err),
			FixCommands: credentialFixCommands(creds, rt.CredentialsPath),
		}
	}
	if _, err := creds.VerifyIDTokenMintable(rc.ctx); err != nil {
		return creds, principal, statusCheckJSON{
			Name:        "credentials",
			OK:          false,
			Detail:      fmt.Sprintf("OIDC id_token check failed: %v", err),
			FixCommands: credentialFixCommands(creds, rt.CredentialsPath),
		}
	}

	details := []string{fmt.Sprintf("principal=%s (%s)", principal.Email, creds.Type)}
	var fixCmds []string
	if creds.PermissionWarning != "" {
		details = append(details, "warning: "+creds.PermissionWarning)
		fixCmds = append(fixCmds, creds.PermissionFixCmd)
	}
	if principal.UsernameWarning != "" {
		details = append(details, "warning: "+principal.UsernameWarning)
	}
	return creds, principal, statusCheckJSON{
		Name:        "credentials",
		OK:          true,
		Detail:      strings.Join(details, "; "),
		FixCommands: fixCmds,
	}
}

func credentialFixCommands(creds *auth.Credentials, configuredPath string) []string {
	if creds != nil && creds.Type == auth.TypeServiceAccount {
		return nil
	}
	if creds == nil && configuredPath != "" {
		return nil
	}
	return []string{"gcloud auth application-default login"}
}

func runDatabaseCheck(ctx context.Context, client *gcp.Client, rt config.ResolvedTarget, principal auth.PrincipalInfo) (relay.DiscoveredTarget, statusCheckJSON) {
	dt, err := relay.DiscoverTarget(ctx, client, rt.URI)
	if err != nil {
		return relay.DiscoveredTarget{}, statusCheckJSON{
			Name:        "database",
			OK:          false,
			Detail:      err.Error(),
			FixCommands: remediationForDBError(rt.URI, principal, err),
		}
	}

	var issues []string
	var fixes []string
	if !dt.IsHealthyState() {
		issues = append(issues, fmt.Sprintf("instance state is %q (expected RUNNABLE/READY)", shellquote.Sanitize(dt.State)))
	}
	if len(dt.PrivateIPs) == 0 {
		issues = append(issues, "no private or consumer PSC endpoint IP discovered")
	}
	if !dt.IAMAuthEnabled {
		issues = append(issues, iamFlagDisabledIssue(dt.Target.Type))
		if cmd := iamFlagFixCommand(dt); cmd != "" {
			fixes = append(fixes, cmd)
		}
	}
	if len(issues) > 0 {
		return dt, statusCheckJSON{
			Name:        "database",
			OK:          false,
			Detail:      strings.Join(issues, "; "),
			FixCommands: fixes,
		}
	}
	return dt, statusCheckJSON{
		Name:   "database",
		OK:     true,
		Detail: fmt.Sprintf("%s state=%s vpc=%s endpoints=%s", dt.Connectivity, shellquote.Sanitize(dt.State), shellquote.Sanitize(dt.VPC), strings.Join(dt.PrivateIPs, ",")),
	}
}

func iamFlagDisabledIssue(dbType uri.DBType) string {
	if dbType == uri.TypeCloudSQL {
		return "IAM database authentication flag is disabled (warning: enabling cloudsql.iam_authentication=on restarts the instance and its read replicas; --database-flags replaces all flags with this snapshot — update via Terraform/IaC if managed there)"
	}
	return "IAM database authentication flag is disabled (warning: enabling alloydb.iam_authentication=on restarts the instance; --database-flags replaces all flags with this snapshot — update via Terraform/IaC if managed there)"
}

func iamFlagFixCommand(dt relay.DiscoveredTarget) string {
	if dt.Target.Type == uri.TypeCloudSQL {
		cmd, err := gcp.CloudSQLIAMFlagFixCommand(dt.Target.Project, dt.Target.Instance, dt.CloudSQLFlags)
		if err == nil {
			return cmd
		}
		return ""
	}
	cmd, err := gcp.AlloyDBIAMFlagFixCommand(dt.Target.Project, dt.Target.Region, dt.Target.Cluster, dt.Target.Instance, dt.AlloyDBFlags)
	if err == nil {
		return cmd
	}
	return ""
}

func runRelayCheck(ctx context.Context, client *gcp.Client, creds *auth.Credentials, principal auth.PrincipalInfo, dt relay.DiscoveredTarget, rt config.ResolvedTarget) (*gcp.CloudRunService, statusCheckJSON) {
	serviceID := relay.ServiceName(dt.VPC)
	targetLabel := targetCLIArg(rt)

	svc, err := client.GetCloudRunService(ctx, dt.Target.Project, dt.Target.Region, serviceID)
	if err != nil {
		return nil, relayFetchErrorCheck(dt, serviceID, targetLabel, principal, err)
	}
	return &svc, auditRelayService(ctx, client, creds, dt, svc, serviceID, targetLabel)
}

func relayFetchErrorCheck(dt relay.DiscoveredTarget, serviceID, targetLabel string, principal auth.PrincipalInfo, err error) statusCheckJSON {
	var fixes []string
	switch {
	case gcp.IsServiceDisabled(err):
		fixes = append(fixes, gcp.EnableAPICommand(dt.Target.Project, "run.googleapis.com"))
	case gcp.IsNotFound(err):
		fixes = append(fixes, gcp.RelayCreateCommand(targetLabel))
	case gcp.IsPermissionDenied(err):
		fixes = append(fixes,
			gcp.GrantCloudRunServiceRoleCommand(dt.Target.Project, dt.Target.Region, serviceID, principal.IAMMember, "roles/run.viewer"),
			gcp.GrantCloudRunServiceRoleCommand(dt.Target.Project, dt.Target.Region, serviceID, principal.IAMMember, "roles/run.invoker"),
		)
	}
	return statusCheckJSON{
		Name:        "relay",
		OK:          false,
		Detail:      fmt.Sprintf("relay %s: %v", serviceID, err),
		FixCommands: fixes,
	}
}

func auditRelayService(ctx context.Context, client *gcp.Client, creds *auth.Credentials, dt relay.DiscoveredTarget, svc gcp.CloudRunService, serviceID, targetLabel string) statusCheckJSON {
	reconcileCmd := gcp.RelayCreateCommand(targetLabel)
	issues, auditNotes, fixes := collectRelayServiceIssues(creds, dt, svc, reconcileCmd)

	if vpcErr := checkRelayVPCInterface(ctx, client, dt, svc); vpcErr != nil {
		issues = append(issues, vpcErr.Error())
		fixes = append(fixes, reconcileCmd)
	}

	if len(issues) > 0 {
		return statusCheckJSON{
			Name:        "relay",
			OK:          false,
			Detail:      strings.Join(append(issues, auditNotes...), "; "),
			FixCommands: dedupStrings(fixes),
		}
	}

	detail := fmt.Sprintf("service=%s uri=%s audiences=[%s]", serviceID, shellquote.Sanitize(svc.URI), sanitizeJoin(svc.CustomAudiences, " "))
	if len(auditNotes) > 0 {
		detail += "; " + strings.Join(auditNotes, "; ")
	}
	return statusCheckJSON{
		Name:   "relay",
		OK:     true,
		Detail: detail,
	}
}

func collectRelayServiceIssues(creds *auth.Credentials, dt relay.DiscoveredTarget, svc gcp.CloudRunService, reconcileCmd string) (issues, auditNotes, fixes []string) {
	if !svc.TerminalCondition.IsReady() {
		msg := "not ready"
		if svc.TerminalCondition != nil && svc.TerminalCondition.Message != "" {
			msg = svc.TerminalCondition.Message
		}
		issues = append(issues, "Cloud Run terminalCondition not ready: "+shellquote.Sanitize(msg))
		fixes = append(fixes, reconcileCmd)
	}
	if svc.InvokerIAMDisabled {
		issues = append(issues, "invokerIamDisabled is true (unauthenticated access forbidden)")
		fixes = append(fixes, reconcileCmd)
	}
	if _, err := auth.ValidateRelayURI(svc.URI); err != nil {
		issues = append(issues, fmt.Sprintf("invalid service.uri: %v", err))
	}

	callerAudOK, extraAudiences := relay.AuditCustomAudiences(svc.CustomAudiences, creds)
	if creds.IsAuthorizedUser() && !callerAudOK {
		issues = append(issues, fmt.Sprintf("customAudiences [%s] does not include caller client_id %q", sanitizeJoin(svc.CustomAudiences, ", "), shellquote.Sanitize(creds.ClientID)))
		fixes = append(fixes, reconcileCmd)
	}
	if len(extraAudiences) > 0 {
		auditNotes = append(auditNotes, fmt.Sprintf("audit: extra customAudiences present: %s", sanitizeJoin(extraAudiences, ", ")))
	}

	allowed := relay.ParseServiceAllowedTargets(&svc)
	if missingEndpoints := findMissingTargetEndpoints(allowed, dt); len(missingEndpoints) > 0 {
		issues = append(issues, fmt.Sprintf("GCPG_ALLOWED_TARGETS missing %s", strings.Join(missingEndpoints, ", ")))
		fixes = append(fixes, reconcileCmd)
	}

	wantSA := relay.ServiceAccountEmail(dt.Target.Project)
	if svc.Template == nil || svc.Template.ServiceAccount != wantSA {
		gotSA := ""
		if svc.Template != nil {
			gotSA = svc.Template.ServiceAccount
		}
		issues = append(issues, fmt.Sprintf("template.serviceAccount is %q (expected %q)", gotSA, wantSA))
		fixes = append(fixes, reconcileCmd)
	}

	deployedImage := ""
	if svc.Template != nil && len(svc.Template.Containers) > 0 {
		deployedImage = svc.Template.Containers[0].Image
	}
	if err := relay.ValidateDigestPinnedImage(deployedImage); err != nil {
		issues = append(issues, fmt.Sprintf("container image %q is not digest-pinned", deployedImage))
		fixes = append(fixes, reconcileCmd)
	}

	return issues, auditNotes, fixes
}

func checkRelayVPCInterface(ctx context.Context, client *gcp.Client, dt relay.DiscoveredTarget, svc gcp.CloudRunService) error {
	if svc.Template == nil || svc.Template.VPCAccess == nil || len(svc.Template.VPCAccess.NetworkInterfaces) == 0 {
		return fmt.Errorf("missing Direct VPC Egress networkInterfaces configuration")
	}
	if svc.Template.VPCAccess.Egress != relay.RelayVPCEgress {
		return fmt.Errorf("unexpected Direct VPC Egress mode %q (expected %q)", svc.Template.VPCAccess.Egress, relay.RelayVPCEgress)
	}
	ni := svc.Template.VPCAccess.NetworkInterfaces[0]
	if err := verifyRelayNetwork(ni.Network, dt.Target.Project, dt.ProjectNumber, dt.VPC); err != nil {
		return err
	}
	wantTag := relay.NetworkTag(dt.VPC)
	if !slices.Contains(ni.Tags, wantTag) {
		return fmt.Errorf("relay Direct VPC Egress networkInterface missing required network tag %q (scoped egress firewalls will not apply)", wantTag)
	}
	subnetName := relay.ExtractSubnetworkName(ni.Subnetwork)
	subnets, err := client.ListSubnetworks(ctx, dt.Target.Project, dt.Target.Region)
	if err != nil {
		return fmt.Errorf("verify relay subnet %q: %w", subnetName, err)
	}
	_, err = relay.SelectSubnet(subnets, dt.Target.Project, dt.ProjectNumber, dt.VPC, subnetName, dt.UsesInternalIPv6)
	return err
}

func verifyRelayNetwork(rawNetwork, project, projNum, wantVPC string) error {
	trimmed := strings.TrimSpace(rawNetwork)
	if trimmed == "" {
		return fmt.Errorf("relay Direct VPC Egress networkInterface has empty network (expected VPC %q)", wantVPC)
	}
	gotVPC := trimmed
	if strings.Contains(trimmed, "/") {
		parsed, err := relay.ParseVPCFromSelfLink(trimmed, project, projNum)
		if err != nil {
			return fmt.Errorf("invalid Direct VPC Egress network %q: %w", trimmed, err)
		}
		gotVPC = parsed
	}
	if gotVPC != wantVPC {
		return fmt.Errorf("unexpected Direct VPC Egress network %q (expected VPC %q)", gotVPC, wantVPC)
	}
	return nil
}

func findMissingTargetEndpoints(allowed []string, dt relay.DiscoveredTarget) []string {
	var missing []string
	for _, ep := range dt.TargetEndpoints() {
		if !slices.Contains(allowed, ep) {
			missing = append(missing, ep)
		}
	}
	return missing
}

func runFirewallCheck(ctx context.Context, client *gcp.Client, principal auth.PrincipalInfo, dt relay.DiscoveredTarget, rt config.ResolvedTarget) statusCheckJSON {
	targetLabel := targetCLIArg(rt)
	audit := relay.AuditFirewalls(ctx, client, dt)
	if len(audit.Issues) > 0 {
		var fixes []string
		if audit.HasRuleIssues() {
			fixes = append(fixes, gcp.RelayCreateCommand(targetLabel))
		}
		if gcp.IsPermissionDenied(audit.EffectiveErr) {
			fixes = append(fixes, gcp.GrantProjectRoleCommand(dt.Target.Project, principal.IAMMember, "roles/compute.viewer"))
		}
		return statusCheckJSON{
			Name:        "firewalls",
			OK:          false,
			Detail:      strings.Join(audit.Issues, "; "),
			FixCommands: dedupStrings(fixes),
		}
	}
	return statusCheckJSON{
		Name:   "firewalls",
		OK:     true,
		Detail: fmt.Sprintf("scoped egress rules cover %s with no shadowing rules", strings.Join(audit.RequiredCIDRs, ",")),
	}
}

func runIAMCheck(ctx context.Context, client *gcp.Client, creds *auth.Credentials, principal auth.PrincipalInfo, dt relay.DiscoveredTarget, relaySvc *gcp.CloudRunService) statusCheckJSON {
	var missing []string
	var fixes []string
	serviceID := relay.ServiceName(dt.VPC)

	if relaySvc != nil {
		runPerms := []string{"run.routes.invoke", "run.services.get"}
		granted, err := client.TestCloudRunPermissions(ctx, dt.Target.Project, dt.Target.Region, serviceID, runPerms)
		if err != nil {
			missing = append(missing, fmt.Sprintf("Cloud Run testIamPermissions failed: %v", err))
		} else {
			if !slices.Contains(granted, "run.routes.invoke") {
				missing = append(missing, "missing run.routes.invoke on "+serviceID)
				fixes = append(fixes, gcp.GrantCloudRunServiceRoleCommand(dt.Target.Project, dt.Target.Region, serviceID, principal.IAMMember, "roles/run.invoker"))
			}
			if !slices.Contains(granted, "run.services.get") {
				missing = append(missing, "missing run.services.get on "+serviceID)
				fixes = append(fixes, gcp.GrantCloudRunServiceRoleCommand(dt.Target.Project, dt.Target.Region, serviceID, principal.IAMMember, "roles/run.viewer"))
			}
		}
	}

	projPerms := requiredProjectPermissions(dt.Target.Type, creds.IsAuthorizedUser())
	grantedProj, err := client.TestProjectPermissions(ctx, dt.Target.Project, projPerms)
	if err != nil {
		missing = append(missing, fmt.Sprintf("project testIamPermissions failed: %v", err))
	} else {
		m, f := classifyMissingProjectPermissions(dt.Target.Project, principal.IAMMember, projPerms, grantedProj)
		missing = append(missing, m...)
		fixes = append(fixes, f...)
	}

	if len(missing) > 0 {
		return statusCheckJSON{
			Name:        "iam",
			OK:          false,
			Detail:      strings.Join(missing, "; "),
			FixCommands: dedupStrings(fixes),
		}
	}
	detail := "all required Cloud Run service-level and project-level IAM permissions granted"
	if relaySvc == nil {
		detail = "project-level IAM permissions granted (Cloud Run service-level IAM not checked: relay unavailable)"
	}
	return statusCheckJSON{
		Name:   "iam",
		OK:     true,
		Detail: detail,
	}
}

func requiredProjectPermissions(dbType uri.DBType, isUserADC bool) []string {
	var perms []string
	if dbType == uri.TypeCloudSQL {
		perms = append(perms, "cloudsql.instances.get", "cloudsql.instances.connect", "cloudsql.instances.login")
	} else {
		perms = append(perms, "alloydb.instances.get", "alloydb.instances.connect", "alloydb.clusters.get")
	}
	perms = append(perms, "compute.subnetworks.list", "compute.firewalls.get", "compute.networks.getEffectiveFirewalls")
	if isUserADC || dbType == uri.TypeAlloyDB {
		perms = append(perms, "serviceusage.services.use")
	}
	return perms
}

func classifyMissingProjectPermissions(project, member string, want, got []string) (missing, fixes []string) {
	for _, p := range want {
		if slices.Contains(got, p) {
			continue
		}
		missing = append(missing, "missing "+p)
		switch {
		case strings.HasPrefix(p, "cloudsql.instances.login"):
			fixes = append(fixes, gcp.GrantProjectRoleCommand(project, member, "roles/cloudsql.instanceUser"))
		case strings.HasPrefix(p, "cloudsql."):
			fixes = append(fixes, gcp.GrantProjectRoleCommand(project, member, "roles/cloudsql.client"))
		case strings.HasPrefix(p, "alloydb."):
			fixes = append(fixes, gcp.GrantProjectRoleCommand(project, member, "roles/alloydb.client"))
			fixes = append(fixes, gcp.GrantProjectRoleCommand(project, member, "roles/alloydb.databaseUser"))
		case strings.HasPrefix(p, "compute."):
			fixes = append(fixes, gcp.GrantProjectRoleCommand(project, member, "roles/compute.viewer"))
		case p == "serviceusage.services.use":
			fixes = append(fixes, gcp.GrantProjectRoleCommand(project, member, "roles/serviceusage.serviceUsageConsumer"))
		}
	}
	return missing, fixes
}

func remediationForDBError(target uri.Target, principal auth.PrincipalInfo, err error) []string {
	if errors.Is(err, relay.ErrPSCForwardingRuleDiscovery) {
		if gcp.IsServiceDisabled(err) {
			return []string{gcp.EnableAPICommand(target.Project, "compute.googleapis.com")}
		}
		if gcp.IsPermissionDenied(err) {
			return []string{gcp.GrantProjectRoleCommand(target.Project, principal.IAMMember, "roles/compute.viewer")}
		}
		return nil
	}
	if gcp.IsServiceDisabled(err) {
		api := "sqladmin.googleapis.com"
		if target.Type == uri.TypeAlloyDB {
			api = "alloydb.googleapis.com"
		}
		return []string{gcp.EnableAPICommand(target.Project, api)}
	}
	if gcp.IsPermissionDenied(err) {
		if target.Type == uri.TypeCloudSQL {
			return []string{
				gcp.GrantProjectRoleCommand(target.Project, principal.IAMMember, "roles/cloudsql.client"),
				gcp.GrantProjectRoleCommand(target.Project, principal.IAMMember, "roles/cloudsql.instanceUser"),
			}
		}
		return []string{
			gcp.GrantProjectRoleCommand(target.Project, principal.IAMMember, "roles/alloydb.client"),
			gcp.GrantProjectRoleCommand(target.Project, principal.IAMMember, "roles/alloydb.databaseUser"),
		}
	}
	return nil
}
