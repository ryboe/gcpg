package relay

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ryboe/gcpg/internal/auth"
	"github.com/ryboe/gcpg/internal/gcp"
)

const (
	maxETagRetries          = 3
	regionFanoutConcurrency = 8
)

// saPropagationBackoff controls retry delays when Cloud Run transiently rejects
// a freshly created gcpg-relay runtime service account during IAM propagation.
var saPropagationBackoff = []time.Duration{
	2 * time.Second,
	4 * time.Second,
	6 * time.Second,
	8 * time.Second,
}

// CreateOptions configures `gcpg relay create`.
type CreateOptions struct {
	ExplicitSubnet      string
	ExplicitImage       string
	OfficialPinnedImage string
	OfficialRepo        string
}

// CreateResult summarizes the completed `gcpg relay create` reconciliation.
type CreateResult struct {
	Service        gcp.CloudRunService
	ServiceID      string
	VPC            string
	Region         string
	SubnetName     string
	CreatedService bool
	UpdatedService bool
	ImageNotice    string
	Warnings       []string
	Endpoints      EndpointSet
}

// EnsureRuntimeServiceAccount idempotently creates gcpg-relay@<project>.iam.gserviceaccount.com
// with zero IAM roles attached.
func EnsureRuntimeServiceAccount(ctx context.Context, client *gcp.Client, project string) (string, error) {
	email, _, err := ensureRuntimeServiceAccount(ctx, client, project)
	return email, err
}

func ensureRuntimeServiceAccount(ctx context.Context, client *gcp.Client, project string) (email string, created bool, err error) {
	email = ServiceAccountEmail(project)
	sa, err := client.GetServiceAccount(ctx, project, email)
	if err == nil {
		if sa.Disabled {
			return "", false, disabledRuntimeSAError(project, email)
		}
		return email, false, nil
	}
	if !gcp.IsNotFound(err) {
		return "", false, fmt.Errorf("check relay runtime service account %s: %w", email, err)
	}
	_, createErr := client.CreateServiceAccount(
		ctx, project, RelayServiceAccountID,
		"gcpg Cloud Run Relay (zero-role)",
		"Dedicated zero-privilege runtime service account managed by gcpg.",
	)
	if createErr == nil {
		return email, true, nil
	}
	if !gcp.IsConflict(createErr) {
		return "", false, fmt.Errorf("create relay runtime service account %s: %w", email, createErr)
	}

	// Re-read after 409 to distinguish a concurrent create race from a 30-day
	// soft-deleted service account collision (and still enforce sa.Disabled).
	sa, getErr := client.GetServiceAccount(ctx, project, email)
	if getErr != nil {
		if gcp.IsNotFound(getErr) {
			return "", false, fmt.Errorf(
				"relay runtime service account %s returned 409 CONFLICT on create but 404 NOT_FOUND on get (likely soft-deleted within the last 30 days); restore it with `gcloud beta iam service-accounts undelete <UNIQUE_ID> --project=%s` or wait for purge",
				email, project,
			)
		}
		return "", false, fmt.Errorf("re-check relay runtime service account %s after conflict: %w", email, getErr)
	}
	if sa.Disabled {
		return "", false, disabledRuntimeSAError(project, email)
	}
	return email, false, nil
}

func disabledRuntimeSAError(project, email string) error {
	return fmt.Errorf("relay runtime service account %s is disabled; re-enable it with:\n  %s",
		email, gcp.EnableServiceAccountCommand(project, email))
}

// IsManagedRelayService reports whether svc carries the managed-by=gcpg label.
func IsManagedRelayService(svc gcp.CloudRunService) bool {
	return svc.Labels[ManagedByLabelKey] == ManagedByLabelValue
}

func verifyManagedRelayOwnership(svc gcp.CloudRunService, serviceID, project, region, verb string) error {
	if IsManagedRelayService(svc) {
		return nil
	}
	return fmt.Errorf(
		"Cloud Run service %q in %s/%s is not labeled %s=%s (refusing to %s a service not managed by gcpg, e.g. managed by Terraform)",
		serviceID, project, region, ManagedByLabelKey, ManagedByLabelValue, verb,
	)
}

func fetchExistingManagedRelay(ctx context.Context, client *gcp.Client, project, region, serviceID string) (*gcp.CloudRunService, error) {
	existing, err := client.GetCloudRunService(ctx, project, region, serviceID)
	if err != nil {
		if gcp.IsNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("get Cloud Run service %s: %w", serviceID, err)
	}
	if err := verifyManagedRelayOwnership(existing, serviceID, project, region, "modify"); err != nil {
		return nil, err
	}
	return &existing, nil
}

// ReconcileRelay idempotently creates or updates the scoped dual-stack VPC
// egress firewalls (fail-closed) and Cloud Run v2 relay service for target's
// (VPC, region).
func ReconcileRelay(ctx context.Context, client *gcp.Client, creds *auth.Credentials, dt DiscoveredTarget, opts CreateOptions) (CreateResult, error) {
	officialPinned := opts.OfficialPinnedImage
	if officialPinned == "" {
		officialPinned = DefaultPinnedImage
	}
	officialRepo := opts.OfficialRepo
	if officialRepo == "" {
		officialRepo = OfficialImageRepo
	}

	serviceID := ServiceName(dt.VPC)
	existingSvc, err := fetchExistingManagedRelay(ctx, client, dt.Target.Project, dt.Target.Region, serviceID)
	if err != nil {
		return CreateResult{}, err
	}

	_, createdSA, err := ensureRuntimeServiceAccount(ctx, client, dt.Target.Project)
	if err != nil {
		return CreateResult{}, err
	}

	regionEndpoints, err := DiscoverVPCEndpoints(ctx, client, dt.Target.Project, dt.ProjectNumber, dt.VPC, dt.Target.Region, dt.Target.Type)
	if err != nil {
		return CreateResult{}, err
	}
	if len(regionEndpoints.AllowedTargets) == 0 {
		return CreateResult{}, fmt.Errorf("no discoverable PostgreSQL endpoints found in VPC %q (%s) for GCPG_ALLOWED_TARGETS", dt.VPC, dt.Target.Region)
	}
	if missing := missingTargetEndpoints(regionEndpoints.AllowedTargets, dt.TargetEndpoints()); len(missing) > 0 {
		return CreateResult{}, fmt.Errorf(
			"discovered endpoints for VPC %q (%s) did not include target %s endpoints (%s); verify database private IP/PSC status and retry",
			dt.VPC, dt.Target.Region, dt.Target.String(), strings.Join(missing, ", "),
		)
	}

	requiresInternalIPv6 := dt.UsesInternalIPv6 || len(regionEndpoints.IPv6CIDRs) > 0
	chosenSubnet, err := chooseReconcileSubnet(ctx, client, dt, existingSvc, opts.ExplicitSubnet, requiresInternalIPv6)
	if err != nil {
		return CreateResult{}, err
	}

	// Provision fail-closed: reconcile scoped VPC egress firewalls (DENY before ALLOW)
	// before creating or updating the live Cloud Run relay service.
	if _, err := ReconcileVPCFirewalls(ctx, client, dt.Target.Project, dt.ProjectNumber, dt.VPC, dt.Target.Region, &regionEndpoints); err != nil {
		return CreateResult{}, err
	}

	svc, created, updated, imgNotice, err := reconcileCloudRunService(ctx, client, serviceReconcileParams{
		Target:         dt,
		ServiceID:      serviceID,
		Existing:       existingSvc,
		SubnetName:     chosenSubnet.Name,
		CallerAudience: creds.DesiredRelayAudience(),
		AllowedTargets: regionEndpoints.AllowedTargets,
		ExplicitImage:  opts.ExplicitImage,
		OfficialPinned: officialPinned,
		OfficialRepo:   officialRepo,
		CreatedSA:      createdSA,
	})
	if err != nil {
		return CreateResult{}, err
	}

	warnings := checkReconcileShadowingWarnings(ctx, client, dt.Target.Project, dt.Target.Region, dt.VPC)

	return CreateResult{
		Service:        svc,
		ServiceID:      serviceID,
		VPC:            dt.VPC,
		Region:         dt.Target.Region,
		SubnetName:     chosenSubnet.Name,
		CreatedService: created,
		UpdatedService: updated,
		ImageNotice:    imgNotice,
		Warnings:       warnings,
		Endpoints:      regionEndpoints,
	}, nil
}

func missingTargetEndpoints(allowed, required []string) []string {
	var missing []string
	for _, ep := range required {
		if !slices.Contains(allowed, ep) {
			missing = append(missing, ep)
		}
	}
	return missing
}

func checkReconcileShadowingWarnings(ctx context.Context, client *gcp.Client, project, region, vpc string) []string {
	shadows, err := auditEffectiveShadowingRules(ctx, client, project, region, vpc)
	if err != nil || len(shadows) == 0 {
		return nil
	}
	return []string{
		fmt.Sprintf("higher-priority egress firewall rules on VPC %q shadow gcpg relay rules: %s (run `gcpg relay status` for details)",
			vpc, strings.Join(shadows, "; ")),
	}
}

func chooseReconcileSubnet(ctx context.Context, client *gcp.Client, dt DiscoveredTarget, existingSvc *gcp.CloudRunService, explicitSubnet string, requiresInternalIPv6 bool) (gcp.Subnetwork, error) {
	subnets, err := client.ListSubnetworks(ctx, dt.Target.Project, dt.Target.Region)
	if err != nil {
		return gcp.Subnetwork{}, fmt.Errorf("list subnets in %s/%s: %w", dt.Target.Project, dt.Target.Region, err)
	}
	if explicitSubnet != "" {
		return SelectSubnet(subnets, dt.Target.Project, dt.ProjectNumber, dt.VPC, explicitSubnet, requiresInternalIPv6)
	}
	if existingSubnet := existingRelaySubnetName(existingSvc, dt); existingSubnet != "" {
		if sn, selErr := SelectSubnet(subnets, dt.Target.Project, dt.ProjectNumber, dt.VPC, existingSubnet, requiresInternalIPv6); selErr == nil {
			return sn, nil
		}
	}
	return SelectSubnet(subnets, dt.Target.Project, dt.ProjectNumber, dt.VPC, "", requiresInternalIPv6)
}

func existingRelaySubnetName(svc *gcp.CloudRunService, dt DiscoveredTarget) string {
	if svc == nil || svc.Template == nil || svc.Template.VPCAccess == nil || len(svc.Template.VPCAccess.NetworkInterfaces) == 0 {
		return ""
	}
	ni := svc.Template.VPCAccess.NetworkInterfaces[0]
	if ni.Network != "" && ni.Network != dt.VPC && !FirewallNetworkMatches(ni.Network, dt.Target.Project, dt.ProjectNumber, dt.VPC) {
		return ""
	}
	return ExtractSubnetworkName(ni.Subnetwork)
}

type serviceReconcileParams struct {
	Target         DiscoveredTarget
	ServiceID      string
	Existing       *gcp.CloudRunService
	SubnetName     string
	CallerAudience string
	AllowedTargets []string
	ExplicitImage  string
	OfficialPinned string
	OfficialRepo   string
	CreatedSA      bool
}

func reconcileCloudRunService(ctx context.Context, client *gcp.Client, p serviceReconcileParams) (svc gcp.CloudRunService, created, updated bool, imageNotice string, err error) {
	project := p.Target.Target.Project
	region := p.Target.Target.Region
	saEmail := ServiceAccountEmail(project)
	saRetries := 0
	etagAttempts := 0
	prefetched := p.Existing
	hasPrefetched := true

	for etagAttempts < maxETagRetries {
		var existingPtr *gcp.CloudRunService
		if hasPrefetched {
			existingPtr = prefetched
			hasPrefetched = false
		} else {
			existing, getErr := client.GetCloudRunService(ctx, project, region, p.ServiceID)
			if getErr != nil {
				if !gcp.IsNotFound(getErr) {
					return gcp.CloudRunService{}, false, false, "", fmt.Errorf("get Cloud Run service %s: %w", p.ServiceID, getErr)
				}
			} else {
				if err := verifyManagedRelayOwnership(existing, p.ServiceID, project, region, "modify"); err != nil {
					return gcp.CloudRunService{}, false, false, "", err
				}
				existingPtr = &existing
			}
		}

		existingImage := ""
		if existingPtr != nil && existingPtr.Template != nil && len(existingPtr.Template.Containers) > 0 {
			existingImage = existingPtr.Template.Containers[0].Image
		}

		imgRes, err := ResolveReconcileImage(p.ExplicitImage, existingImage, p.OfficialPinned, p.OfficialRepo)
		if err != nil {
			return gcp.CloudRunService{}, false, false, "", err
		}
		desired := PlanService(ServicePlanInput{
			Project:         project,
			Region:          region,
			VPC:             p.Target.VPC,
			SubnetName:      p.SubnetName,
			Image:           imgRes.Image,
			CallerAudience:  p.CallerAudience,
			AllowedTargets:  p.AllowedTargets,
			ExistingService: existingPtr,
		})

		if existingPtr == nil {
			out, createErr := client.CreateCloudRunService(ctx, project, region, p.ServiceID, desired)
			if createErr == nil {
				return out, true, false, imgRes.Notice, nil
			}
			if p.CreatedSA && saRetries < len(saPropagationBackoff) && isServiceAccountPropagationError(createErr, saEmail) {
				if err := sleepRelayContext(ctx, saPropagationBackoff[saRetries]); err != nil {
					return gcp.CloudRunService{}, false, false, "", fmt.Errorf("create Cloud Run relay %s: %w", p.ServiceID, err)
				}
				saRetries++
				continue
			}
			if gcp.IsConflict(createErr) && etagAttempts+1 < maxETagRetries {
				etagAttempts++
				continue
			}
			return gcp.CloudRunService{}, false, false, "", fmt.Errorf("create Cloud Run relay %s: %w", p.ServiceID, createErr)
		}

		existing := *existingPtr
		mask := DiffServiceUpdateMask(existing, desired, p.Target.ProjectNumber)
		if len(mask) == 0 {
			return existing, false, false, imgRes.Notice, nil
		}
		patchBody := buildMaskedServicePatch(desired, mask, existing.Etag)
		out, patchErr := client.PatchCloudRunService(ctx, project, region, p.ServiceID, patchBody, mask)
		if patchErr == nil {
			return out, false, true, imgRes.Notice, nil
		}
		if p.CreatedSA && saRetries < len(saPropagationBackoff) && isServiceAccountPropagationError(patchErr, saEmail) {
			if err := sleepRelayContext(ctx, saPropagationBackoff[saRetries]); err != nil {
				return gcp.CloudRunService{}, false, false, "", fmt.Errorf("update Cloud Run relay %s: %w", p.ServiceID, err)
			}
			saRetries++
			continue
		}
		if gcp.IsConflict(patchErr) && etagAttempts+1 < maxETagRetries {
			etagAttempts++
			continue
		}
		return gcp.CloudRunService{}, false, false, "", fmt.Errorf("update Cloud Run relay %s: %w", p.ServiceID, patchErr)
	}
	return gcp.CloudRunService{}, false, false, "", fmt.Errorf("exceeded retry limit updating Cloud Run relay %s due to concurrent modifications", p.ServiceID)
}

func isServiceAccountPropagationError(err error, saEmail string) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "actas") {
		return false
	}
	mentionsSA := strings.Contains(lower, "service account") || (saEmail != "" && strings.Contains(lower, strings.ToLower(saEmail)))
	mentionsMissing := strings.Contains(lower, "does not exist") || strings.Contains(lower, "not found") || strings.Contains(lower, "invalid service account")
	return mentionsSA && mentionsMissing
}

func sleepRelayContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func buildMaskedServicePatch(desired gcp.CloudRunService, mask []string, etag string) gcp.CloudRunService {
	patch := gcp.CloudRunService{
		Etag:               etag,
		InvokerIAMDisabled: desired.InvokerIAMDisabled,
	}
	for _, field := range mask {
		switch field {
		case "labels":
			patch.Labels = desired.Labels
		case "ingress":
			patch.Ingress = desired.Ingress
		case "customAudiences":
			patch.CustomAudiences = desired.CustomAudiences
		case "traffic":
			patch.Traffic = desired.Traffic
		case "template":
			patch.Template = desired.Template
		}
	}
	return patch
}

// ReconcileVPCFirewalls discovers all active gcpg relay regions on vpc and
// reconciles the 4 VPC egress firewall rules across their unioned endpoints.
func ReconcileVPCFirewalls(
	ctx context.Context,
	client *gcp.Client,
	project, projNum, vpc, activeRegion string,
	cachedActiveRegionEndpoints *EndpointSet,
) (FirewallPlan, error) {
	activeRegions, err := discoverActiveRelayRegionsForVPCExcluding(ctx, client, project, vpc, activeRegion)
	if err != nil {
		return FirewallPlan{}, err
	}
	if activeRegion != "" && !slices.Contains(activeRegions, activeRegion) {
		activeRegions = append(activeRegions, activeRegion)
	}
	return ReconcileVPCFirewallsForRegions(ctx, client, project, projNum, vpc, activeRegions, activeRegion, cachedActiveRegionEndpoints)
}

// PlanVPCFirewallsForRegions unions DB endpoint /32 & /128 CIDRs across
// activeRegions on vpc and computes the desired dual-stack VPC egress firewall plan.
func PlanVPCFirewallsForRegions(
	ctx context.Context,
	client *gcp.Client,
	project, projNum, vpc string,
	activeRegions []string,
	cachedRegion string,
	cachedEndpoints *EndpointSet,
) (FirewallPlan, error) {
	regions := dedupSorted(activeRegions)

	// Hoist project-wide ListCloudSQLInstances once when querying uncached regions.
	var (
		preloadedSQL    []gcp.CloudSQLInstance
		hasPreloadedSQL bool
		preloadedSQLErr error
	)
	if countUncachedRegions(regions, cachedRegion, cachedEndpoints != nil) > 0 {
		preloadedSQL, preloadedSQLErr = client.ListCloudSQLInstances(ctx, project)
		hasPreloadedSQL = true
	}

	var v4, v6 []string
	for _, reg := range regions {
		if reg == cachedRegion && cachedEndpoints != nil {
			v4 = append(v4, cachedEndpoints.IPv4CIDRs...)
			v6 = append(v6, cachedEndpoints.IPv6CIDRs...)
			continue
		}
		ep, err := discoverVPCEndpointsWithSQLCache(ctx, client, project, projNum, vpc, reg, "", preloadedSQL, hasPreloadedSQL, preloadedSQLErr)
		if err != nil {
			return FirewallPlan{}, fmt.Errorf("discover VPC endpoints in region %s for firewall union: %w", reg, err)
		}
		v4 = append(v4, ep.IPv4CIDRs...)
		v6 = append(v6, ep.IPv6CIDRs...)
	}

	return PlanFirewalls(project, vpc, v4, v6), nil
}

// ReconcileVPCFirewallsForRegions unions DB endpoint /32 & /128 CIDRs across
// activeRegions on vpc and reconciles the 4 VPC egress firewall rules
// (deleting/omitting any ALLOW rule whose IP family has 0 endpoints).
func ReconcileVPCFirewallsForRegions(
	ctx context.Context,
	client *gcp.Client,
	project, projNum, vpc string,
	activeRegions []string,
	cachedRegion string,
	cachedEndpoints *EndpointSet,
) (FirewallPlan, error) {
	plan, err := PlanVPCFirewallsForRegions(ctx, client, project, projNum, vpc, activeRegions, cachedRegion, cachedEndpoints)
	if err != nil {
		return FirewallPlan{}, err
	}
	if err := ApplyVPCFirewallPlan(ctx, client, project, projNum, vpc, plan); err != nil {
		return FirewallPlan{}, err
	}
	return plan, nil
}

func countUncachedRegions(regions []string, cachedRegion string, hasCache bool) int {
	n := 0
	for _, reg := range regions {
		if hasCache && reg == cachedRegion {
			continue
		}
		n++
	}
	return n
}

// ApplyVPCFirewallPlan applies plan to GCP Compute Engine firewalls fail-closed
// (reconciling DENY-ALL rules before ALLOW rules).
func ApplyVPCFirewallPlan(ctx context.Context, client *gcp.Client, project, projNum, vpc string, plan FirewallPlan) error {
	// Reconcile DENY-ALL rules before ALLOW rules so the VPC tag is always fail-closed.
	if err := reconcileRequiredRule(ctx, client, project, projNum, vpc, plan.DenyIPv4); err != nil {
		return err
	}
	if err := reconcileRequiredRule(ctx, client, project, projNum, vpc, plan.DenyIPv6); err != nil {
		return err
	}
	if err := reconcileOptionalAllowRule(ctx, client, project, projNum, vpc, AllowIPv4FirewallName(vpc), plan.AllowIPv4); err != nil {
		return err
	}
	if err := reconcileOptionalAllowRule(ctx, client, project, projNum, vpc, AllowIPv6FirewallName(vpc), plan.AllowIPv6); err != nil {
		return err
	}
	return nil
}

// FirewallPlanDrifted inspects live VPC firewalls against plan without mutating
// them. It returns an error if any existing managed firewall fails immutable-field
// or cross-VPC ownership validation.
func FirewallPlanDrifted(ctx context.Context, client *gcp.Client, project, projNum, vpc string, plan FirewallPlan) (bool, error) {
	drifted := false
	for _, desired := range []gcp.Firewall{plan.DenyIPv4, plan.DenyIPv6} {
		d, err := requiredFirewallDrifted(ctx, client, project, projNum, vpc, desired)
		if err != nil {
			return false, err
		}
		drifted = drifted || d
	}
	for _, opt := range []struct {
		name    string
		desired *gcp.Firewall
	}{
		{name: AllowIPv4FirewallName(vpc), desired: plan.AllowIPv4},
		{name: AllowIPv6FirewallName(vpc), desired: plan.AllowIPv6},
	} {
		d, err := optionalAllowFirewallDrifted(ctx, client, project, projNum, vpc, opt.name, opt.desired)
		if err != nil {
			return false, err
		}
		drifted = drifted || d
	}
	return drifted, nil
}

func requiredFirewallDrifted(ctx context.Context, client *gcp.Client, project, projNum, vpc string, desired gcp.Firewall) (bool, error) {
	existing, err := client.GetFirewall(ctx, project, desired.Name)
	if err != nil {
		if gcp.IsNotFound(err) {
			return true, nil
		}
		return false, fmt.Errorf("get firewall %s: %w", desired.Name, err)
	}
	if err := validateFirewallImmutableFields(existing, desired, project, projNum, vpc); err != nil {
		return false, err
	}
	return !FirewallMatches(existing, desired, project, projNum, vpc), nil
}

func optionalAllowFirewallDrifted(ctx context.Context, client *gcp.Client, project, projNum, vpc, name string, desired *gcp.Firewall) (bool, error) {
	if desired == nil || len(desired.DestinationRanges) == 0 {
		existing, err := client.GetFirewall(ctx, project, name)
		if err != nil {
			if gcp.IsNotFound(err) {
				return false, nil
			}
			return false, fmt.Errorf("inspect empty-family allow firewall %s: %w", name, err)
		}
		if !FirewallNetworkMatches(existing.Network, project, projNum, vpc) {
			return false, fmt.Errorf("firewall %q is attached to network %q, not VPC %q (refusing to modify or delete cross-VPC rule)", name, existing.Network, vpc)
		}
		return true, nil
	}
	return requiredFirewallDrifted(ctx, client, project, projNum, vpc, *desired)
}

func reconcileOptionalAllowRule(ctx context.Context, client *gcp.Client, project, projNum, vpc, name string, desired *gcp.Firewall) error {
	if desired == nil || len(desired.DestinationRanges) == 0 {
		// Critical GCP firewall safety rule: never create/patch ALLOW with empty destinationRanges.
		existing, err := client.GetFirewall(ctx, project, name)
		if err != nil {
			if gcp.IsNotFound(err) {
				return nil
			}
			return fmt.Errorf("inspect empty-family allow firewall %s: %w", name, err)
		}
		if !FirewallNetworkMatches(existing.Network, project, projNum, vpc) {
			return fmt.Errorf("firewall %q is attached to network %q, not VPC %q (refusing to modify or delete cross-VPC rule)", name, existing.Network, vpc)
		}
		if err := client.DeleteFirewall(ctx, project, name); err != nil && !gcp.IsNotFound(err) {
			return fmt.Errorf("delete empty-family allow firewall %s: %w", name, err)
		}
		return nil
	}
	return reconcileRequiredRule(ctx, client, project, projNum, vpc, *desired)
}

func reconcileRequiredRule(ctx context.Context, client *gcp.Client, project, projNum, vpc string, desired gcp.Firewall) error {
	existing, err := client.GetFirewall(ctx, project, desired.Name)
	if err != nil {
		if !gcp.IsNotFound(err) {
			return fmt.Errorf("get firewall %s: %w", desired.Name, err)
		}
		createErr := client.CreateFirewall(ctx, project, desired)
		if createErr == nil {
			return nil
		}
		if !gcp.IsConflict(createErr) {
			return fmt.Errorf("create firewall %s: %w", desired.Name, createErr)
		}
		// Another concurrent reconcile created the rule between Get and Create; re-read and converge.
		existing, err = client.GetFirewall(ctx, project, desired.Name)
		if err != nil {
			return fmt.Errorf("get firewall %s after conflict: %w", desired.Name, err)
		}
	}
	if err := validateFirewallImmutableFields(existing, desired, project, projNum, vpc); err != nil {
		return err
	}
	if FirewallMatches(existing, desired, project, projNum, vpc) {
		return nil
	}
	if err := client.PatchFirewall(ctx, project, desired.Name, buildFirewallPatch(desired), len(existing.TargetServiceAccounts) > 0); err != nil {
		return fmt.Errorf("patch firewall %s: %w", desired.Name, err)
	}
	return nil
}

func validateFirewallImmutableFields(existing, desired gcp.Firewall, project, projNum, vpc string) error {
	if !FirewallNetworkMatches(existing.Network, project, projNum, vpc) {
		return fmt.Errorf(
			"existing firewall %q is attached to network %q, not VPC %q (Compute Engine firewall names are project-global and network is immutable; delete or rename the conflicting rule)",
			desired.Name, existing.Network, vpc,
		)
	}
	if existing.Direction != desired.Direction {
		return fmt.Errorf(
			"existing firewall %q has immutable direction %q (expected %q); delete the conflicting rule and re-run",
			desired.Name, existing.Direction, desired.Direction,
		)
	}
	if (len(desired.Allowed) > 0 && len(existing.Denied) > 0) || (len(desired.Denied) > 0 && len(existing.Allowed) > 0) {
		return fmt.Errorf(
			"existing firewall %q has conflicting immutable allow/deny action; delete the conflicting rule and re-run",
			desired.Name,
		)
	}
	return nil
}

func buildFirewallPatch(desired gcp.Firewall) gcp.Firewall {
	return gcp.Firewall{
		Priority:          desired.Priority,
		Description:       desired.Description,
		TargetTags:        desired.TargetTags,
		DestinationRanges: desired.DestinationRanges,
		Allowed:           desired.Allowed,
		Denied:            desired.Denied,
		Disabled:          desired.Disabled,
	}
}

func managedVPCFirewallNames(vpc string) []string {
	return []string{
		AllowIPv4FirewallName(vpc),
		AllowIPv6FirewallName(vpc),
		DenyIPv4FirewallName(vpc),
		DenyIPv6FirewallName(vpc),
	}
}

// ListManagedVPCFirewalls returns the names of any existing gcpg-managed
// egress firewall rules for vpc after verifying each belongs to (project, vpc).
func ListManagedVPCFirewalls(ctx context.Context, client *gcp.Client, project, projNum, vpc string) ([]string, error) {
	var existingNames []string
	for _, name := range managedVPCFirewallNames(vpc) {
		existing, err := client.GetFirewall(ctx, project, name)
		if err != nil {
			if gcp.IsNotFound(err) {
				continue
			}
			return nil, fmt.Errorf("inspect firewall %s: %w", name, err)
		}
		if !FirewallNetworkMatches(existing.Network, project, projNum, vpc) {
			return nil, fmt.Errorf("firewall %q is attached to network %q, not VPC %q (refusing to modify or delete cross-VPC rule)", name, existing.Network, vpc)
		}
		existingNames = append(existingNames, name)
	}
	return existingNames, nil
}

// DeleteVPCFirewalls validates ownership of all 4 gcpg-managed VPC egress
// firewall rules up front, then deletes ALLOW rules before DENY rules so
// partial failures stay fail-closed.
func DeleteVPCFirewalls(ctx context.Context, client *gcp.Client, project, projNum, vpc string) error {
	verifiedNames, err := ListManagedVPCFirewalls(ctx, client, project, projNum, vpc)
	if err != nil {
		return err
	}
	for _, name := range verifiedNames {
		if err := client.DeleteFirewall(ctx, project, name); err != nil && !gcp.IsNotFound(err) {
			return fmt.Errorf("delete firewall %s: %w", name, err)
		}
	}
	return nil
}

func forEachCloudRunRegion[T any](
	ctx context.Context,
	client *gcp.Client,
	project string,
	skipRegion string,
	fn func(ctx context.Context, region string) (T, error),
) ([]T, error) {
	locations, err := client.ListCloudRunLocations(ctx, project)
	if err != nil {
		return nil, fmt.Errorf("list Cloud Run regions in %s: %w", project, err)
	}
	scanCtx, cancelScan := context.WithCancel(ctx)
	defer cancelScan()

	type item struct {
		val T
	}
	results := make([]item, len(locations))
	sem := make(chan struct{}, regionFanoutConcurrency)
	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)

	for i, region := range locations {
		if skipRegion != "" && region == skipRegion {
			continue
		}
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
			val, fnErr := fn(scanCtx, region)
			if gcp.IsLocationPolicyViolated(fnErr) {
				return
			}
			if fnErr != nil {
				errOnce.Do(func() {
					firstErr = fnErr
					cancelScan()
				})
				return
			}
			results[i] = item{val: val}
		})
	}
	wg.Wait()

	if firstErr != nil {
		return nil, firstErr
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out := make([]T, 0, len(results))
	for _, r := range results {
		out = append(out, r.val)
	}
	return out, nil
}

// DiscoverActiveRelayRegionsForVPC returns all Cloud Run regions in project
// that currently host a gcpg-managed relay service for vpc using bounded
// concurrency across Cloud Run regions.
func DiscoverActiveRelayRegionsForVPC(ctx context.Context, client *gcp.Client, project, vpc string) ([]string, error) {
	return discoverActiveRelayRegionsForVPCExcluding(ctx, client, project, vpc, "")
}

func discoverActiveRelayRegionsForVPCExcluding(ctx context.Context, client *gcp.Client, project, vpc, skipRegion string) ([]string, error) {
	wantSvc := ServiceName(vpc)
	matched, err := forEachCloudRunRegion(ctx, client, project, skipRegion, func(scanCtx context.Context, region string) (string, error) {
		svc, getErr := client.GetCloudRunService(scanCtx, project, region, wantSvc)
		if getErr != nil {
			if gcp.IsNotFound(getErr) {
				return "", nil
			}
			return "", fmt.Errorf("check relay %s in %s: %w", wantSvc, region, getErr)
		}
		if IsManagedRelayService(svc) {
			return region, nil
		}
		return "", nil
	})
	if err != nil {
		return nil, err
	}
	var regions []string
	for _, reg := range matched {
		if reg != "" {
			regions = append(regions, reg)
		}
	}
	slices.Sort(regions)
	return regions, nil
}

// ListManagedRelaysInProject scans all Cloud Run regions in project with
// bounded concurrency and returns all managed-by=gcpg relays.
func ListManagedRelaysInProject(ctx context.Context, client *gcp.Client, project string) ([]gcp.CloudRunService, error) {
	perRegion, err := forEachCloudRunRegion(ctx, client, project, "", func(scanCtx context.Context, region string) ([]gcp.CloudRunService, error) {
		return ListManagedRelaysInRegion(scanCtx, client, project, region)
	})
	if err != nil {
		return nil, err
	}
	var all []gcp.CloudRunService
	for _, svcs := range perRegion {
		all = append(all, svcs...)
	}
	return all, nil
}

// ListManagedRelaysInRegion lists all managed-by=gcpg Cloud Run relay services
// in (project, region).
func ListManagedRelaysInRegion(ctx context.Context, client *gcp.Client, project, region string) ([]gcp.CloudRunService, error) {
	services, err := client.ListCloudRunServices(ctx, project, region)
	if err != nil {
		return nil, err
	}
	var out []gcp.CloudRunService
	for _, svc := range services {
		short := ExtractServiceShortName(svc.Name)
		if strings.HasPrefix(short, ServiceNamePrefix) && IsManagedRelayService(svc) {
			out = append(out, svc)
		}
	}
	return out, nil
}
