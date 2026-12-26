package relay

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/ryboe/gcpg/internal/auth"
	"github.com/ryboe/gcpg/internal/gcp"
	"github.com/ryboe/gcpg/internal/shellquote"
)

const (
	RelayTimeout             = "3600s"
	RelayMaxConcurrency      = 50
	RelayMinInstances        = 0
	RelayMaxInstances        = 4
	RelayCPULimit            = "1000m"
	RelayMemoryLimit         = "256Mi"
	RelayIngress                 = "INGRESS_TRAFFIC_ALL"
	RelayVPCEgress               = "ALL_TRAFFIC"
	RelayTrafficAllocationLatest = "TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST"
	AllowedTargetsEnvVarName     = "GCPG_ALLOWED_TARGETS"
	FirewallAllowPriority        = 100
	FirewallDenyPriority         = 110

	EnforcementOrderAfterClassic  = "AFTER_CLASSIC_FIREWALL"
	EnforcementOrderBeforeClassic = "BEFORE_CLASSIC_FIREWALL"
)

// ServicePlanInput holds the inputs to the pure Cloud Run desired-state planner.
type ServicePlanInput struct {
	Project         string
	Region          string
	VPC             string
	SubnetName      string
	Image           string
	CallerAudience  string
	AllowedTargets  []string
	ExistingService *gcp.CloudRunService
}

// PlanService computes the desired Cloud Run v2 Service configuration.
func PlanService(in ServicePlanInput) gcp.CloudRunService {
	var existingAudiences []string
	if in.ExistingService != nil {
		existingAudiences = in.ExistingService.CustomAudiences
	}
	mergedAudiences := MergeCustomAudiences(existingAudiences, in.CallerAudience)
	sortedTargets := dedupSorted(in.AllowedTargets)

	return gcp.CloudRunService{
		Labels: map[string]string{
			ManagedByLabelKey: ManagedByLabelValue,
			VPCLabelKey:       VPCLabelValue(in.VPC),
		},
		Ingress:            RelayIngress,
		InvokerIAMDisabled: false,
		CustomAudiences:    mergedAudiences,
		Traffic: []gcp.CloudRunTrafficTarget{
			{
				Type:    RelayTrafficAllocationLatest,
				Percent: 100,
			},
		},
		Template: &gcp.CloudRunRevision{
			ServiceAccount:                ServiceAccountEmail(in.Project),
			Timeout:                       RelayTimeout,
			MaxInstanceRequestConcurrency: RelayMaxConcurrency,
			Scaling: &gcp.CloudRunScaling{
				MinInstanceCount: RelayMinInstances,
				MaxInstanceCount: RelayMaxInstances,
			},
			VPCAccess: &gcp.CloudRunVPCAccess{
				Egress: RelayVPCEgress,
				NetworkInterfaces: []gcp.CloudRunNetworkInterface{
					{
						Network:    fmt.Sprintf("projects/%s/global/networks/%s", in.Project, in.VPC),
						Subnetwork: fmt.Sprintf("projects/%s/regions/%s/subnetworks/%s", in.Project, in.Region, in.SubnetName),
						Tags:       []string{NetworkTag(in.VPC)},
					},
				},
			},
			Containers: []gcp.CloudRunContainer{
				{
					Image: in.Image,
					Env: []gcp.CloudRunEnvVar{
						{
							Name:  AllowedTargetsEnvVarName,
							Value: strings.Join(sortedTargets, ","),
						},
					},
					Resources: &gcp.CloudRunResources{
						Limits: map[string]string{
							"cpu":    RelayCPULimit,
							"memory": RelayMemoryLimit,
						},
						CPUIdle:         true,
						StartupCPUBoost: true,
					},
					StartupProbe: &gcp.CloudRunProbe{
						HTTPGet: &gcp.CloudRunHTTPGetAction{
							Path: "/healthz",
						},
					},
				},
			},
		},
	}
}

// MergeCustomAudiences unions and deduplicates existing Cloud Run customAudiences
// with desiredAudience while preserving deterministic sorted order.
func MergeCustomAudiences(existing []string, desiredAudience string) []string {
	all := make([]string, 0, len(existing)+1)
	for _, a := range existing {
		if trimmed := strings.TrimSpace(a); trimmed != "" {
			all = append(all, trimmed)
		}
	}
	if trimmed := strings.TrimSpace(desiredAudience); trimmed != "" {
		all = append(all, trimmed)
	}
	return dedupSorted(all)
}

// DiffServiceUpdateMask returns the minimal list of drifted Cloud Run v2
// top-level updateMask paths between existing and desired. An empty slice means
// the service is already converged and no PATCH is needed.
func DiffServiceUpdateMask(existing, desired gcp.CloudRunService, projectNumber string) []string {
	var mask []string
	if !maps.Equal(existing.Labels, desired.Labels) {
		mask = append(mask, "labels")
	}
	if existing.Ingress != desired.Ingress {
		mask = append(mask, "ingress")
	}
	if existing.InvokerIAMDisabled != desired.InvokerIAMDisabled {
		mask = append(mask, "invokerIamDisabled")
	}
	if !slices.Equal(dedupSorted(existing.CustomAudiences), dedupSorted(desired.CustomAudiences)) {
		mask = append(mask, "customAudiences")
	}
	if trafficDrifted(existing.Traffic, desired.Traffic) {
		mask = append(mask, "traffic")
	}
	if templateDrifted(existing.Template, desired.Template, projectNumber) {
		mask = append(mask, "template")
	}
	return mask
}

func trafficDrifted(existing, desired []gcp.CloudRunTrafficTarget) bool {
	return !slices.Equal(existing, desired)
}

// AuditServiceTraffic verifies that a Cloud Run relay routes 100% of live
// traffic exclusively to the latest ready revision with no pinned revisions,
// traffic splits, or tagged revision URLs. It returns an empty string when ok.
func AuditServiceTraffic(svc gcp.CloudRunService) string {
	if !isExclusiveLatestTraffic(svc.Traffic) {
		return "traffic is not routed 100% exclusively to the latest revision"
	}
	if len(svc.TrafficStatuses) > 0 && !isExclusiveLatestTrafficStatus(svc.TrafficStatuses) {
		return "live trafficStatuses are not serving 100% from the latest revision"
	}
	return ""
}

func isExclusiveLatestTraffic(targets []gcp.CloudRunTrafficTarget) bool {
	if len(targets) != 1 {
		return false
	}
	t := targets[0]
	return t.Type == RelayTrafficAllocationLatest && t.Percent == 100 && t.Revision == "" && t.Tag == ""
}

func isExclusiveLatestTrafficStatus(statuses []gcp.CloudRunTrafficTargetStatus) bool {
	if len(statuses) != 1 {
		return false
	}
	s := statuses[0]
	return s.Type == RelayTrafficAllocationLatest && s.Percent == 100 && s.Tag == ""
}

func templateDrifted(a, b *gcp.CloudRunRevision, projectNumber string) bool {
	if a == nil || b == nil {
		return a != b
	}
	if a.ServiceAccount != b.ServiceAccount ||
		a.Timeout != b.Timeout ||
		a.MaxInstanceRequestConcurrency != b.MaxInstanceRequestConcurrency {
		return true
	}
	if scalingDrifted(a.Scaling, b.Scaling) || vpcAccessDrifted(a.VPCAccess, b.VPCAccess, projectNumber) {
		return true
	}
	return containersDrifted(a.Containers, b.Containers)
}

func scalingDrifted(a, b *gcp.CloudRunScaling) bool {
	if a == nil || b == nil {
		return a != b
	}
	return a.MinInstanceCount != b.MinInstanceCount || a.MaxInstanceCount != b.MaxInstanceCount
}

func vpcAccessDrifted(existing, desired *gcp.CloudRunVPCAccess, projectNumber string) bool {
	if existing == nil || desired == nil {
		return existing != desired
	}
	if existing.Egress != desired.Egress || len(existing.NetworkInterfaces) != len(desired.NetworkInterfaces) {
		return true
	}
	for i := range existing.NetworkInterfaces {
		if networkInterfaceDrifted(existing.NetworkInterfaces[i], desired.NetworkInterfaces[i], projectNumber) {
			return true
		}
	}
	return false
}

func networkInterfaceDrifted(existing, desired gcp.CloudRunNetworkInterface, projectNumber string) bool {
	if !slices.Equal(dedupSorted(existing.Tags), dedupSorted(desired.Tags)) {
		return true
	}
	if !networkRefMatches(existing.Network, desired.Network, projectNumber) {
		return true
	}
	return !subnetworkRefMatches(existing.Subnetwork, desired.Subnetwork, projectNumber)
}

func networkRefMatches(existing, desired, projectNumber string) bool {
	got := strings.TrimSpace(existing)
	wantNorm := NormalizeComputeResourcePath(desired)
	if got == "" {
		return wantNorm == ""
	}
	if NormalizeComputeResourcePath(got) == wantNorm {
		return true
	}
	parts := strings.Split(wantNorm, "/")
	if len(parts) != 5 || parts[0] != "projects" || parts[2] != "global" || parts[3] != "networks" {
		return false
	}
	wantProject, wantVPC := parts[1], parts[4]
	if !strings.Contains(got, "/") {
		return got == wantVPC
	}
	parsedVPC, err := ParseVPCFromSelfLink(got, wantProject, projectNumber)
	return err == nil && parsedVPC == wantVPC
}

func subnetworkRefMatches(existing, desired, projectNumber string) bool {
	got := strings.TrimSpace(existing)
	wantNorm := NormalizeComputeResourcePath(desired)
	if got == "" {
		return wantNorm == ""
	}
	if NormalizeComputeResourcePath(got) == wantNorm {
		return true
	}
	parts := strings.Split(wantNorm, "/")
	if len(parts) != 6 || parts[0] != "projects" || parts[2] != "regions" || parts[4] != "subnetworks" {
		return false
	}
	wantProject, wantRegion, wantSub := parts[1], parts[3], parts[5]
	if !strings.Contains(got, "/") {
		return got == wantSub
	}
	parsedSub, err := ParseSubnetworkFromSelfLink(got, wantProject, projectNumber, wantRegion)
	return err == nil && parsedSub == wantSub
}

func containersDrifted(a, b []gcp.CloudRunContainer) bool {
	if len(a) != len(b) || len(a) == 0 {
		return true
	}
	ca, cb := a[0], b[0]
	if ca.Image != cb.Image {
		return true
	}
	if !slices.Equal(ca.Command, cb.Command) || !slices.Equal(ca.Args, cb.Args) {
		return true
	}
	if envVarsDrifted(ca.Env, cb.Env) {
		return true
	}
	if ca.Resources == nil || cb.Resources == nil {
		return ca.Resources != cb.Resources
	}
	if !maps.Equal(ca.Resources.Limits, cb.Resources.Limits) ||
		ca.Resources.CPUIdle != cb.Resources.CPUIdle ||
		ca.Resources.StartupCPUBoost != cb.Resources.StartupCPUBoost {
		return true
	}
	if ca.StartupProbe == nil || ca.StartupProbe.HTTPGet == nil ||
		cb.StartupProbe == nil || cb.StartupProbe.HTTPGet == nil {
		return true
	}
	return ca.StartupProbe.HTTPGet.Path != cb.StartupProbe.HTTPGet.Path
}

func envVarsDrifted(existing, desired []gcp.CloudRunEnvVar) bool {
	if len(existing) != len(desired) {
		return true
	}
	want := make(map[string]string, len(desired))
	for _, e := range desired {
		want[e.Name] = e.Value
	}
	seen := make(map[string]struct{}, len(existing))
	for _, e := range existing {
		if len(e.ValueSource) > 0 {
			return true
		}
		if _, dup := seen[e.Name]; dup {
			return true
		}
		wantVal, ok := want[e.Name]
		if !ok || e.Value != wantVal {
			return true
		}
		seen[e.Name] = struct{}{}
	}
	return len(seen) != len(want)
}

// GetAllowedTargetsFromService extracts the raw GCPG_ALLOWED_TARGETS env var
// value from a Cloud Run service.
func GetAllowedTargetsFromService(svc *gcp.CloudRunService) string {
	if svc == nil || svc.Template == nil {
		return ""
	}
	return containerAllowedTargets(svc.Template.Containers)
}

func containerAllowedTargets(containers []gcp.CloudRunContainer) string {
	if len(containers) == 0 {
		return ""
	}
	for _, env := range containers[0].Env {
		if env.Name == AllowedTargetsEnvVarName {
			return env.Value
		}
	}
	return ""
}

// ParseServiceAllowedTargets parses GCPG_ALLOWED_TARGETS from a Cloud Run service.
func ParseServiceAllowedTargets(svc *gcp.CloudRunService) []string {
	raw := strings.TrimSpace(GetAllowedTargetsFromService(svc))
	if raw == "" {
		return nil
	}
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return dedupSorted(out)
}

// FirewallPlan describes the exact desired egress firewall state for a VPC.
// Nil AllowIPv4 / AllowIPv6 means that rule MUST be absent/deleted (never
// created with empty destinationRanges).
type FirewallPlan struct {
	AllowIPv4 *gcp.Firewall
	DenyIPv4  gcp.Firewall
	AllowIPv6 *gcp.Firewall
	DenyIPv6  gcp.Firewall
}

// PlanFirewalls builds the desired dual-stack scoped egress firewall rules for vpc.
func PlanFirewalls(project, vpc string, ipv4CIDRs, ipv6CIDRs []string) FirewallPlan {
	networkURL := fmt.Sprintf("projects/%s/global/networks/%s", project, vpc)
	tag := NetworkTag(vpc)
	v4 := dedupSorted(ipv4CIDRs)
	v6 := dedupSorted(ipv6CIDRs)

	plan := FirewallPlan{
		DenyIPv4: buildDenyFirewall(DenyIPv4FirewallName(vpc), networkURL, tag, "IPv4", "0.0.0.0/0"),
		DenyIPv6: buildDenyFirewall(DenyIPv6FirewallName(vpc), networkURL, tag, "IPv6", "::/0"),
	}
	if len(v4) > 0 {
		fw := buildAllowFirewall(AllowIPv4FirewallName(vpc), networkURL, tag, "IPv4", v4)
		plan.AllowIPv4 = &fw
	}
	if len(v6) > 0 {
		fw := buildAllowFirewall(AllowIPv6FirewallName(vpc), networkURL, tag, "IPv6", v6)
		plan.AllowIPv6 = &fw
	}
	return plan
}

func buildDenyFirewall(name, networkURL, tag, family, cidr string) gcp.Firewall {
	return gcp.Firewall{
		Name:              name,
		Network:           networkURL,
		Direction:         "EGRESS",
		Priority:          FirewallDenyPriority,
		Description:       fmt.Sprintf("Managed by gcpg: deny all other %s egress from Cloud Run relay", family),
		TargetTags:        []string{tag},
		DestinationRanges: []string{cidr},
		Denied:            []gcp.FirewallRule{{IPProtocol: "all"}},
	}
}

func buildAllowFirewall(name, networkURL, tag, family string, cidrs []string) gcp.Firewall {
	return gcp.Firewall{
		Name:              name,
		Network:           networkURL,
		Direction:         "EGRESS",
		Priority:          FirewallAllowPriority,
		Description:       fmt.Sprintf("Managed by gcpg: allow Cloud Run relay egress to discovered %s Postgres endpoints", family),
		TargetTags:        []string{tag},
		DestinationRanges: cidrs,
		Allowed: []gcp.FirewallRule{
			{IPProtocol: "tcp", Ports: []string{"3307", "5433"}},
		},
	}
}

// FirewallNetworkMatches reports whether existingNetwork belongs to (project, vpc).
func FirewallNetworkMatches(existingNetwork, project, projectNumber, vpc string) bool {
	gotVPC, err := ParseVPCFromSelfLink(existingNetwork, project, projectNumber)
	return err == nil && gotVPC == vpc
}

// FirewallMatches checks whether an existing Compute firewall matches desired
// (including its immutable VPC network attachment and absence of targetServiceAccounts).
func FirewallMatches(existing, desired gcp.Firewall, project, projectNumber, vpc string) bool {
	if existing.Disabled ||
		!FirewallNetworkMatches(existing.Network, project, projectNumber, vpc) ||
		existing.Direction != desired.Direction ||
		existing.Priority != desired.Priority ||
		len(existing.TargetServiceAccounts) > 0 ||
		!slices.Equal(dedupSorted(existing.TargetTags), dedupSorted(desired.TargetTags)) ||
		!slices.Equal(canonicalDestinationRanges(existing.DestinationRanges), canonicalDestinationRanges(desired.DestinationRanges)) {
		return false
	}
	return equalFirewallRuleLists(existing.Allowed, desired.Allowed) &&
		equalFirewallRuleLists(existing.Denied, desired.Denied)
}

func canonicalDestinationRanges(ranges []string) []string {
	if len(ranges) == 0 {
		return nil
	}
	out := make([]string, 0, len(ranges))
	for _, raw := range ranges {
		trimmed := strings.TrimSpace(raw)
		if p, err := netip.ParsePrefix(trimmed); err == nil && p.IsValid() && !p.Addr().Is4In6() {
			out = append(out, p.Masked().String())
			continue
		}
		out = append(out, trimmed)
	}
	return dedupSorted(out)
}

func equalFirewallRuleLists(a, b []gcp.FirewallRule) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !strings.EqualFold(a[i].IPProtocol, b[i].IPProtocol) ||
			!slices.Equal(dedupSorted(a[i].Ports), dedupSorted(b[i].Ports)) {
			return false
		}
	}
	return true
}

// ShadowAuditOptions configures VPC and policy firewall shadowing checks.
type ShadowAuditOptions struct {
	Project          string
	VPC              string
	EnforcementOrder string // AFTER_CLASSIC_FIREWALL, BEFORE_CLASSIC_FIREWALL, or empty (fail-closed)
}

// FindShadowingRules inspects Compute getEffectiveFirewalls output (global and/or
// regional) for any VPC firewall or firewall policy EGRESS rule that could
// override gcpg's priority 100 ALLOW or priority 110 DENY-ALL relay egress rules.
func FindShadowingRules(eff gcp.EffectiveFirewallsResponse, opts ShadowAuditOptions) []string {
	tag := NetworkTag(opts.VPC)
	relaySA := ""
	if opts.Project != "" {
		relaySA = ServiceAccountEmail(opts.Project)
	}
	var shadows []string

	for _, fw := range eff.Firewalls {
		if vpcFirewallShadowsRelay(fw, opts.VPC, tag, relaySA) {
			shadows = append(shadows, formatVPCShadow(fw))
		}
	}
	for _, pol := range eff.FirewallPolicys {
		if !policyEvaluatesBeforeClassic(pol.Type, opts.EnforcementOrder) {
			continue
		}
		for _, r := range pol.Rules {
			if policyRuleShadowsRelay(r, relaySA) {
				shadows = append(shadows, formatPolicyShadow(pol, r))
			}
		}
	}
	return dedupSorted(shadows)
}

func isManagedFirewallName(name, vpc string) bool {
	return name == AllowIPv4FirewallName(vpc) ||
		name == DenyIPv4FirewallName(vpc) ||
		name == AllowIPv6FirewallName(vpc) ||
		name == DenyIPv6FirewallName(vpc)
}

func vpcFirewallShadowsRelay(fw gcp.Firewall, vpc, tag, relaySA string) bool {
	if fw.Disabled || fw.Direction != "EGRESS" || isManagedFirewallName(fw.Name, vpc) {
		return false
	}
	if len(fw.TargetTags) > 0 && !slices.Contains(fw.TargetTags, tag) {
		return false
	}
	if len(fw.TargetServiceAccounts) > 0 && !matchesRelayServiceAccount(fw.TargetServiceAccounts, relaySA) {
		return false
	}
	if fw.Priority < FirewallAllowPriority {
		return true
	}
	// Equal-priority (100) DENY overrides gcpg's priority-100 ALLOW on ties.
	if fw.Priority == FirewallAllowPriority && len(fw.Denied) > 0 {
		return true
	}
	// Any ALLOW at priority 100..109 evaluates before gcpg's priority-110 DENY-ALL.
	return fw.Priority < FirewallDenyPriority && len(fw.Allowed) > 0
}

func policyEvaluatesBeforeClassic(policyType, enforcementOrder string) bool {
	switch strings.ToUpper(strings.TrimSpace(policyType)) {
	case "NETWORK", "NETWORK_REGIONAL":
		// Network firewall policies only evaluate before classic VPC rules unless
		// the VPC explicitly enforces AFTER_CLASSIC_FIREWALL. Empty enforcementOrder
		// fails closed so missing metadata never hides a shadowing policy.
		return !strings.EqualFold(strings.TrimSpace(enforcementOrder), EnforcementOrderAfterClassic)
	default:
		// HIERARCHY, SYSTEM_GLOBAL, SYSTEM_REGIONAL, and unknown types evaluate
		// before classic VPC firewall rules regardless of enforcementOrder.
		return true
	}
}

func policyRuleShadowsRelay(r gcp.EffectiveFirewallPolicyRule, relaySA string) bool {
	if r.Disabled || r.Direction != "EGRESS" {
		return false
	}
	if strings.EqualFold(r.Action, "goto_next") {
		return false
	}
	if len(r.TargetSecureTags) > 0 && allSecureTagsIneffective(r.TargetSecureTags) {
		return false
	}
	if len(r.TargetServiceAccounts) > 0 && !matchesRelayServiceAccount(r.TargetServiceAccounts, relaySA) {
		return false
	}
	return true
}

func matchesRelayServiceAccount(targetSAs []string, relaySA string) bool {
	if relaySA == "" {
		return false
	}
	for _, sa := range targetSAs {
		if strings.EqualFold(strings.TrimSpace(sa), relaySA) {
			return true
		}
	}
	return false
}

func allSecureTagsIneffective(tags []gcp.FirewallPolicySecureTag) bool {
	for _, t := range tags {
		if !strings.EqualFold(t.State, "INEFFECTIVE") {
			return false
		}
	}
	return true
}

func formatVPCShadow(fw gcp.Firewall) string {
	action := "allow"
	if len(fw.Denied) > 0 {
		action = "deny"
	}
	return fmt.Sprintf("vpc firewall %q (priority %d, action %s)", shellquote.Sanitize(fw.Name), fw.Priority, action)
}

func formatPolicyShadow(pol gcp.EffectiveFirewallPolicyItem, r gcp.EffectiveFirewallPolicyRule) string {
	polName := pol.Name
	if polName == "" {
		polName = pol.ShortName
	}
	polType := pol.Type
	if polType == "" {
		polType = "POLICY"
	}
	return fmt.Sprintf("firewall policy %q (%s, priority %d, action %s)",
		shellquote.Sanitize(polName), shellquote.Sanitize(polType), r.Priority, shellquote.Sanitize(r.Action))
}

// AuditCustomAudiences splits a Cloud Run service's customAudiences into
// expected vs extra/unrecognized entries. For authorized_user callers, the
// caller's client_id is expected; for service_account callers (which have no
// client_id), Google's shared default ADC client_id is recognized as expected.
func AuditCustomAudiences(audiences []string, creds *auth.Credentials) (callerPresent bool, extra []string) {
	expected := auth.DefaultADCClientID
	if creds != nil && creds.IsAuthorizedUser() && creds.ClientID != "" {
		expected = creds.ClientID
	}
	for _, a := range audiences {
		if a == expected {
			callerPresent = true
			continue
		}
		extra = append(extra, a)
	}
	return callerPresent, dedupSorted(extra)
}
