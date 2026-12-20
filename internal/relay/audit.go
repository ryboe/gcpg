package relay

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/ryboe/gcpg/internal/gcp"
)

// FirewallRuleAudit describes the health of a single gcpg-managed VPC egress rule.
type FirewallRuleAudit struct {
	Name   string
	Status string // OK, ABSENT, MISSING, DISABLED, MISCONFIGURED, ERROR
	Detail string
	Issues []string
}

// FirewallAuditResult summarizes the complete egress firewall audit for a target.
type FirewallAuditResult struct {
	Rules          []FirewallRuleAudit
	Issues         []string
	ShadowingRules []string
	EffectiveErr   error
	RequiredCIDRs  []string
}

// HasRuleIssues reports whether any of the 4 gcpg-managed firewall rules had issues.
func (r FirewallAuditResult) HasRuleIssues() bool {
	for _, rule := range r.Rules {
		if len(rule.Issues) > 0 {
			return true
		}
	}
	return false
}

// AuditFirewalls fetches and strictly validates all 4 gcpg-managed VPC egress
// firewall rules plus effective VPC/policy shadowing rules.
func AuditFirewalls(ctx context.Context, client *gcp.Client, dt DiscoveredTarget) FirewallAuditResult {
	var res FirewallAuditResult

	reqCIDRs, cidrErr := dt.RequiredHostCIDRs()
	if cidrErr != nil {
		res.Issues = append(res.Issues, cidrErr.Error())
	} else {
		res.RequiredCIDRs = reqCIDRs
	}
	reqV4, reqV6 := splitCIDRsByFamily(reqCIDRs)

	plan := PlanFirewalls(dt.Target.Project, dt.VPC, nil, nil)
	res.Rules = []FirewallRuleAudit{
		auditAllowFirewallRule(ctx, client, dt.Target.Project, dt.ProjectNumber, dt.VPC, false, reqV4),
		auditDenyFirewallRule(ctx, client, dt.Target.Project, dt.ProjectNumber, dt.VPC, plan.DenyIPv4, "IPv4"),
		auditAllowFirewallRule(ctx, client, dt.Target.Project, dt.ProjectNumber, dt.VPC, true, reqV6),
		auditDenyFirewallRule(ctx, client, dt.Target.Project, dt.ProjectNumber, dt.VPC, plan.DenyIPv6, "IPv6"),
	}
	for _, r := range res.Rules {
		res.Issues = append(res.Issues, r.Issues...)
	}

	eff, effErr := client.GetEffectiveFirewalls(ctx, dt.Target.Project, dt.VPC)
	if effErr != nil {
		res.EffectiveErr = effErr
		res.Issues = append(res.Issues, fmt.Sprintf("check effective VPC firewalls on %s: %v", dt.VPC, effErr))
		return res
	}
	if shadows := FindShadowingRules(eff, dt.VPC); len(shadows) > 0 {
		res.ShadowingRules = shadows
		res.Issues = append(res.Issues, "higher-priority egress firewall shadows relay rules: "+strings.Join(shadows, ", "))
	}
	return res
}

func splitCIDRsByFamily(cidrs []string) (v4, v6 []string) {
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			continue
		}
		if p.Addr().Is4() {
			v4 = append(v4, p.String())
		} else {
			v6 = append(v6, p.String())
		}
	}
	return v4, v6
}

func auditDenyFirewallRule(ctx context.Context, client *gcp.Client, project, projNum, vpc string, desired gcp.Firewall, family string) FirewallRuleAudit {
	desc := family + " deny-all egress firewall"
	return auditFirewallRule(ctx, client, project, desired.Name, desc, false, "", func(fw gcp.Firewall) []string {
		return ValidateDenyFirewall(fw, desired, project, projNum, vpc)
	})
}

func auditAllowFirewallRule(ctx context.Context, client *gcp.Client, project, projNum, vpc string, ipv6 bool, requiredCIDRs []string) FirewallRuleAudit {
	name := AllowIPv4FirewallName(vpc)
	family := "IPv4"
	if ipv6 {
		name = AllowIPv6FirewallName(vpc)
		family = "IPv6"
	}
	desc := family + " allow egress firewall"
	missingSuffix := ""
	if len(requiredCIDRs) > 0 {
		missingSuffix = " covering " + strings.Join(requiredCIDRs, ",")
	}
	return auditFirewallRule(ctx, client, project, name, desc, len(requiredCIDRs) == 0, missingSuffix, func(fw gcp.Firewall) []string {
		return ValidateAllowFirewall(fw, project, projNum, vpc, ipv6, requiredCIDRs)
	})
}

func auditFirewallRule(
	ctx context.Context,
	client *gcp.Client,
	project, name, desc string,
	allowAbsent bool,
	missingSuffix string,
	validate func(gcp.Firewall) []string,
) FirewallRuleAudit {
	fw, err := client.GetFirewall(ctx, project, name)
	if err != nil {
		if gcp.IsNotFound(err) {
			if allowAbsent {
				return FirewallRuleAudit{Name: name, Status: "ABSENT", Detail: "not present"}
			}
			return FirewallRuleAudit{
				Name:   name,
				Status: "MISSING",
				Detail: "not present",
				Issues: []string{fmt.Sprintf("missing %s %s%s", desc, name, missingSuffix)},
			}
		}
		return FirewallRuleAudit{
			Name:   name,
			Status: "ERROR",
			Detail: err.Error(),
			Issues: []string{fmt.Sprintf("read %s %s: %v", desc, name, err)},
		}
	}

	if problems := validate(fw); len(problems) > 0 {
		status := "MISCONFIGURED"
		if fw.Disabled {
			status = "DISABLED"
		}
		summary := strings.Join(problems, "; ")
		return FirewallRuleAudit{
			Name:   name,
			Status: status,
			Detail: summary,
			Issues: []string{fmt.Sprintf("%s %s misconfigured: %s", desc, name, summary)},
		}
	}
	return FirewallRuleAudit{
		Name:   name,
		Status: "OK",
		Detail: fmt.Sprintf("prio=%d dest=%s", fw.Priority, strings.Join(fw.DestinationRanges, ",")),
	}
}

func validateCommonFirewallFields(existing gcp.Firewall, project, projNum, vpc, wantDirection string, wantPriority int, wantTags []string) []string {
	var problems []string
	if !FirewallNetworkMatches(existing.Network, project, projNum, vpc) {
		problems = append(problems, fmt.Sprintf("network is %q (expected VPC %q in project %q)", existing.Network, vpc, project))
	}
	if existing.Disabled {
		problems = append(problems, "rule is disabled")
	}
	if existing.Direction != wantDirection {
		problems = append(problems, fmt.Sprintf("direction is %q (expected %q)", existing.Direction, wantDirection))
	}
	if existing.Priority != wantPriority {
		problems = append(problems, fmt.Sprintf("priority is %d (expected %d)", existing.Priority, wantPriority))
	}
	if !slices.Equal(dedupSorted(existing.TargetTags), dedupSorted(wantTags)) {
		problems = append(problems, fmt.Sprintf("targetTags %v (expected %v)", existing.TargetTags, wantTags))
	}
	return problems
}

// ValidateDenyFirewall checks that an existing gcpg deny-all egress firewall
// matches desired VPC network, direction, priority, target tags, destination CIDR, and rules.
func ValidateDenyFirewall(existing, desired gcp.Firewall, project, projNum, vpc string) []string {
	problems := validateCommonFirewallFields(existing, project, projNum, vpc, desired.Direction, desired.Priority, desired.TargetTags)
	if !slices.Equal(dedupSorted(existing.DestinationRanges), dedupSorted(desired.DestinationRanges)) {
		problems = append(problems, fmt.Sprintf("destinationRanges %v (expected %v)", existing.DestinationRanges, desired.DestinationRanges))
	}
	if len(existing.Allowed) > 0 || !equalFirewallRuleLists(existing.Denied, desired.Denied) {
		problems = append(problems, "denied rules do not match deny all")
	}
	return problems
}

// ValidateAllowFirewall strictly audits an existing gcpg allow egress firewall:
// attached to vpc, enabled, EGRESS, priority 100, exact relay target tag,
// tcp:3307/5433 only, non-empty destinationRanges containing exclusively /32
// (IPv4) or /128 (IPv6) host prefixes, and covering every required target host CIDR.
func ValidateAllowFirewall(existing gcp.Firewall, project, projNum, vpc string, ipv6 bool, requiredHostCIDRs []string) []string {
	problems := validateCommonFirewallFields(existing, project, projNum, vpc, "EGRESS", FirewallAllowPriority, []string{NetworkTag(vpc)})
	wantAllowed := []gcp.FirewallRule{{IPProtocol: "tcp", Ports: []string{"3307", "5433"}}}
	if len(existing.Denied) > 0 || !equalFirewallRuleLists(existing.Allowed, wantAllowed) {
		problems = append(problems, "allowed rules must be tcp:3307,5433 only")
	}

	if len(existing.DestinationRanges) == 0 {
		defaultRange := "0.0.0.0/0"
		if ipv6 {
			defaultRange = "::/0"
		}
		return append(problems, fmt.Sprintf("empty destinationRanges (GCP defaults to %s)", defaultRange))
	}

	parsedHosts, rangeProblems := validateHostScopedDestinationRanges(existing.DestinationRanges, ipv6)
	problems = append(problems, rangeProblems...)
	for _, req := range requiredHostCIDRs {
		wantPrefix, err := netip.ParsePrefix(req)
		if err != nil {
			continue
		}
		if _, ok := parsedHosts[wantPrefix]; !ok {
			problems = append(problems, fmt.Sprintf("does not cover %s", req))
		}
	}
	return problems
}

func validateHostScopedDestinationRanges(ranges []string, ipv6 bool) (map[netip.Prefix]struct{}, []string) {
	wantBits := 32
	familyName := "IPv4 /32"
	if ipv6 {
		wantBits = 128
		familyName = "IPv6 /128"
	}

	hosts := make(map[netip.Prefix]struct{}, len(ranges))
	var problems []string
	for _, raw := range ranges {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			problems = append(problems, fmt.Sprintf("invalid destination CIDR %q", raw))
			continue
		}
		wrongFamily := (ipv6 && !p.Addr().Is6()) || (!ipv6 && !p.Addr().Is4())
		if wrongFamily || p.Bits() != wantBits {
			problems = append(problems, fmt.Sprintf("overly broad or wrong-family destination CIDR %q (expected %s host scope)", raw, familyName))
			continue
		}
		hosts[p.Masked()] = struct{}{}
	}
	return hosts, problems
}
