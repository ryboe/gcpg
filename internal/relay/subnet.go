package relay

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/ryboe/gcpg/internal/gcp"
)

const (
	MaxEligibleIPv4PrefixBits = 26
)

// SelectSubnet chooses an eligible Direct VPC Egress subnetwork in (project, VPC, region).
// Unconditionally rejects IPV6_ONLY, IPv4 subnets smaller than /26, and
// ipv6AccessType == EXTERNAL (both auto-selected and explicit --subnet).
func SelectSubnet(subnets []gcp.Subnetwork, project, projectNumber, vpc, explicitName string, requiresInternalIPv6 bool) (gcp.Subnetwork, error) {
	vpcSubnets := filterVPCSubnets(subnets, project, projectNumber, vpc)
	if explicitName != "" {
		return selectExplicitSubnet(vpcSubnets, vpc, explicitName, requiresInternalIPv6)
	}
	return autoSelectSubnet(vpcSubnets, vpc, requiresInternalIPv6)
}

// ValidateSubnetEligibility checks whether a single subnet meets all Direct VPC
// Egress requirements and returns a descriptive reason if ineligible.
func ValidateSubnetEligibility(sn gcp.Subnetwork, requiresInternalIPv6 bool) error {
	if !isEligibleSubnetPurpose(sn.Purpose) {
		return fmt.Errorf("subnet %q has purpose %q (Direct VPC Egress requires a regular PRIVATE/PRIVATE_RFC_1918 subnet)", sn.Name, sn.Purpose)
	}
	if strings.EqualFold(sn.StackType, "IPV6_ONLY") {
		return fmt.Errorf("subnet %q has stackType IPV6_ONLY (Direct VPC Egress requires an IPv4 /26+ range)", sn.Name)
	}
	if strings.EqualFold(sn.IPv6AccessType, "EXTERNAL") {
		return fmt.Errorf("subnet %q has ipv6AccessType EXTERNAL (external IPv6 is disallowed for Direct VPC Egress)", sn.Name)
	}
	prefix, err := netip.ParsePrefix(sn.IPCidrRange)
	if err != nil || !prefix.Addr().Is4() {
		return fmt.Errorf("subnet %q has invalid IPv4 CIDR %q", sn.Name, sn.IPCidrRange)
	}
	if prefix.Bits() > MaxEligibleIPv4PrefixBits {
		return fmt.Errorf("subnet %q CIDR %s is smaller than /26 (Direct VPC Egress requires /26 or larger for 2x/4x IP allocation)", sn.Name, sn.IPCidrRange)
	}
	if requiresInternalIPv6 {
		if !strings.EqualFold(sn.StackType, "IPV4_IPV6") || !strings.EqualFold(sn.IPv6AccessType, "INTERNAL") {
			return fmt.Errorf("subnet %q has stackType=%q ipv6AccessType=%q (internal IPv6 PSC requires IPV4_IPV6 with INTERNAL IPv6)",
				sn.Name, sn.StackType, sn.IPv6AccessType)
		}
	}
	return nil
}

func isEligibleSubnetPurpose(purpose string) bool {
	switch strings.ToUpper(strings.TrimSpace(purpose)) {
	case "", "PRIVATE", "PRIVATE_RFC_1918":
		return true
	default:
		return false
	}
}

func filterVPCSubnets(subnets []gcp.Subnetwork, project, projectNumber, vpc string) []gcp.Subnetwork {
	var matched []gcp.Subnetwork
	for _, sn := range subnets {
		snVPC, err := ParseVPCFromSelfLink(sn.Network, project, projectNumber)
		if err != nil || snVPC != vpc {
			continue
		}
		matched = append(matched, sn)
	}
	slices.SortFunc(matched, func(a, b gcp.Subnetwork) int {
		return strings.Compare(a.Name, b.Name)
	})
	return matched
}

func selectExplicitSubnet(vpcSubnets []gcp.Subnetwork, vpc, explicitName string, requiresInternalIPv6 bool) (gcp.Subnetwork, error) {
	for _, sn := range vpcSubnets {
		if sn.Name == explicitName {
			if err := ValidateSubnetEligibility(sn, requiresInternalIPv6); err != nil {
				return gcp.Subnetwork{}, err
			}
			return sn, nil
		}
	}
	return gcp.Subnetwork{}, fmt.Errorf("subnet %q was not found in VPC %q in this region", explicitName, vpc)
}

func autoSelectSubnet(vpcSubnets []gcp.Subnetwork, vpc string, requiresInternalIPv6 bool) (gcp.Subnetwork, error) {
	var eligible []gcp.Subnetwork
	var reasons []string
	for _, sn := range vpcSubnets {
		if err := ValidateSubnetEligibility(sn, requiresInternalIPv6); err != nil {
			reasons = append(reasons, err.Error())
			continue
		}
		eligible = append(eligible, sn)
	}
	switch len(eligible) {
	case 0:
		detail := ""
		if len(reasons) > 0 {
			detail = " (rejected: " + strings.Join(reasons, "; ") + ")"
		}
		return gcp.Subnetwork{}, fmt.Errorf(
			"no eligible Direct VPC Egress subnet found in VPC %q: require an IPv4 /26 or larger subnet (60+ usable IPs for 2x/4x rollout allocation) with ipv6AccessType != EXTERNAL%s",
			vpc, detail,
		)
	case 1:
		return eligible[0], nil
	default:
		names := make([]string, 0, len(eligible))
		for _, sn := range eligible {
			names = append(names, fmt.Sprintf("%s (%s, %s)", sn.Name, sn.IPCidrRange, sn.StackType))
		}
		return gcp.Subnetwork{}, fmt.Errorf(
			"multiple eligible Direct VPC Egress subnets found in VPC %q: %s — specify one with --subnet=<name>",
			vpc, strings.Join(names, ", "),
		)
	}
}
