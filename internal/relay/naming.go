package relay

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	MaxCloudRunNameLen = 49
	MaxComputeNameLen  = 63

	ServiceNamePrefix     = "gcpg-relay-"
	AllowIPv4RulePrefix   = "gcpg-allow-db-egress-v4-"
	DenyIPv4RulePrefix    = "gcpg-deny-all-egress-v4-"
	AllowIPv6RulePrefix   = "gcpg-allow-db-egress-v6-"
	DenyIPv6RulePrefix    = "gcpg-deny-all-egress-v6-"
	ManagedByLabelKey     = "managed-by"
	ManagedByLabelValue   = "gcpg"
	VPCLabelKey           = "gcpg-vpc"
	RelayServiceAccountID = "gcpg-relay"
)

// ServiceName returns the deterministic Cloud Run v2 service name (<= 49 chars).
func ServiceName(rawVPC string) string {
	return boundedName(ServiceNamePrefix, rawVPC, MaxCloudRunNameLen)
}

// NetworkTag returns the deterministic Compute network tag (<= 63 chars).
func NetworkTag(rawVPC string) string {
	return boundedName(ServiceNamePrefix, rawVPC, MaxComputeNameLen)
}

// AllowIPv4FirewallName returns the IPv4 egress ALLOW firewall name (<= 63 chars).
func AllowIPv4FirewallName(rawVPC string) string {
	return boundedName(AllowIPv4RulePrefix, rawVPC, MaxComputeNameLen)
}

// DenyIPv4FirewallName returns the IPv4 egress DENY firewall name (<= 63 chars).
func DenyIPv4FirewallName(rawVPC string) string {
	return boundedName(DenyIPv4RulePrefix, rawVPC, MaxComputeNameLen)
}

// AllowIPv6FirewallName returns the IPv6 egress ALLOW firewall name (<= 63 chars).
func AllowIPv6FirewallName(rawVPC string) string {
	return boundedName(AllowIPv6RulePrefix, rawVPC, MaxComputeNameLen)
}

// DenyIPv6FirewallName returns the IPv6 egress DENY firewall name (<= 63 chars).
func DenyIPv6FirewallName(rawVPC string) string {
	return boundedName(DenyIPv6RulePrefix, rawVPC, MaxComputeNameLen)
}

// VPCLabelValue returns a sanitized Cloud Run label value for rawVPC (<= 63 chars).
func VPCLabelValue(rawVPC string) string {
	return boundedName("", rawVPC, MaxComputeNameLen)
}

// ServiceAccountEmail returns the dedicated zero-role runtime SA email for project.
func ServiceAccountEmail(project string) string {
	return fmt.Sprintf("%s@%s.iam.gserviceaccount.com", RelayServiceAccountID, project)
}

func boundedName(prefix, rawVPC string, maxLen int) string {
	san := sanitizeVPCName(rawVPC)
	if san == "" {
		san = "vpc"
	}
	candidate := prefix + san
	if san == rawVPC && len(candidate) <= maxLen {
		return candidate
	}
	suffix := "-" + shortHashHex(rawVPC)
	avail := maxLen - len(prefix) - len(suffix)
	if avail <= 0 {
		base := strings.TrimRight(prefix, "-")
		if base == "" {
			return "v" + suffix
		}
		return base + suffix
	}
	trunc := san
	if len(trunc) > avail {
		trunc = trunc[:avail]
	}
	trunc = strings.TrimRight(trunc, "-")
	if trunc == "" {
		base := strings.TrimRight(prefix, "-")
		if base == "" {
			return "v" + suffix
		}
		return base + suffix
	}
	return prefix + trunc + suffix
}

func sanitizeVPCName(raw string) string {
	lower := strings.ToLower(raw)
	var b strings.Builder
	b.Grow(len(lower))
	lastDash := false
	for i := range len(lower) {
		c := lower[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func shortHashHex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:4])
}

// NormalizeComputeResourcePath strips leading compute API URL prefixes so
// relative and full Compute self-links compare cleanly.
func NormalizeComputeResourcePath(link string) string {
	s := strings.TrimSpace(link)
	for _, prefix := range []string{
		"https://www.googleapis.com/compute/v1/",
		"https://compute.googleapis.com/compute/v1/",
		"https://www.googleapis.com/compute/beta/",
		"https://compute.googleapis.com/compute/beta/",
	} {
		s = strings.TrimPrefix(s, prefix)
	}
	return strings.TrimLeft(s, "/")
}

// ParseVPCFromSelfLink extracts vpcName from a VPC network self-link such as
// "projects/<id-or-number>/global/networks/<vpc>" and verifies it belongs to
// expectedProjectID or expectedProjectNumber (rejecting Shared VPCs cleanly).
func ParseVPCFromSelfLink(selfLink, expectedProjectID, expectedProjectNumber string) (string, error) {
	norm := NormalizeComputeResourcePath(selfLink)
	parts := strings.Split(norm, "/")
	if len(parts) != 5 || parts[0] != "projects" || parts[2] != "global" || parts[3] != "networks" || parts[4] == "" {
		return "", fmt.Errorf("unexpected VPC network self-link format %q", selfLink)
	}
	linkProj := parts[1]
	vpcName := parts[4]
	if linkProj == expectedProjectID || (expectedProjectNumber != "" && linkProj == expectedProjectNumber) {
		return vpcName, nil
	}
	if expectedProjectNumber == "" && isAllDigits(linkProj) {
		return "", fmt.Errorf(
			"VPC %q references numeric project %q, which could not be verified against project %q because project number lookup failed (grant roles/browser or enable cloudresourcemanager.googleapis.com; Shared VPC is also unsupported)",
			vpcName, linkProj, expectedProjectID,
		)
	}
	return "", fmt.Errorf("database VPC %q belongs to project %q, not %q (Shared VPC is not supported)", vpcName, linkProj, expectedProjectID)
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ParseSubnetworkFromSelfLink extracts the subnetwork name from a full or
// relative Compute subnetwork self-link ("projects/<id-or-number>/regions/<r>/subnetworks/<name>")
// and verifies both project and region ownership.
func ParseSubnetworkFromSelfLink(selfLink, expectedProjectID, expectedProjectNumber, expectedRegion string) (string, error) {
	norm := NormalizeComputeResourcePath(selfLink)
	parts := strings.Split(norm, "/")
	if len(parts) != 6 || parts[0] != "projects" || parts[2] != "regions" || parts[4] != "subnetworks" || parts[5] == "" {
		return "", fmt.Errorf("unexpected subnetwork self-link format %q", selfLink)
	}
	linkProj, linkRegion, subName := parts[1], parts[3], parts[5]
	if linkProj != expectedProjectID && (expectedProjectNumber == "" || linkProj != expectedProjectNumber) {
		if expectedProjectNumber == "" && isAllDigits(linkProj) {
			return "", fmt.Errorf(
				"subnetwork %q references numeric project %q, which could not be verified against project %q because project number lookup failed",
				subName, linkProj, expectedProjectID,
			)
		}
		return "", fmt.Errorf("subnetwork %q belongs to project %q, not %q", subName, linkProj, expectedProjectID)
	}
	if expectedRegion != "" && linkRegion != expectedRegion {
		return "", fmt.Errorf("subnetwork %q is in region %q, not %q", subName, linkRegion, expectedRegion)
	}
	return subName, nil
}

// ExtractSubnetworkName extracts the subnet name from a Compute subnetwork self-link.
func ExtractSubnetworkName(selfLink string) string {
	norm := NormalizeComputeResourcePath(selfLink)
	parts := strings.Split(norm, "/")
	for i := 0; i+1 < len(parts); i++ {
		if parts[i] == "subnetworks" {
			return parts[i+1]
		}
	}
	return norm
}

// ExtractServiceShortName extracts the final path segment (short ID) from a
// GCP resource name such as "projects/<p>/locations/<r>/services/<id>".
func ExtractServiceShortName(fullName string) string {
	if idx := strings.LastIndexByte(fullName, '/'); idx >= 0 {
		return fullName[idx+1:]
	}
	return fullName
}

// ExtractServiceRegion extracts the region from a Cloud Run v2 service name.
func ExtractServiceRegion(fullName string) string {
	parts := strings.Split(fullName, "/")
	for i := 0; i+1 < len(parts); i++ {
		if parts[i] == "locations" {
			return parts[i+1]
		}
	}
	return ""
}
