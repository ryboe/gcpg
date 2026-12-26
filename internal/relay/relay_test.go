package relay

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pgregory.net/rapid"

	"github.com/ryboe/gcpg/internal/auth"
	"github.com/ryboe/gcpg/internal/gcp"
	"github.com/ryboe/gcpg/internal/uri"
)

func TestEmbeddedDefaultImagePlaceholderRejectedOnResolve(t *testing.T) {
	t.Parallel()

	if !IsOfficialImageRepo(DefaultPinnedImage, OfficialImageRepo) {
		t.Fatalf("embedded DefaultPinnedImage %q does not match OfficialImageRepo %q", DefaultPinnedImage, OfficialImageRepo)
	}
	if !IsOfficialImageDevPlaceholder(DefaultPinnedImage) {
		t.Fatalf("expected IsOfficialImageDevPlaceholder(%q) == true", DefaultPinnedImage)
	}
	if IsOfficialImageDevPlaceholder(OfficialImageRepo + "@sha256:" + strings.Repeat("a", 64)) {
		t.Fatal("expected IsOfficialImageDevPlaceholder to return false for real digest")
	}
	if IsOfficialImageDevPlaceholder("") {
		t.Fatal("expected IsOfficialImageDevPlaceholder to return false for empty string")
	}
	// Unstamped dev build placeholder (all-zero sha256) must fail fast locally
	// instead of passing validation and failing inside a slow Cloud Run LRO.
	if err := ValidateDigestPinnedImage(DefaultPinnedImage); err == nil {
		t.Fatalf("expected placeholder all-zero digest %q to be rejected", DefaultPinnedImage)
	}
	if _, err := ResolveReconcileImage("", "", DefaultPinnedImage, OfficialImageRepo); err == nil || !strings.Contains(err.Error(), "dev build") {
		t.Fatalf("expected clear dev-build error from ResolveReconcileImage, got %v", err)
	}
}

func TestImageValidationAndCustomMirrorPreservation(t *testing.T) {
	t.Parallel()

	validDigest := "sha256:" + strings.Repeat("a", 64)
	validDigest2 := "sha256:" + strings.Repeat("b", 64)
	officialOld := OfficialImageRepo + "@" + validDigest
	officialNew := OfficialImageRepo + "@" + validDigest2
	mirrorPinned := "us-west1-docker.pkg.dev/my-proj/gcpg/gcpg-relay@" + validDigest
	mirrorTagged := "us-west1-docker.pkg.dev/my-proj/gcpg/gcpg-relay:v1.0.0"

	for _, bad := range []string{
		"",
		"ghcr.io/ryboe/gcpg-relay:latest",
		"ghcr.io/ryboe/gcpg-relay",
		"ghcr.io/ryboe/gcpg-relay@sha256:short",
		"ghcr.io/ryboe/gcpg-relay@sha256:" + strings.Repeat("A", 64),
		"nodomain@sha256:" + strings.Repeat("a", 64),
	} {
		if err := ValidateDigestPinnedImage(bad); err == nil {
			t.Errorf("ValidateDigestPinnedImage(%q) succeeded, expected error", bad)
		}
	}

	// 1. Omitting --image on an existing digest-pinned custom mirror preserves it.
	res, err := ResolveReconcileImage("", mirrorPinned, officialNew, OfficialImageRepo)
	if err != nil || !res.PreservedMirror || res.Image != mirrorPinned || res.Notice == "" {
		t.Fatalf("expected custom mirror preservation, got %+v err=%v", res, err)
	}

	// 2. Omitting --image on an unpinned custom mirror fails closed.
	if _, err := ResolveReconcileImage("", mirrorTagged, officialNew, OfficialImageRepo); err == nil {
		t.Fatal("expected unpinned custom image to fail closed")
	}

	// 3. Omitting --image on an older official ghcr.io image upgrades cleanly.
	res, err = ResolveReconcileImage("", officialOld, officialNew, OfficialImageRepo)
	if err != nil || res.PreservedMirror || res.Image != officialNew {
		t.Fatalf("expected official upgrade to %s, got %+v err=%v", officialNew, res, err)
	}

	// 4. Passing explicit digest-pinned --image overrides mirror.
	mirrorNew := "us-west1-docker.pkg.dev/my-proj/gcpg/gcpg-relay@" + validDigest2
	res, err = ResolveReconcileImage(mirrorNew, mirrorPinned, officialNew, OfficialImageRepo)
	if err != nil || res.Image != mirrorNew {
		t.Fatalf("expected explicit --image override, got %+v err=%v", res, err)
	}
}

func TestSubnetSelectionRejectsSmallAndExternalIPv6(t *testing.T) {
	t.Parallel()

	subnets := []gcp.Subnetwork{
		{Name: "too-small", Network: "projects/12345/global/networks/vpc-a", IPCidrRange: "10.0.0.0/28", StackType: "IPV4_ONLY"},
		{Name: "ext-v6", Network: "projects/12345/global/networks/vpc-a", IPCidrRange: "10.0.1.0/24", StackType: "IPV4_IPV6", IPv6AccessType: "EXTERNAL"},
		{Name: "v6-only", Network: "projects/12345/global/networks/vpc-a", IPCidrRange: "", StackType: "IPV6_ONLY", IPv6AccessType: "INTERNAL"},
		{Name: "good-v4", Network: "projects/12345/global/networks/vpc-a", IPCidrRange: "10.0.2.0/26", StackType: "IPV4_ONLY"},
		{Name: "other-vpc", Network: "projects/my-proj/global/networks/vpc-b", IPCidrRange: "10.0.3.0/24", StackType: "IPV4_ONLY"},
	}

	// Auto-select picks the unique eligible /26+ non-EXTERNAL subnet via numeric project ID match.
	sn, err := SelectSubnet(subnets, "my-proj", "12345", "vpc-a", "", false)
	if err != nil || sn.Name != "good-v4" {
		t.Fatalf("expected good-v4, got %+v err=%v", sn, err)
	}

	// Explicit --subnet pointing to EXTERNAL IPv6 must ALWAYS be rejected.
	if _, err := SelectSubnet(subnets, "my-proj", "12345", "vpc-a", "ext-v6", false); err == nil || !strings.Contains(err.Error(), "EXTERNAL") {
		t.Fatalf("expected EXTERNAL IPv6 rejection, got %v", err)
	}

	// Internal IPv6 PSC rejects IPV4_ONLY and requires IPV4_IPV6 + INTERNAL.
	if _, err := SelectSubnet(subnets, "my-proj", "12345", "vpc-a", "good-v4", true); err == nil {
		t.Fatal("expected IPV4_ONLY rejection for internal IPv6 PSC")
	}

	subnets = append(subnets, gcp.Subnetwork{
		Name: "good-dual-internal", Network: "projects/my-proj/global/networks/vpc-a",
		IPCidrRange: "10.0.4.0/24", StackType: "IPV4_IPV6", IPv6AccessType: "INTERNAL",
	})
	// Now 2 eligible subnets exist -> auto-select fails cleanly listing both and requiring --subnet.
	if _, err := SelectSubnet(subnets, "my-proj", "12345", "vpc-a", "", false); err == nil || !strings.Contains(err.Error(), "--subnet") {
		t.Fatalf("expected --subnet disambiguation error, got %v", err)
	}
	// Internal IPv6 PSC auto-selects good-dual-internal uniquely.
	sn, err = SelectSubnet(subnets, "my-proj", "12345", "vpc-a", "", true)
	if err != nil || sn.Name != "good-dual-internal" {
		t.Fatalf("expected good-dual-internal, got %+v err=%v", sn, err)
	}
}

func TestParseVPCFromSelfLinkNumericAndSharedVPC(t *testing.T) {
	t.Parallel()

	vpc, err := ParseVPCFromSelfLink("https://www.googleapis.com/compute/v1/projects/123456789012/global/networks/uswest1-vpc", "proj-1", "123456789012")
	if err != nil || vpc != "uswest1-vpc" {
		t.Fatalf("expected uswest1-vpc, got %q err=%v", vpc, err)
	}
	if _, err := ParseVPCFromSelfLink("projects/host-proj/global/networks/shared-vpc", "service-proj", "999"); err == nil || !strings.Contains(err.Error(), "Shared VPC") {
		t.Fatalf("expected Shared VPC rejection, got %v", err)
	}
	// Numeric self-link when project number lookup failed must stay fail-closed
	// while advising roles/browser / cloudresourcemanager.googleapis.com.
	if _, err := ParseVPCFromSelfLink("projects/123456789012/global/networks/uswest1-vpc", "proj-1", ""); err == nil || !strings.Contains(err.Error(), "roles/browser") || !strings.Contains(err.Error(), "cloudresourcemanager.googleapis.com") {
		t.Fatalf("expected actionable roles/browser error for unverified numeric self-link, got %v", err)
	}
	// Numeric self-link belonging to a different known project number stays a Shared VPC error.
	if _, err := ParseVPCFromSelfLink("projects/999999999999/global/networks/shared-vpc", "proj-1", "123456789012"); err == nil || !strings.Contains(err.Error(), "Shared VPC is not supported") {
		t.Fatalf("expected Shared VPC rejection for mismatched numeric project, got %v", err)
	}
}

func TestPlanServiceMaskAndZeroTargetSerialization(t *testing.T) {
	t.Parallel()

	img := OfficialImageRepo + "@sha256:" + strings.Repeat("c", 64)
	desired := PlanService(ServicePlanInput{
		Project:        "proj-1",
		Region:         "us-west1",
		VPC:            "my-vpc",
		SubnetName:     "sub-1",
		Image:          img,
		CallerAudience: "cid-new",
		AllowedTargets: []string{"10.0.1.3:5433", "10.79.244.2:3307"},
		ExistingService: &gcp.CloudRunService{
			CustomAudiences: []string{"cid-existing"},
		},
	})

	// Merging preserves existing audiences without clobbering.
	if len(desired.CustomAudiences) != 2 {
		t.Fatalf("expected merged customAudiences of len 2, got %v", desired.CustomAudiences)
	}

	// Metadata-only drift (customAudiences) produces updateMask without "template".
	existing := desired
	existing.CustomAudiences = []string{"cid-existing"}
	mask := DiffServiceUpdateMask(existing, desired, "12345")
	if len(mask) != 1 || mask[0] != "customAudiences" {
		t.Fatalf("expected [customAudiences] updateMask, got %v", mask)
	}

	// Zero targets (invokerIamDisabled: false, minInstanceCount: 0) MUST serialize in JSON!
	existing.InvokerIAMDisabled = true
	existing.Template = &gcp.CloudRunRevision{
		ServiceAccount:                desired.Template.ServiceAccount,
		Timeout:                       desired.Template.Timeout,
		MaxInstanceRequestConcurrency: desired.Template.MaxInstanceRequestConcurrency,
		Scaling:                       &gcp.CloudRunScaling{MinInstanceCount: 2, MaxInstanceCount: 4},
		VPCAccess:                     desired.Template.VPCAccess,
		Containers:                    desired.Template.Containers,
	}
	mask = DiffServiceUpdateMask(existing, desired, "12345")
	patchBody := buildMaskedServicePatch(desired, mask, "etag-1")
	rawJSON, err := json.Marshal(patchBody)
	if err != nil {
		t.Fatal(err)
	}
	s := string(rawJSON)
	if !strings.Contains(s, `"invokerIamDisabled":false`) {
		t.Fatalf("expected explicit invokerIamDisabled:false in PATCH JSON, got %s", s)
	}
	if !strings.Contains(s, `"minInstanceCount":0`) {
		t.Fatalf("expected explicit minInstanceCount:0 in PATCH JSON, got %s", s)
	}
}

func TestAuditCustomAudiencesForHumanAndServiceAccount(t *testing.T) {
	t.Parallel()

	human := &auth.Credentials{Type: auth.TypeAuthorizedUser, ClientID: "team-cid"}
	present, extra := AuditCustomAudiences([]string{"team-cid", "stale-cid"}, human)
	if !present || len(extra) != 1 || extra[0] != "stale-cid" {
		t.Fatalf("unexpected human audit: present=%v extra=%v", present, extra)
	}

	// Service account has no client_id: recognize Google's shared ADC client_id cleanly.
	sa := &auth.Credentials{Type: auth.TypeServiceAccount}
	present, extra = AuditCustomAudiences([]string{auth.DefaultADCClientID, "old-custom-cid"}, sa)
	if !present || len(extra) != 1 || extra[0] != "old-custom-cid" {
		t.Fatalf("unexpected SA audit: present=%v extra=%v", present, extra)
	}
}

func TestPlanFirewallsOmitsEmptyFamilyAllowRule(t *testing.T) {
	t.Parallel()

	plan := PlanFirewalls("proj-1", "vpc-1", []string{"10.0.1.3/32"}, nil)
	if plan.AllowIPv4 == nil || len(plan.AllowIPv4.DestinationRanges) != 1 {
		t.Fatalf("expected narrowed IPv4 allow rule, got %+v", plan.AllowIPv4)
	}
	if plan.AllowIPv6 != nil {
		t.Fatalf("expected nil IPv6 allow rule when 0 IPv6 endpoints exist, got %+v", plan.AllowIPv6)
	}
	if plan.DenyIPv4.Priority != 110 || plan.DenyIPv6.Priority != 110 {
		t.Fatalf("expected priority 110 deny rules")
	}
}

func TestFindShadowingRulesPrecedenceAndSecureTagJSON(t *testing.T) {
	t.Parallel()

	// Real Compute v1 getEffectiveFirewalls payload containing targetSecureTags objects,
	// hierarchical policies, goto_next delegation, equal-priority DENY tie, and priority-105 ALLOW.
	rawJSON := `{
		"firewalls": [
			{"name": "gcpg-allow-db-egress-v4-vpc-1", "direction": "EGRESS", "priority": 100, "targetTags": ["gcpg-relay-vpc-1"], "allowed": [{"IPProtocol": "tcp", "ports": ["3307", "5433"]}]},
			{"name": "gcpg-deny-all-egress-v4-vpc-1", "direction": "EGRESS", "priority": 110, "targetTags": ["gcpg-relay-vpc-1"], "denied": [{"IPProtocol": "all"}]},
			{"name": "high-prio-allow", "direction": "EGRESS", "priority": 50, "allowed": [{"IPProtocol": "all"}]},
			{"name": "tie-deny-100", "direction": "EGRESS", "priority": 100, "targetTags": ["gcpg-relay-vpc-1"], "denied": [{"IPProtocol": "all"}]},
			{"name": "bypass-allow-105", "direction": "EGRESS", "priority": 105, "targetTags": ["gcpg-relay-vpc-1"], "allowed": [{"IPProtocol": "all"}]},
			{"name": "other-tag-allow-105", "direction": "EGRESS", "priority": 105, "targetTags": ["unrelated-tag"], "allowed": [{"IPProtocol": "all"}]},
			{"name": "below-deny-allow-115", "direction": "EGRESS", "priority": 115, "allowed": [{"IPProtocol": "all"}]}
		],
		"firewallPolicys": [
			{
				"name": "locations/global/firewallPolicies/org-pol",
				"type": "HIERARCHY",
				"rules": [
					{"priority": 50, "direction": "EGRESS", "action": "goto_next"},
					{"priority": 200, "direction": "EGRESS", "action": "allow", "targetSecureTags": [{"name": "tagValues/999", "state": "INEFFECTIVE"}]},
					{"priority": 1000, "direction": "EGRESS", "action": "allow", "targetSecureTags": [{"name": "tagValues/123", "state": "EFFECTIVE"}]}
				]
			}
		]
	}`

	var eff gcp.EffectiveFirewallsResponse
	if err := json.Unmarshal([]byte(rawJSON), &eff); err != nil {
		t.Fatalf("unmarshal Compute v1 getEffectiveFirewalls JSON with targetSecureTags objects: %v", err)
	}

	shadows := FindShadowingRules(eff, ShadowAuditOptions{Project: "proj-1", VPC: "vpc-1"})
	joined := strings.Join(shadows, "\n")
	for _, want := range []string{"high-prio-allow", "tie-deny-100", "bypass-allow-105", "org-pol"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected shadow %q in %v", want, shadows)
		}
	}
	for _, unwanted := range []string{"gcpg-allow", "gcpg-deny", "other-tag-allow-105", "below-deny-allow-115", "goto_next", "priority 200"} {
		if strings.Contains(joined, unwanted) {
			t.Fatalf("unexpected shadow %q in %v", unwanted, shadows)
		}
	}
}

func TestValidateAllowAndDenyFirewallsStrict(t *testing.T) {
	t.Parallel()

	plan := PlanFirewalls("proj-1", "vpc-1", []string{"10.0.1.3/32"}, []string{"fd20::1/128"})

	if probs := ValidateAllowFirewall(*plan.AllowIPv4, "proj-1", "123456789012", "vpc-1", false, []string{"10.0.1.3/32"}); len(probs) != 0 {
		t.Fatalf("valid IPv4 allow rule failed: %v", probs)
	}
	if probs := ValidateAllowFirewall(*plan.AllowIPv6, "proj-1", "123456789012", "vpc-1", true, []string{"fd20::1/128"}); len(probs) != 0 {
		t.Fatalf("valid IPv6 allow rule failed: %v", probs)
	}
	if probs := ValidateDenyFirewall(plan.DenyIPv4, plan.DenyIPv4, "proj-1", "123456789012", "vpc-1"); len(probs) != 0 {
		t.Fatalf("valid IPv4 deny rule failed: %v", probs)
	}

	// Full Compute network self-link with numeric project number matches cleanly.
	numericNetDeny := plan.DenyIPv4
	numericNetDeny.Network = "https://www.googleapis.com/compute/v1/projects/123456789012/global/networks/vpc-1"
	if !FirewallMatches(numericNetDeny, plan.DenyIPv4, "proj-1", "123456789012", "vpc-1") {
		t.Fatal("expected FirewallMatches to accept full numeric Compute self-link for matching VPC")
	}

	// Cross-VPC collision: rule attached to vpc-other must fail FirewallMatches,
	// ValidateDenyFirewall, and ValidateAllowFirewall.
	wrongVPCDeny := plan.DenyIPv4
	wrongVPCDeny.Network = "https://www.googleapis.com/compute/v1/projects/proj-1/global/networks/vpc-other"
	if FirewallMatches(wrongVPCDeny, plan.DenyIPv4, "proj-1", "123456789012", "vpc-1") {
		t.Fatal("FirewallMatches must reject firewall attached to wrong VPC")
	}
	if probs := ValidateDenyFirewall(wrongVPCDeny, plan.DenyIPv4, "proj-1", "123456789012", "vpc-1"); len(probs) == 0 || !strings.Contains(strings.Join(probs, "; "), "network") {
		t.Fatalf("ValidateDenyFirewall must flag wrong-VPC network, got %v", probs)
	}
	wrongVPCAllow := *plan.AllowIPv4
	wrongVPCAllow.Network = "projects/proj-1/global/networks/vpc-other"
	if probs := ValidateAllowFirewall(wrongVPCAllow, "proj-1", "123456789012", "vpc-1", false, []string{"10.0.1.3/32"}); len(probs) == 0 || !strings.Contains(strings.Join(probs, "; "), "network") {
		t.Fatalf("ValidateAllowFirewall must flag wrong-VPC network, got %v", probs)
	}

	// Tampered 0.0.0.0/0, priority 500, protocol all, wrong tag must all be rejected.
	tamperedAllow := *plan.AllowIPv4
	tamperedAllow.DestinationRanges = []string{"0.0.0.0/0"}
	tamperedAllow.Priority = 500
	tamperedAllow.Allowed = []gcp.FirewallRule{{IPProtocol: "all"}}
	tamperedAllow.TargetTags = []string{"wrong-tag"}
	probs := ValidateAllowFirewall(tamperedAllow, "proj-1", "123456789012", "vpc-1", false, []string{"10.0.1.3/32"})
	joined := strings.Join(probs, "; ")
	for _, want := range []string{"priority", "targetTags", "tcp:3307,5433", "0.0.0.0/0", "10.0.1.3/32"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected tampered allow audit to mention %q, got: %s", want, joined)
		}
	}

	// Tampered /24 CIDR is rejected even though it contains 10.0.1.3.
	broadAllow := *plan.AllowIPv4
	broadAllow.DestinationRanges = []string{"10.0.1.0/24"}
	if probs := ValidateAllowFirewall(broadAllow, "proj-1", "123456789012", "vpc-1", false, []string{"10.0.1.3/32"}); len(probs) == 0 {
		t.Fatal("expected /24 allow CIDR to be rejected as overly broad")
	}

	// Tampered deny rule with wrong priority/direction/range is rejected.
	tamperedDeny := plan.DenyIPv4
	tamperedDeny.Priority = 200
	tamperedDeny.DestinationRanges = []string{"10.0.0.0/8"}
	if probs := ValidateDenyFirewall(tamperedDeny, plan.DenyIPv4, "proj-1", "123456789012", "vpc-1"); len(probs) < 2 {
		t.Fatalf("expected tampered deny rule problems, got %v", probs)
	}
}

func TestPropertyDeterministicRelayNaming(t *testing.T) {
	t.Parallel()

	vpcGen := rapid.StringMatching(`^[a-zA-Z0-9_-]{1,90}$`)

	rapid.Check(t, func(rt *rapid.T) {
		vpc := vpcGen.Draw(rt, "vpc")
		svc := ServiceName(vpc)
		tag := NetworkTag(vpc)
		fwAllowV4 := AllowIPv4FirewallName(vpc)
		fwDenyV4 := DenyIPv4FirewallName(vpc)
		fwAllowV6 := AllowIPv6FirewallName(vpc)
		fwDenyV6 := DenyIPv6FirewallName(vpc)

		assertRFC1035(rt, svc, MaxCloudRunNameLen)
		assertRFC1035(rt, tag, MaxComputeNameLen)
		assertRFC1035(rt, fwAllowV4, MaxComputeNameLen)
		assertRFC1035(rt, fwDenyV4, MaxComputeNameLen)
		assertRFC1035(rt, fwAllowV6, MaxComputeNameLen)
		assertRFC1035(rt, fwDenyV6, MaxComputeNameLen)

		// Long distinct VPC names with identical long prefixes must hash collision-free.
		longPrefix := strings.Repeat("a", 55)
		if ServiceName(longPrefix+"-one") == ServiceName(longPrefix+"-two") {
			rt.Fatalf("collision on long VPC Cloud Run service names")
		}
		if AllowIPv6FirewallName(longPrefix+"-one") == AllowIPv6FirewallName(longPrefix+"-two") {
			rt.Fatalf("collision on long VPC firewall names")
		}
		// Consecutive hyphens (valid in GCP Compute VPC names) must not collide with single hyphen.
		if ServiceName("prod-db") != "gcpg-relay-prod-db" {
			rt.Fatalf("unexpected normal VPC service name %q", ServiceName("prod-db"))
		}
		if ServiceName("prod--db") == ServiceName("prod-db") {
			rt.Fatalf("double-hyphen VPC name collided with single-hyphen VPC name")
		}
		if NetworkTag("prod--db") == NetworkTag("prod-db") {
			rt.Fatalf("double-hyphen VPC network tag collided with single-hyphen VPC")
		}
	})
}

func assertRFC1035(t *rapid.T, name string, maxLen int) {
	if len(name) == 0 || len(name) > maxLen {
		t.Fatalf("name %q has invalid length %d (max %d)", name, len(name), maxLen)
	}
	if name[0] < 'a' || name[0] > 'z' {
		t.Fatalf("name %q does not start with lowercase letter", name)
	}
	if name[len(name)-1] == '-' {
		t.Fatalf("name %q ends with hyphen", name)
	}
	if strings.Contains(name, "--") {
		t.Fatalf("name %q contains double hyphen", name)
	}
	for i := range len(name) {
		c := name[i]
		if !isRFC1035Char(c) {
			t.Fatalf("name %q contains invalid char %q", name, c)
		}
	}
}

func isRFC1035Char(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
}

func TestFirewallNamesDisjointAcrossV6PrefixedVPCs(t *testing.T) {
	t.Parallel()

	// VPC "prod" vs VPC "v6-prod" must never collide on project-global Compute firewall names.
	names := map[string]string{
		"prod:allow-v4":    AllowIPv4FirewallName("prod"),
		"prod:deny-v4":     DenyIPv4FirewallName("prod"),
		"prod:allow-v6":    AllowIPv6FirewallName("prod"),
		"prod:deny-v6":     DenyIPv6FirewallName("prod"),
		"v6-prod:allow-v4": AllowIPv4FirewallName("v6-prod"),
		"v6-prod:deny-v4":  DenyIPv4FirewallName("v6-prod"),
		"v6-prod:allow-v6": AllowIPv6FirewallName("v6-prod"),
		"v6-prod:deny-v6":  DenyIPv6FirewallName("v6-prod"),
	}
	seen := make(map[string]string, len(names))
	for label, name := range names {
		if prev, dup := seen[name]; dup {
			t.Fatalf("firewall name collision %q between %s and %s", name, prev, label)
		}
		seen[name] = label
	}
}

func TestCloudRunTrafficDiffAndAudit(t *testing.T) {
	t.Parallel()

	img := OfficialImageRepo + "@sha256:" + strings.Repeat("c", 64)
	desired := PlanService(ServicePlanInput{
		Project:        "proj-1",
		Region:         "us-west1",
		VPC:            "my-vpc",
		SubnetName:     "sub-1",
		Image:          img,
		CallerAudience: "cid-1",
		AllowedTargets: []string{"10.0.1.3:5433"},
	})

	if msg := AuditServiceTraffic(desired); msg != "" {
		t.Fatalf("expected planned service traffic to pass audit, got %q", msg)
	}

	pinned := desired
	pinned.Traffic = []gcp.CloudRunTrafficTarget{
		{Type: "TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION", Revision: "gcpg-relay-my-vpc-00001-old", Percent: 100},
	}
	if mask := DiffServiceUpdateMask(pinned, desired, "12345"); !strings.Contains(strings.Join(mask, ","), "traffic") {
		t.Fatalf("expected 'traffic' in updateMask for pinned revision, got %v", mask)
	}
	if msg := AuditServiceTraffic(pinned); msg == "" {
		t.Fatal("expected AuditServiceTraffic to flag pinned older revision")
	}

	staleStatus := desired
	staleStatus.TrafficStatuses = []gcp.CloudRunTrafficTargetStatus{
		{Type: "TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION", Revision: "gcpg-relay-my-vpc-00001-old", Percent: 100},
	}
	if msg := AuditServiceTraffic(staleStatus); msg == "" {
		t.Fatal("expected AuditServiceTraffic to flag stale trafficStatuses")
	}
}

func TestShadowingAuditEnforcementOrderRegionalAndTargetServiceAccounts(t *testing.T) {
	t.Parallel()

	eff := gcp.EffectiveFirewallsResponse{
		Firewalls: []gcp.Firewall{
			{
				Name:                  "unrelated-sa-allow",
				Direction:             "EGRESS",
				Priority:              50,
				TargetServiceAccounts: []string{"gke-node@proj-1.iam.gserviceaccount.com"},
				Allowed:               []gcp.FirewallRule{{IPProtocol: "all"}},
			},
			{
				Name:                  "relay-sa-allow",
				Direction:             "EGRESS",
				Priority:              50,
				TargetServiceAccounts: []string{"gcpg-relay@proj-1.iam.gserviceaccount.com"},
				Allowed:               []gcp.FirewallRule{{IPProtocol: "all"}},
			},
		},
		FirewallPolicys: []gcp.EffectiveFirewallPolicyItem{
			{
				Name: "global-net-pol",
				Type: "NETWORK",
				Rules: []gcp.EffectiveFirewallPolicyRule{
					{Priority: 100, Direction: "EGRESS", Action: "allow"},
				},
			},
			{
				Name: "regional-net-pol",
				Type: "NETWORK_REGIONAL",
				Rules: []gcp.EffectiveFirewallPolicyRule{
					{Priority: 100, Direction: "EGRESS", Action: "allow"},
				},
			},
			{
				Name: "org-hier-pol",
				Type: "HIERARCHY",
				Rules: []gcp.EffectiveFirewallPolicyRule{
					{Priority: 100, Direction: "EGRESS", Action: "allow"},
				},
			},
		},
	}

	// Under AFTER_CLASSIC_FIREWALL: NETWORK and NETWORK_REGIONAL do NOT shadow,
	// unrelated-sa-allow does NOT shadow, while relay-sa-allow and HIERARCHY DO shadow.
	afterShadows := strings.Join(FindShadowingRules(eff, ShadowAuditOptions{
		Project:          "proj-1",
		VPC:              "vpc-1",
		EnforcementOrder: EnforcementOrderAfterClassic,
	}), "\n")
	for _, want := range []string{"relay-sa-allow", "org-hier-pol"} {
		if !strings.Contains(afterShadows, want) {
			t.Fatalf("AFTER_CLASSIC_FIREWALL missing expected shadow %q in:\n%s", want, afterShadows)
		}
	}
	for _, unwanted := range []string{"unrelated-sa-allow", "global-net-pol", "regional-net-pol"} {
		if strings.Contains(afterShadows, unwanted) {
			t.Fatalf("AFTER_CLASSIC_FIREWALL reported false-positive shadow %q in:\n%s", unwanted, afterShadows)
		}
	}

	// Under BEFORE_CLASSIC_FIREWALL: both global and regional network policies DO shadow!
	beforeShadows := strings.Join(FindShadowingRules(eff, ShadowAuditOptions{
		Project:          "proj-1",
		VPC:              "vpc-1",
		EnforcementOrder: EnforcementOrderBeforeClassic,
	}), "\n")
	for _, want := range []string{"relay-sa-allow", "global-net-pol", "regional-net-pol", "org-hier-pol"} {
		if !strings.Contains(beforeShadows, want) {
			t.Fatalf("BEFORE_CLASSIC_FIREWALL missing expected shadow %q in:\n%s", want, beforeShadows)
		}
	}
}

func TestIPv6PSCForwardingRuleCIDRSuffixAndAudit(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			_ = json.MarshalWrite(w, map[string]any{"access_token": "tok", "expires_in": 3600})
		case r.URL.Path == "/v3/projects/proj-1":
			_ = json.MarshalWrite(w, gcp.Project{Name: "projects/12345", ProjectID: "proj-1"})
		case r.URL.Path == "/v1/projects/proj-1/instances/sql-v6":
			_ = json.MarshalWrite(w, gcp.CloudSQLInstance{
				Name:                     "sql-v6",
				Region:                   "us-west1",
				State:                    "RUNNABLE",
				DatabaseVersion:          "POSTGRES_18",
				PSCServiceAttachmentLink: "projects/prod/regions/us-west1/serviceAttachments/sa-v6",
				Settings: gcp.CloudSQLSettings{
					DatabaseFlags: []gcp.CloudSQLDatabaseFlag{{Name: "cloudsql.iam_authentication", Value: "on"}},
				},
			})
		case r.URL.Path == "/v1/projects/proj-1/instances":
			_ = json.MarshalWrite(w, map[string]any{
				"items": []gcp.CloudSQLInstance{
					{
						Name:                     "sql-v6",
						Region:                   "us-west1",
						State:                    "RUNNABLE",
						DatabaseVersion:          "POSTGRES_18",
						PSCServiceAttachmentLink: "projects/prod/regions/us-west1/serviceAttachments/sa-v6",
					},
				},
			})
		case strings.Contains(r.URL.Path, "/clusters"):
			w.WriteHeader(http.StatusForbidden)
			_ = json.MarshalWrite(w, map[string]any{
				"error": map[string]any{
					"code":    403,
					"message": "alloydb.googleapis.com has not been used in project",
					"details": []map[string]any{{"reason": "SERVICE_DISABLED"}},
				},
			})
		case strings.Contains(r.URL.Path, "/forwardingRules"):
			_ = json.MarshalWrite(w, map[string]any{
				"items": []gcp.ForwardingRule{
					{
						Name:      "psc-v6-rule",
						Network:   "projects/proj-1/global/networks/vpc-v6",
						Target:    "projects/prod/regions/us-west1/serviceAttachments/sa-v6",
						IPAddress: "fd20:1234:5678::/96",
					},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	creds, err := auth.ParseJSON([]byte(`{"type":"authorized_user","client_id":"c","client_secret":"s","refresh_token":"r"}`), "mem", auth.Options{
		TokenURL: srv.URL + "/token",
		Now:      time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	client := gcp.NewClient(creds, gcp.ClientOptions{
		Endpoints: gcp.Endpoints{
			SQLAdmin: srv.URL,
			AlloyDB:  srv.URL,
			Compute:  srv.URL,
			CRM:      srv.URL,
		},
		PollInterval: time.Millisecond,
	})

	target, err := uri.Parse("proj-1:us-west1:sql-v6")
	if err != nil {
		t.Fatal(err)
	}
	dt, err := DiscoverTarget(context.Background(), client, target)
	if err != nil {
		t.Fatalf("DiscoverTarget IPv6 PSC /96 failed: %v", err)
	}
	if !dt.UsesInternalIPv6 {
		t.Fatal("expected UsesInternalIPv6=true for /96 IPv6 PSC forwarding rule")
	}
	if len(dt.PrivateIPs) != 1 || dt.PrivateIPs[0] != "fd20:1234:5678::" || dt.UniquePSCEndpoint != "fd20:1234:5678::" {
		t.Fatalf("unexpected IPv6 PSC endpoints: PrivateIPs=%v Unique=%q", dt.PrivateIPs, dt.UniquePSCEndpoint)
	}
	cidrs, err := dt.RequiredHostCIDRs()
	if err != nil || len(cidrs) != 1 || cidrs[0] != "fd20:1234:5678::/128" {
		t.Fatalf("unexpected RequiredHostCIDRs: %v err=%v", cidrs, err)
	}

	ep, err := DiscoverVPCEndpoints(context.Background(), client, "proj-1", "12345", "vpc-v6", "us-west1", uri.TypeCloudSQL)
	if err != nil {
		t.Fatalf("DiscoverVPCEndpoints failed: %v", err)
	}
	if len(ep.IPv6CIDRs) != 1 || ep.IPv6CIDRs[0] != "fd20:1234:5678::/128" {
		t.Fatalf("unexpected IPv6CIDRs: %v", ep.IPv6CIDRs)
	}
	if len(ep.AllowedTargets) != 1 || ep.AllowedTargets[0] != "[fd20:1234:5678::]:3307" {
		t.Fatalf("unexpected AllowedTargets: %v", ep.AllowedTargets)
	}

	// RequiredHostCIDRs must fail (not return nil, nil) if an IP is invalid.
	badDT := DiscoveredTarget{PrivateIPs: []string{"not-an-ip"}}
	if _, err := badDT.RequiredHostCIDRs(); err == nil {
		t.Fatal("expected RequiredHostCIDRs error on unparseable IP")
	}
}

func TestEnsureRuntimeSASoftDelete409AndPropagationRetry(t *testing.T) {
	// Not parallel: temporarily adjusts saPropagationBackoff for fast retry testing.
	origBackoff := saPropagationBackoff
	saPropagationBackoff = []time.Duration{time.Millisecond, time.Millisecond}
	defer func() { saPropagationBackoff = origBackoff }()

	// 1. Soft-deleted SA: GET 404 -> POST 409 -> re-GET 404 must fail with undelete guidance.
	var saMode atomic.Int32 // 0=soft-deleted, 1=concurrent-disabled
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			_ = json.MarshalWrite(w, map[string]any{"access_token": "tok", "expires_in": 3600})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/serviceAccounts/"):
			if saMode.Load() == 1 {
				_ = json.MarshalWrite(w, gcp.ServiceAccount{
					Email:    "gcpg-relay@proj-1.iam.gserviceaccount.com",
					Disabled: true,
				})
				return
			}
			w.WriteHeader(http.StatusNotFound)
			_ = json.MarshalWrite(w, map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/serviceAccounts"):
			w.WriteHeader(http.StatusConflict)
			_ = json.MarshalWrite(w, map[string]any{"error": map[string]any{"code": 409, "message": "already exists"}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	creds, err := auth.ParseJSON([]byte(`{"type":"authorized_user","client_id":"c","client_secret":"s","refresh_token":"r"}`), "mem", auth.Options{
		TokenURL: srv.URL + "/token",
		Now:      time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	client := gcp.NewClient(creds, gcp.ClientOptions{
		Endpoints:    gcp.Endpoints{IAM: srv.URL},
		PollInterval: time.Millisecond,
	})

	if _, err := EnsureRuntimeServiceAccount(context.Background(), client, "proj-1"); err == nil || !strings.Contains(err.Error(), "undelete") {
		t.Fatalf("expected soft-delete undelete error on 409->404, got %v", err)
	}

	// 2. Concurrent create race where existing SA is disabled must still fail disabled check.
	var getCalls atomic.Int32
	srvDisabled := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			_ = json.MarshalWrite(w, map[string]any{"access_token": "tok", "expires_in": 3600})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/serviceAccounts/"):
			if getCalls.Add(1) == 1 {
				w.WriteHeader(http.StatusNotFound)
				_ = json.MarshalWrite(w, map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
				return
			}
			_ = json.MarshalWrite(w, gcp.ServiceAccount{
				Email:    "gcpg-relay@proj-1.iam.gserviceaccount.com",
				Disabled: true,
			})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/serviceAccounts"):
			w.WriteHeader(http.StatusConflict)
			_ = json.MarshalWrite(w, map[string]any{"error": map[string]any{"code": 409, "message": "already exists"}})
		}
	}))
	defer srvDisabled.Close()

	clientDisabled := gcp.NewClient(creds, gcp.ClientOptions{
		Endpoints:    gcp.Endpoints{IAM: srvDisabled.URL},
		PollInterval: time.Millisecond,
	})
	if _, err := EnsureRuntimeServiceAccount(context.Background(), clientDisabled, "proj-1"); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("expected disabled SA error on concurrent create race, got %v", err)
	}

	// 3. Fresh SA creation retries transient Cloud Run IAM propagation error and succeeds.
	var runCreates atomic.Int32
	var createdSvc gcp.CloudRunService
	srvRun := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			_ = json.MarshalWrite(w, map[string]any{"access_token": "tok", "expires_in": 3600})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/services/"):
			if createdSvc.Name == "" {
				w.WriteHeader(http.StatusNotFound)
				_ = json.MarshalWrite(w, map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
				return
			}
			_ = json.MarshalWrite(w, createdSvc)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/services"):
			if runCreates.Add(1) == 1 {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.MarshalWrite(w, map[string]any{
					"error": map[string]any{
						"code":    400,
						"message": "Service account gcpg-relay@proj-1.iam.gserviceaccount.com does not exist.",
					},
				})
				return
			}
			var svc gcp.CloudRunService
			_ = json.UnmarshalRead(r.Body, &svc)
			svc.Name = "projects/proj-1/locations/us-west1/services/gcpg-relay-vpc-1"
			svc.URI = "https://gcpg-relay-vpc-1-abc.a.run.app"
			svc.TerminalCondition = &gcp.CloudRunCondition{Type: "Ready", State: "CONDITION_SUCCEEDED"}
			createdSvc = svc
			_ = json.MarshalWrite(w, map[string]any{"name": "op-1", "done": true})
		}
	}))
	defer srvRun.Close()

	clientRun := gcp.NewClient(creds, gcp.ClientOptions{
		Endpoints:    gcp.Endpoints{CloudRun: srvRun.URL},
		PollInterval: time.Millisecond,
	})
	img := OfficialImageRepo + "@sha256:" + strings.Repeat("e", 64)
	svc, created, _, _, err := reconcileCloudRunService(context.Background(), clientRun, serviceReconcileParams{
		Target: DiscoveredTarget{
			Target: uri.Target{Type: uri.TypeCloudSQL, Project: "proj-1", Region: "us-west1", Instance: "db-1"},
			VPC:    "vpc-1",
		},
		ServiceID:      ServiceName("vpc-1"),
		SubnetName:     "sub-1",
		CallerAudience: "cid-1",
		AllowedTargets: []string{"10.0.1.3:3307"},
		ExplicitImage:  img,
		OfficialPinned: img,
		OfficialRepo:   OfficialImageRepo,
		CreatedSA:      true,
	})
	if err != nil || !created || svc.URI == "" || runCreates.Load() != 2 {
		t.Fatalf("expected propagation retry to succeed on attempt 2, got created=%v attempts=%d err=%v", created, runCreates.Load(), err)
	}
}

func TestSubnetPurposeFilteringVPCAccessDriftAndPSCConnectionStatus(t *testing.T) {
	t.Parallel()

	// 1. SelectSubnet rejects special-purpose subnets and accepts PRIVATE / PRIVATE_RFC_1918 / empty.
	subnets := []gcp.Subnetwork{
		{Name: "proxy-only", Network: "projects/proj-1/global/networks/vpc-a", IPCidrRange: "10.0.1.0/24", Purpose: "REGIONAL_MANAGED_PROXY", StackType: "IPV4_ONLY"},
		{Name: "psc-nat", Network: "projects/proj-1/global/networks/vpc-a", IPCidrRange: "10.0.2.0/24", Purpose: "PRIVATE_SERVICE_CONNECT", StackType: "IPV4_ONLY"},
		{Name: "priv-nat", Network: "projects/proj-1/global/networks/vpc-a", IPCidrRange: "10.0.3.0/24", Purpose: "PRIVATE_NAT", StackType: "IPV4_ONLY"},
		{Name: "regular-rfc1918", Network: "projects/proj-1/global/networks/vpc-a", IPCidrRange: "10.0.4.0/24", Purpose: "PRIVATE_RFC_1918", StackType: "IPV4_ONLY"},
	}
	sn, err := SelectSubnet(subnets, "proj-1", "12345", "vpc-a", "", false)
	if err != nil || sn.Name != "regular-rfc1918" {
		t.Fatalf("expected unique PRIVATE_RFC_1918 subnet, got %+v err=%v", sn, err)
	}
	if _, err := SelectSubnet(subnets, "proj-1", "12345", "vpc-a", "proxy-only", false); err == nil || !strings.Contains(err.Error(), "REGIONAL_MANAGED_PROXY") {
		t.Fatalf("expected REGIONAL_MANAGED_PROXY rejection, got %v", err)
	}

	// 2. vpcAccessDrifted treats short names and numeric project paths as converged (no spurious rollout).
	img := OfficialImageRepo + "@sha256:" + strings.Repeat("a", 64)
	desired := PlanService(ServicePlanInput{
		Project:        "proj-1",
		Region:         "us-west1",
		VPC:            "my-vpc",
		SubnetName:     "sub-1",
		Image:          img,
		CallerAudience: "cid-1",
		AllowedTargets: []string{"10.0.1.3:3307"},
	})
	for name, ni := range map[string]gcp.CloudRunNetworkInterface{
		"short-names": {
			Network:    "my-vpc",
			Subnetwork: "sub-1",
			Tags:       []string{NetworkTag("my-vpc")},
		},
		"numeric-project-links": {
			Network:    "https://www.googleapis.com/compute/v1/projects/12345/global/networks/my-vpc",
			Subnetwork: "https://www.googleapis.com/compute/v1/projects/12345/regions/us-west1/subnetworks/sub-1",
			Tags:       []string{NetworkTag("my-vpc")},
		},
	} {
		existing := desired
		revCopy := *desired.Template
		revCopy.VPCAccess = &gcp.CloudRunVPCAccess{
			Egress:            RelayVPCEgress,
			NetworkInterfaces: []gcp.CloudRunNetworkInterface{ni},
		}
		existing.Template = &revCopy
		if mask := DiffServiceUpdateMask(existing, desired, "12345"); len(mask) != 0 {
			t.Fatalf("%s unexpectedly reported drift: %v", name, mask)
		}
	}
	// Wrong region subnetwork MUST report template drift.
	wrongRegion := desired
	revCopy := *desired.Template
	revCopy.VPCAccess = &gcp.CloudRunVPCAccess{
		Egress: RelayVPCEgress,
		NetworkInterfaces: []gcp.CloudRunNetworkInterface{{
			Network:    "projects/proj-1/global/networks/my-vpc",
			Subnetwork: "projects/proj-1/regions/us-east1/subnetworks/sub-1",
			Tags:       []string{NetworkTag("my-vpc")},
		}},
	}
	wrongRegion.Template = &revCopy
	if mask := DiffServiceUpdateMask(wrongRegion, desired, "12345"); !strings.Contains(strings.Join(mask, ","), "template") {
		t.Fatalf("expected cross-region subnetwork to trigger template drift, got %v", mask)
	}

	// 3. PSCConnectionStatus filtering ignores CLOSED/REJECTED/PENDING rules and reports inactive status if none ACCEPTED.
	var onlyClosed atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			_ = json.MarshalWrite(w, map[string]any{"access_token": "tok", "expires_in": 3600})
		case r.URL.Path == "/v3/projects/proj-1":
			_ = json.MarshalWrite(w, gcp.Project{Name: "projects/12345", ProjectID: "proj-1"})
		case r.URL.Path == "/v1/projects/proj-1/instances/sql-psc":
			_ = json.MarshalWrite(w, gcp.CloudSQLInstance{
				Name:                     "sql-psc",
				Region:                   "us-west1",
				State:                    "RUNNABLE",
				DatabaseVersion:          "POSTGRES_18",
				PSCServiceAttachmentLink: "projects/prod/regions/us-west1/serviceAttachments/sa-1",
			})
		case r.URL.Path == "/v1/projects/proj-1/instances":
			_ = json.MarshalWrite(w, map[string]any{"items": []gcp.CloudSQLInstance{{
				Name:                     "sql-psc",
				Region:                   "us-west1",
				State:                    "RUNNABLE",
				DatabaseVersion:          "POSTGRES_18",
				PSCServiceAttachmentLink: "projects/prod/regions/us-west1/serviceAttachments/sa-1",
			}}})
		case strings.Contains(r.URL.Path, "/clusters"):
			w.WriteHeader(http.StatusForbidden)
			_ = json.MarshalWrite(w, map[string]any{"error": map[string]any{"code": 403, "message": "alloydb.googleapis.com has not been used in project", "details": []map[string]any{{"reason": "SERVICE_DISABLED"}}}})
		case strings.Contains(r.URL.Path, "/forwardingRules"):
			rules := []gcp.ForwardingRule{
				{
					Name:                "fr-stale-other-vpc",
					Network:             "projects/proj-1/global/networks/vpc-old",
					Target:              "projects/prod/regions/us-west1/serviceAttachments/sa-1",
					IPAddress:           "10.9.9.9",
					PSCConnectionStatus: "CLOSED",
				},
				{
					Name:                "fr-pending-same-vpc",
					Network:             "projects/proj-1/global/networks/vpc-active",
					Target:              "projects/prod/regions/us-west1/serviceAttachments/sa-1",
					IPAddress:           "10.0.1.99",
					PSCConnectionStatus: "PENDING",
				},
			}
			if !onlyClosed.Load() {
				rules = append(rules, gcp.ForwardingRule{
					Name:                "fr-active",
					Network:             "projects/proj-1/global/networks/vpc-active",
					Target:              "projects/prod/regions/us-west1/serviceAttachments/sa-1",
					IPAddress:           "10.0.1.10",
					PSCConnectionStatus: "ACCEPTED",
				})
			}
			_ = json.MarshalWrite(w, map[string]any{"items": rules})
		}
	}))
	defer srv.Close()

	creds, err := auth.ParseJSON([]byte(`{"type":"authorized_user","client_id":"c","client_secret":"s","refresh_token":"r"}`), "mem", auth.Options{
		TokenURL: srv.URL + "/token",
		Now:      time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	client := gcp.NewClient(creds, gcp.ClientOptions{
		Endpoints:    gcp.Endpoints{SQLAdmin: srv.URL, AlloyDB: srv.URL, Compute: srv.URL, CRM: srv.URL},
		PollInterval: time.Millisecond,
	})
	target, _ := uri.Parse("proj-1:us-west1:sql-psc")
	dt, err := DiscoverTarget(context.Background(), client, target)
	if err != nil {
		t.Fatalf("DiscoverTarget should ignore CLOSED/PENDING PSC rules, got %v", err)
	}
	if dt.VPC != "vpc-active" || dt.UniquePSCEndpoint != "10.0.1.10" || len(dt.PrivateIPs) != 1 {
		t.Fatalf("unexpected active PSC target: VPC=%q Unique=%q IPs=%v", dt.VPC, dt.UniquePSCEndpoint, dt.PrivateIPs)
	}
	ep, err := DiscoverVPCEndpoints(context.Background(), client, "proj-1", "12345", "vpc-active", "us-west1", uri.TypeCloudSQL)
	if err != nil || len(ep.IPv4CIDRs) != 1 || ep.IPv4CIDRs[0] != "10.0.1.10/32" {
		t.Fatalf("DiscoverVPCEndpoints included inactive PSC rule: %+v err=%v", ep, err)
	}

	onlyClosed.Store(true)
	if _, err := DiscoverTarget(context.Background(), client, target); err == nil || !strings.Contains(err.Error(), "CLOSED") || !strings.Contains(err.Error(), "PENDING") {
		t.Fatalf("expected actionable inactive PSC status error, got %v", err)
	}
}

func TestContainersDriftedDetectsRogueEnvValueSourceCommandAndArgs(t *testing.T) {
	t.Parallel()

	img := OfficialImageRepo + "@sha256:" + strings.Repeat("a", 64)
	desired := PlanService(ServicePlanInput{
		Project:        "proj-1",
		Region:         "us-west1",
		VPC:            "my-vpc",
		SubnetName:     "sub-1",
		Image:          img,
		CallerAudience: "cid-1",
		AllowedTargets: []string{"10.0.1.3:5433"},
	})

	cloneWithContainer := func(mutate func(*gcp.CloudRunContainer)) gcp.CloudRunService {
		svc := desired
		rev := *desired.Template
		c := desired.Template.Containers[0]
		c.Env = append([]gcp.CloudRunEnvVar(nil), c.Env...)
		mutate(&c)
		rev.Containers = []gcp.CloudRunContainer{c}
		svc.Template = &rev
		return svc
	}

	cases := map[string]gcp.CloudRunService{
		"extra HTTP_PROXY env var": cloneWithContainer(func(c *gcp.CloudRunContainer) {
			c.Env = append(c.Env, gcp.CloudRunEnvVar{Name: "HTTP_PROXY", Value: "http://evil:8080"})
		}),
		"env valueSource secret ref": cloneWithContainer(func(c *gcp.CloudRunContainer) {
			c.Env[0].ValueSource = map[string]any{"secretKeyRef": map[string]any{"secret": "s"}}
		}),
		"rogue container command": cloneWithContainer(func(c *gcp.CloudRunContainer) {
			c.Command = []string{"/bin/sh"}
		}),
		"rogue container args": cloneWithContainer(func(c *gcp.CloudRunContainer) {
			c.Args = []string{"-c", "id"}
		}),
	}

	for name, tampered := range cases {
		if mask := DiffServiceUpdateMask(tampered, desired, "12345"); !strings.Contains(strings.Join(mask, ","), "template") {
			t.Fatalf("%s did not trigger template drift: mask=%v", name, mask)
		}
	}
}

func TestOperationalFixesPSCFallbackDeleteOrderAndReconcileChecks(t *testing.T) {
	t.Parallel()

	// 1. Shared VPC + PSC fallback: Cloud SQL preserves pscErr; AlloyDB falls back to PSC;
	//    multi-VPC PSC disambiguates via DiscoverOptions.PreferredVPC.
	var denyForwardingRules atomic.Bool
	var multiVPC atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			_ = json.MarshalWrite(w, map[string]any{"access_token": "tok", "expires_in": 3600})
		case strings.Contains(r.URL.Path, "/v3/projects/"):
			_ = json.MarshalWrite(w, map[string]any{"name": "projects/12345", "projectId": "proj-1"})
		case strings.HasSuffix(r.URL.Path, "/instances/sql-shared-psc"):
			_ = json.MarshalWrite(w, gcp.CloudSQLInstance{
				Name:                     "sql-shared-psc",
				Region:                   "us-west1",
				State:                    "RUNNABLE",
				DatabaseVersion:          "POSTGRES_18",
				PSCServiceAttachmentLink: "projects/prod/regions/us-west1/serviceAttachments/sa-sql",
				Settings: gcp.CloudSQLSettings{
					IPConfiguration: gcp.CloudSQLIPConfig{
						PrivateNetwork: "projects/host-proj/global/networks/shared-vpc",
					},
				},
			})
		case strings.HasSuffix(r.URL.Path, "/clusters/adb-shared"):
			_ = json.MarshalWrite(w, gcp.AlloyDBCluster{
				Name:    "projects/proj-1/locations/us-west1/clusters/adb-shared",
				Network: "projects/host-proj/global/networks/shared-vpc",
			})
		case strings.HasSuffix(r.URL.Path, "/clusters/adb-shared/instances/primary"):
			_ = json.MarshalWrite(w, gcp.AlloyDBInstance{
				Name:  "projects/proj-1/locations/us-west1/clusters/adb-shared/instances/primary",
				State: "READY",
				PSCInstanceConfig: gcp.AlloyDBPSCInstanceConfig{
					ServiceAttachmentLink: "projects/prod/regions/us-west1/serviceAttachments/sa-adb",
				},
			})
		case strings.Contains(r.URL.Path, "/forwardingRules"):
			if denyForwardingRules.Load() {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":{"code":403,"status":"PERMISSION_DENIED","message":"compute.forwardingRules.list denied"}}`))
				return
			}
			rules := []gcp.ForwardingRule{
				{
					Name:                "fr-adb-a",
					Network:             "projects/proj-1/global/networks/vpc-a",
					Target:              "projects/prod/regions/us-west1/serviceAttachments/sa-adb",
					IPAddress:           "10.0.1.20",
					PSCConnectionStatus: "ACCEPTED",
				},
			}
			if multiVPC.Load() {
				rules = append(rules, gcp.ForwardingRule{
					Name:                "fr-adb-b",
					Network:             "projects/proj-1/global/networks/vpc-b",
					Target:              "projects/prod/regions/us-west1/serviceAttachments/sa-adb",
					IPAddress:           "10.0.2.20",
					PSCConnectionStatus: "ACCEPTED",
				})
			}
			_ = json.MarshalWrite(w, map[string]any{"items": rules})
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":404,"status":"NOT_FOUND","message":"not found"}}`))
		}
	}))
	defer srv.Close()

	creds, err := auth.ParseJSON([]byte(`{"type":"authorized_user","client_id":"c","client_secret":"s","refresh_token":"r"}`), "mem", auth.Options{
		TokenURL: srv.URL + "/token",
		Now:      time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	client := gcp.NewClient(creds, gcp.ClientOptions{
		Endpoints:    gcp.Endpoints{SQLAdmin: srv.URL, AlloyDB: srv.URL, Compute: srv.URL, CloudRun: srv.URL, CRM: srv.URL},
		PollInterval: time.Millisecond,
	})

	// 1a. Cloud SQL Shared VPC + PSC fallback preserves pscErr (wrapping ErrPSCForwardingRuleDiscovery & 403).
	denyForwardingRules.Store(true)
	sqlTarget, _ := uri.Parse("proj-1:us-west1:sql-shared-psc")
	_, err = DiscoverTarget(context.Background(), client, sqlTarget)
	if err == nil || !errors.Is(err, ErrPSCForwardingRuleDiscovery) || !gcp.IsPermissionDenied(err) || !strings.Contains(err.Error(), "Shared VPC") {
		t.Fatalf("expected combined Shared VPC + 403 PSC fallback error, got %v", err)
	}

	// 1b. AlloyDB Shared VPC + PSC falls back cleanly to local consumer PSC rule.
	denyForwardingRules.Store(false)
	adbTarget, _ := uri.Parse("projects/proj-1/locations/us-west1/clusters/adb-shared/instances/primary")
	dt, err := DiscoverTarget(context.Background(), client, adbTarget)
	if err != nil || dt.Connectivity != ModePSC || dt.VPC != "vpc-a" || dt.UniquePSCEndpoint != "10.0.1.20" {
		t.Fatalf("expected AlloyDB Shared-VPC-to-PSC fallback on vpc-a, got %+v err=%v", dt, err)
	}

	// 1c. Multi-VPC PSC fails with --vpc hint, and succeeds when PreferredVPC is provided.
	multiVPC.Store(true)
	if _, err := DiscoverTarget(context.Background(), client, adbTarget); err == nil || !strings.Contains(err.Error(), "--vpc=") {
		t.Fatalf("expected multi-VPC PSC error recommending --vpc=, got %v", err)
	}
	dtB, err := DiscoverTargetWithOptions(context.Background(), client, adbTarget, DiscoverOptions{PreferredVPC: "vpc-b"})
	if err != nil || dtB.VPC != "vpc-b" || dtB.UniquePSCEndpoint != "10.0.2.20" {
		t.Fatalf("expected PreferredVPC=vpc-b selection, got %+v err=%v", dtB, err)
	}
	if _, err := DiscoverTargetWithOptions(context.Background(), client, adbTarget, DiscoverOptions{PreferredVPC: "vpc-missing"}); err == nil || !strings.Contains(err.Error(), "vpc-a, vpc-b") {
		t.Fatalf("expected unknown PreferredVPC error listing available VPCs, got %v", err)
	}

	// 2. DeleteVPCFirewalls validates all 4 rules before deleting any rule,
	//    and deletes ALLOW rules before DENY rules.
	var mu sync.Mutex
	var deletedOrder []string
	var crossVPCDenyV6 atomic.Bool

	fwSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			_ = json.MarshalWrite(w, map[string]any{"access_token": "tok", "expires_in": 3600})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/global/firewalls/"):
			name := ExtractServiceShortName(r.URL.Path)
			netLink := "projects/proj-1/global/networks/vpc-main"
			if crossVPCDenyV6.Load() && name == DenyIPv6FirewallName("vpc-main") {
				netLink = "projects/proj-1/global/networks/other-vpc"
			}
			_ = json.MarshalWrite(w, gcp.Firewall{Name: name, Network: netLink})
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/global/firewalls/"):
			name := ExtractServiceShortName(r.URL.Path)
			mu.Lock()
			deletedOrder = append(deletedOrder, name)
			mu.Unlock()
			_ = json.MarshalWrite(w, map[string]any{"name": "op-del", "status": "DONE"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer fwSrv.Close()

	fwCreds, _ := auth.ParseJSON([]byte(`{"type":"authorized_user","client_id":"c","client_secret":"s","refresh_token":"r"}`), "mem", auth.Options{
		TokenURL: fwSrv.URL + "/token",
		Now:      time.Now,
	})
	fwClient := gcp.NewClient(fwCreds, gcp.ClientOptions{
		Endpoints:    gcp.Endpoints{Compute: fwSrv.URL},
		PollInterval: time.Millisecond,
	})

	// 2a. Cross-VPC conflict on 4th rule aborts BEFORE any DELETE is issued.
	crossVPCDenyV6.Store(true)
	if err := DeleteVPCFirewalls(context.Background(), fwClient, "proj-1", "12345", "vpc-main"); err == nil || !strings.Contains(err.Error(), "other-vpc") {
		t.Fatalf("expected cross-VPC refusal, got %v", err)
	}
	if len(deletedOrder) != 0 {
		t.Fatalf("expected 0 firewall deletes when 4th rule fails ownership check, got %v", deletedOrder)
	}

	// 2b. Clean delete removes ALLOW rules strictly before DENY rules.
	crossVPCDenyV6.Store(false)
	if err := DeleteVPCFirewalls(context.Background(), fwClient, "proj-1", "12345", "vpc-main"); err != nil {
		t.Fatalf("DeleteVPCFirewalls failed: %v", err)
	}
	wantOrder := []string{
		AllowIPv4FirewallName("vpc-main"),
		AllowIPv6FirewallName("vpc-main"),
		DenyIPv4FirewallName("vpc-main"),
		DenyIPv6FirewallName("vpc-main"),
	}
	if !slices.Equal(deletedOrder, wantOrder) {
		t.Fatalf("firewall delete order = %v, want fail-closed ALLOW-before-DENY %v", deletedOrder, wantOrder)
	}

	// 3. ReconcileRelay rejects when discovered endpoints omit dt's own endpoints.
	missingTargetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			_ = json.MarshalWrite(w, map[string]any{"access_token": "tok", "expires_in": 3600})
		case strings.Contains(r.URL.Path, "/serviceAccounts/"):
			_ = json.MarshalWrite(w, gcp.ServiceAccount{Email: ServiceAccountEmail("proj-1")})
		case strings.Contains(r.URL.Path, "/forwardingRules"):
			_ = json.MarshalWrite(w, map[string]any{"items": []any{}})
		case strings.HasSuffix(r.URL.Path, "/instances"):
			// Return a DIFFERENT DB on the same VPC so AllowedTargets is non-empty
			// yet missing dt's own IP 10.0.1.99:3307.
			_ = json.MarshalWrite(w, map[string]any{
				"items": []gcp.CloudSQLInstance{
					{
						Name:            "other-sql",
						Region:          "us-west1",
						DatabaseVersion: "POSTGRES_18",
						IPAddresses:     []gcp.CloudSQLIPAddress{{Type: "PRIVATE", IPAddress: "10.0.1.5"}},
						Settings:        gcp.CloudSQLSettings{IPConfiguration: gcp.CloudSQLIPConfig{PrivateNetwork: "projects/proj-1/global/networks/vpc-main"}},
					},
				},
			})
		case strings.Contains(r.URL.Path, "/clusters"):
			_ = json.MarshalWrite(w, map[string]any{"clusters": []any{}})
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":404,"status":"NOT_FOUND","message":"not found"}}`))
		}
	}))
	defer missingTargetSrv.Close()

	mtCreds, _ := auth.ParseJSON([]byte(`{"type":"authorized_user","client_id":"c","client_secret":"s","refresh_token":"r"}`), "mem", auth.Options{
		TokenURL: missingTargetSrv.URL + "/token",
		Now:      time.Now,
	})
	mtClient := gcp.NewClient(mtCreds, gcp.ClientOptions{
		Endpoints:    gcp.Endpoints{SQLAdmin: missingTargetSrv.URL, AlloyDB: missingTargetSrv.URL, Compute: missingTargetSrv.URL, CloudRun: missingTargetSrv.URL, IAM: missingTargetSrv.URL},
		PollInterval: time.Millisecond,
	})
	missingDT := DiscoveredTarget{
		Target:     uri.Target{Type: uri.TypeCloudSQL, Project: "proj-1", Region: "us-west1", Instance: "missing-sql"},
		VPC:        "vpc-main",
		PrivateIPs: []string{"10.0.1.99"},
	}
	if _, err := ReconcileRelay(context.Background(), mtClient, mtCreds, missingDT, CreateOptions{
		OfficialPinnedImage: OfficialImageRepo + "@sha256:" + strings.Repeat("a", 64),
	}); err == nil || !strings.Contains(err.Error(), "10.0.1.99:3307") {
		t.Fatalf("expected ReconcileRelay to fail when dt's own endpoint is missing from AllowedTargets, got %v", err)
	}
}

func TestPerformanceOptimizationsReconcileWildcardAndRegionCancel(t *testing.T) {
	t.Parallel()

	// 1. AlloyDB wildcard listing: 3 clusters use ONE `clusters/-/instances` request.
	var alloyInstListCalls atomic.Int32
	var alloyWildcardSeen atomic.Bool
	adbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			_ = json.MarshalWrite(w, map[string]any{"access_token": "tok", "expires_in": 3600})
		case strings.Contains(r.URL.Path, "/forwardingRules"):
			_ = json.MarshalWrite(w, map[string]any{"items": []any{}})
		case strings.HasSuffix(r.URL.Path, "/v1/projects/proj-1/instances"):
			_ = json.MarshalWrite(w, map[string]any{"items": []any{}})
		case strings.HasSuffix(r.URL.Path, "/clusters"):
			_ = json.MarshalWrite(w, map[string]any{
				"clusters": []gcp.AlloyDBCluster{
					{Name: "projects/proj-1/locations/us-west1/clusters/c1", Network: "projects/proj-1/global/networks/vpc-1"},
					{Name: "projects/proj-1/locations/us-west1/clusters/c2", Network: "projects/proj-1/global/networks/vpc-1"},
					{Name: "projects/proj-1/locations/us-west1/clusters/c3", Network: "projects/proj-1/global/networks/vpc-other"},
				},
			})
		case strings.HasSuffix(r.URL.Path, "/instances"):
			alloyInstListCalls.Add(1)
			if strings.Contains(r.URL.Path, "/clusters/-/instances") {
				alloyWildcardSeen.Store(true)
			}
			_ = json.MarshalWrite(w, map[string]any{
				"instances": []gcp.AlloyDBInstance{
					{Name: "projects/proj-1/locations/us-west1/clusters/c1/instances/primary", IPAddress: "10.0.1.10"},
					{Name: "projects/proj-1/locations/us-west1/clusters/c2/instances/primary", IPAddress: "10.0.1.11"},
					{Name: "projects/proj-1/locations/us-west1/clusters/c3/instances/primary", IPAddress: "10.0.9.99"},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer adbSrv.Close()

	adbCreds, _ := auth.ParseJSON([]byte(`{"type":"authorized_user","client_id":"c","client_secret":"s","refresh_token":"r"}`), "mem", auth.Options{
		TokenURL: adbSrv.URL + "/token",
		Now:      time.Now,
	})
	adbClient := gcp.NewClient(adbCreds, gcp.ClientOptions{
		Endpoints:    gcp.Endpoints{SQLAdmin: adbSrv.URL, AlloyDB: adbSrv.URL, Compute: adbSrv.URL},
		PollInterval: time.Millisecond,
	})
	ep, err := DiscoverVPCEndpoints(context.Background(), adbClient, "proj-1", "12345", "vpc-1", "us-west1", uri.TypeAlloyDB)
	if err != nil {
		t.Fatalf("DiscoverVPCEndpoints AlloyDB wildcard failed: %v", err)
	}
	if !alloyWildcardSeen.Load() || alloyInstListCalls.Load() != 1 {
		t.Fatalf("expected 1 AlloyDB clusters/-/instances wildcard call, got calls=%d wildcard=%v", alloyInstListCalls.Load(), alloyWildcardSeen.Load())
	}
	if !slices.Equal(ep.AllowedTargets, []string{"10.0.1.10:5433", "10.0.1.11:5433"}) {
		t.Fatalf("unexpected AlloyDB endpoints: %v", ep.AllowedTargets)
	}

	// 2. ReconcileRelay fetches the target Cloud Run service ONCE (not 4x) on no-drift reconcile.
	img := OfficialImageRepo + "@sha256:" + strings.Repeat("a", 64)
	existingSvc := PlanService(ServicePlanInput{
		Project:        "proj-1",
		Region:         "us-west1",
		VPC:            "vpc-1",
		SubnetName:     "sub-1",
		Image:          img,
		CallerAudience: "cid-1",
		AllowedTargets: []string{"10.0.1.10:3307"},
	})
	existingSvc.Name = "projects/proj-1/locations/us-west1/services/" + ServiceName("vpc-1")
	existingSvc.URI = "https://gcpg-relay-vpc-1.run.app"
	existingSvc.Etag = "etag-1"
	existingSvc.TerminalCondition = &gcp.CloudRunCondition{Type: "Ready", State: "CONDITION_SUCCEEDED"}
	existingSvc.TrafficStatuses = []gcp.CloudRunTrafficTargetStatus{{Type: "TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST", Percent: 100}}

	fwPlan := PlanFirewalls("proj-1", "vpc-1", []string{"10.0.1.10/32"}, nil)
	fwByName := map[string]gcp.Firewall{
		fwPlan.AllowIPv4.Name: *fwPlan.AllowIPv4,
		fwPlan.DenyIPv4.Name:  fwPlan.DenyIPv4,
		fwPlan.DenyIPv6.Name:  fwPlan.DenyIPv6,
	}

	var targetRegionServiceGets atomic.Int32
	recSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			_ = json.MarshalWrite(w, map[string]any{"access_token": "tok", "expires_in": 3600})
		case strings.Contains(r.URL.Path, "/serviceAccounts/"):
			_ = json.MarshalWrite(w, gcp.ServiceAccount{Email: ServiceAccountEmail("proj-1")})
		case strings.HasSuffix(r.URL.Path, "/v1/projects/proj-1/locations"):
			_ = json.MarshalWrite(w, map[string]any{
				"locations": []map[string]string{{"locationId": "us-west1"}, {"locationId": "us-east1"}},
			})
		case strings.HasSuffix(r.URL.Path, "/locations/us-west1/services/"+ServiceName("vpc-1")):
			targetRegionServiceGets.Add(1)
			_ = json.MarshalWrite(w, existingSvc)
		case strings.HasSuffix(r.URL.Path, "/locations/us-east1/services/"+ServiceName("vpc-1")):
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":404,"status":"NOT_FOUND","message":"not found"}}`))
		case strings.Contains(r.URL.Path, "/subnetworks"):
			_ = json.MarshalWrite(w, map[string]any{
				"items": []gcp.Subnetwork{{Name: "sub-1", Network: "projects/proj-1/global/networks/vpc-1", IPCidrRange: "10.0.1.0/24", StackType: "IPV4_ONLY"}},
			})
		case strings.Contains(r.URL.Path, "/forwardingRules"):
			_ = json.MarshalWrite(w, map[string]any{"items": []any{}})
		case strings.HasSuffix(r.URL.Path, "/v1/projects/proj-1/instances"):
			_ = json.MarshalWrite(w, map[string]any{
				"items": []gcp.CloudSQLInstance{{
					Name:            "sql-1",
					Region:          "us-west1",
					DatabaseVersion: "POSTGRES_18",
					IPAddresses:     []gcp.CloudSQLIPAddress{{Type: "PRIVATE", IPAddress: "10.0.1.10"}},
					Settings:        gcp.CloudSQLSettings{IPConfiguration: gcp.CloudSQLIPConfig{PrivateNetwork: "projects/proj-1/global/networks/vpc-1"}},
				}},
			})
		case strings.Contains(r.URL.Path, "/clusters"):
			_ = json.MarshalWrite(w, map[string]any{"clusters": []any{}})
		case strings.Contains(r.URL.Path, "/global/firewalls/"):
			name := ExtractServiceShortName(r.URL.Path)
			if fw, ok := fwByName[name]; ok {
				_ = json.MarshalWrite(w, fw)
				return
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":404,"status":"NOT_FOUND","message":"not found"}}`))
		case strings.Contains(r.URL.Path, "getEffectiveFirewalls"):
			_ = json.MarshalWrite(w, gcp.EffectiveFirewallsResponse{})
		case strings.HasSuffix(r.URL.Path, "/global/networks/vpc-1"):
			_ = json.MarshalWrite(w, gcp.Network{Name: "vpc-1"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer recSrv.Close()

	recCreds, _ := auth.ParseJSON([]byte(`{"type":"authorized_user","client_id":"cid-1","client_secret":"s","refresh_token":"r"}`), "mem", auth.Options{
		TokenURL: recSrv.URL + "/token",
		Now:      time.Now,
	})
	recClient := gcp.NewClient(recCreds, gcp.ClientOptions{
		Endpoints:    gcp.Endpoints{SQLAdmin: recSrv.URL, AlloyDB: recSrv.URL, Compute: recSrv.URL, CloudRun: recSrv.URL, IAM: recSrv.URL},
		PollInterval: time.Millisecond,
	})
	dt := DiscoveredTarget{
		Target:     uri.Target{Type: uri.TypeCloudSQL, Project: "proj-1", Region: "us-west1", Instance: "sql-1"},
		VPC:        "vpc-1",
		PrivateIPs: []string{"10.0.1.10"},
	}
	res, err := ReconcileRelay(context.Background(), recClient, recCreds, dt, CreateOptions{
		OfficialPinnedImage: img,
	})
	if err != nil {
		t.Fatalf("ReconcileRelay no-drift failed: %v", err)
	}
	if res.CreatedService || res.UpdatedService {
		t.Fatalf("expected no-drift reconcile, got created=%v updated=%v", res.CreatedService, res.UpdatedService)
	}
	if got := targetRegionServiceGets.Load(); got != 1 {
		t.Fatalf("expected 1 GetCloudRunService call for target region during ReconcileRelay, got %d", got)
	}

	// 3. forEachCloudRunRegion cancels sibling goroutines on first non-location-policy error
	//    and returns the real root error (not context.Canceled).
	locs := make([]map[string]string, 30)
	for i := range locs {
		locs[i] = map[string]string{"locationId": "region-" + string(rune('a'+i%26)) + string(rune('0'+i/26))}
	}
	cancelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = json.MarshalWrite(w, map[string]any{"access_token": "tok", "expires_in": 3600})
			return
		}
		_ = json.MarshalWrite(w, map[string]any{"locations": locs})
	}))
	defer cancelSrv.Close()

	cCreds, _ := auth.ParseJSON([]byte(`{"type":"authorized_user","client_id":"c","client_secret":"s","refresh_token":"r"}`), "mem", auth.Options{
		TokenURL: cancelSrv.URL + "/token",
		Now:      time.Now,
	})
	cClient := gcp.NewClient(cCreds, gcp.ClientOptions{
		Endpoints:    gcp.Endpoints{CloudRun: cancelSrv.URL},
		PollInterval: time.Millisecond,
	})

	sentinel := errors.New("403 permission denied on region")
	var started atomic.Int32
	_, err = forEachCloudRunRegion(context.Background(), cClient, "proj-1", "", func(scanCtx context.Context, region string) (string, error) {
		n := started.Add(1)
		if n == 1 {
			return "", sentinel
		}
		select {
		case <-scanCtx.Done():
			return "", scanCtx.Err()
		case <-time.After(2 * time.Second):
			return region, nil
		}
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel error from forEachCloudRunRegion (not context.Canceled), got %v", err)
	}
	if got := started.Load(); got >= int32(len(locs)) {
		t.Fatalf("expected sibling cancellation to skip remaining regions, started %d/%d", got, len(locs))
	}
}

func TestFirewallCIDRCanonicalizationAndIs4In6Rejection(t *testing.T) {
	t.Parallel()

	plan := PlanFirewalls("proj-1", "vpc-1", []string{"10.0.1.3/32"}, []string{"fd20::1/128"})

	// Non-shortened uppercase IPv6 CIDRs from GCP must match canonical plan without false drift.
	nonCanonDenyV6 := plan.DenyIPv6
	nonCanonDenyV6.DestinationRanges = []string{"0:0:0:0:0:0:0:0/0"}
	if !FirewallMatches(nonCanonDenyV6, plan.DenyIPv6, "proj-1", "12345", "vpc-1") {
		t.Fatal("FirewallMatches failed to canonicalize equivalent IPv6 deny CIDR 0:0:0:0:0:0:0:0/0 vs ::/0")
	}
	if probs := ValidateDenyFirewall(nonCanonDenyV6, plan.DenyIPv6, "proj-1", "12345", "vpc-1"); len(probs) != 0 {
		t.Fatalf("ValidateDenyFirewall rejected equivalent IPv6 deny CIDR: %v", probs)
	}

	nonCanonAllowV6 := *plan.AllowIPv6
	nonCanonAllowV6.DestinationRanges = []string{"FD20:0000:0000:0000:0000:0000:0000:0001/128"}
	if !FirewallMatches(nonCanonAllowV6, *plan.AllowIPv6, "proj-1", "12345", "vpc-1") {
		t.Fatal("FirewallMatches failed to canonicalize equivalent IPv6 allow CIDR")
	}

	// IPv4-mapped IPv6 destination CIDRs (::ffff:10.0.1.3/128) must be rejected by ValidateAllowFirewall.
	mappedV6 := *plan.AllowIPv6
	mappedV6.DestinationRanges = []string{"::ffff:10.0.1.3/128"}
	if probs := ValidateAllowFirewall(mappedV6, "proj-1", "12345", "vpc-1", true, nil); len(probs) == 0 || !strings.Contains(strings.Join(probs, ";"), "IPv4-mapped IPv6") {
		t.Fatalf("expected ValidateAllowFirewall to reject IPv4-mapped IPv6 CIDR, got %v", probs)
	}
}
