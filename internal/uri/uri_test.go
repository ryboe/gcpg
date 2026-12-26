package uri

import (
	"strings"
	"testing"

	"pgregory.net/rapid"
)

func TestParseValidURIs(t *testing.T) {
	t.Parallel()

	cs, err := Parse("my-project:us-west1:gcpg-test")
	if err != nil {
		t.Fatalf("Parse Cloud SQL failed: %v", err)
	}
	if cs.Type != TypeCloudSQL || cs.Project != "my-project" || cs.Region != "us-west1" || cs.Instance != "gcpg-test" || cs.Cluster != "" {
		t.Fatalf("unexpected Cloud SQL target: %+v", cs)
	}
	if cs.String() != "my-project:us-west1:gcpg-test" || cs.DefaultPort() != 3307 {
		t.Fatalf("unexpected string/port: %s / %d", cs.String(), cs.DefaultPort())
	}

	ad, err := Parse("projects/my-project/locations/us-west1/clusters/cluster-01/instances/primary")
	if err != nil {
		t.Fatalf("Parse AlloyDB failed: %v", err)
	}
	if ad.Type != TypeAlloyDB || ad.Project != "my-project" || ad.Region != "us-west1" || ad.Cluster != "cluster-01" || ad.Instance != "primary" {
		t.Fatalf("unexpected AlloyDB target: %+v", ad)
	}
	if ad.DefaultPort() != 5433 {
		t.Fatalf("expected AlloyDB port 5433, got %d", ad.DefaultPort())
	}

	// Cloud SQL allows instance IDs up to 98 characters (64..98 must succeed; 99 must fail).
	inst64 := "i" + strings.Repeat("a", 63)
	inst98 := "i" + strings.Repeat("b", 97)
	for _, id := range []string{inst64, inst98} {
		parsed, err := Parse("my-project:us-west1:" + id)
		if err != nil || parsed.Instance != id {
			t.Fatalf("expected %d-char Cloud SQL instance ID to parse cleanly, got %+v err=%v", len(id), parsed, err)
		}
	}
	if _, err := Parse("my-project:us-west1:i" + strings.Repeat("c", 98)); err == nil {
		t.Fatal("expected 99-char Cloud SQL instance ID to be rejected")
	}
	// AlloyDB instance IDs remain capped at 63 characters.
	if _, err := Parse("projects/my-project/locations/us-west1/clusters/c1/instances/" + inst64); err == nil {
		t.Fatal("expected 64-char AlloyDB instance ID to be rejected")
	}
}

func TestParseRejectsInvalidAndLegacy4SegmentURIs(t *testing.T) {
	t.Parallel()

	cases := []string{
		"",
		"my-friendly-name",
		"example.com:my-project:us-west1:my-inst", // deprecated 4-segment domain:project
		"my-project:us-west1",
		"my-project:us-west1:inst:extra:more",
		"My-Project:us-west1:inst",
		"my-project:us-west1:inst/",
		"projects/my-project/locations/us-west1/clusters/c1",
		"projects/my-project/locations/us-west1/clusters/c1/instances/i1/extra",
		"projects/bad:proj/locations/us-west1/clusters/c1/instances/i1",
		"projects/../locations/us-west1/clusters/c1/instances/i1",
	}
	for _, tc := range cases {
		if _, err := Parse(tc); err == nil {
			t.Errorf("Parse(%q) succeeded, expected error", tc)
		}
	}
}

func TestValidateFriendlyName(t *testing.T) {
	t.Parallel()

	for _, ok := range []string{"a", "prod-db", "alloy1", "my-sql-01"} {
		if err := ValidateFriendlyName(ok); err != nil {
			t.Errorf("ValidateFriendlyName(%q) failed: %v", ok, err)
		}
		if IsRawURI(ok) {
			t.Errorf("friendly name %q should not look like raw URI", ok)
		}
	}
	for _, bad := range []string{"", "true", "false", "null", "1abc", "Bad", "a-", "a:b", "a/b", "a_b", strings.Repeat("a", 64)} {
		if err := ValidateFriendlyName(bad); err == nil {
			t.Errorf("ValidateFriendlyName(%q) succeeded, expected error", bad)
		}
	}
}

func TestPropertyURIRoundTripAndDisjointness(t *testing.T) {
	t.Parallel()

	slugGen := rapid.StringMatching(`^[a-z][a-z0-9-]{0,18}[a-z0-9]$`)

	rapid.Check(t, func(t *rapid.T) {
		proj := slugGen.Draw(t, "proj")
		region := slugGen.Draw(t, "region")
		inst := slugGen.Draw(t, "inst")

		rawSQL := proj + ":" + region + ":" + inst
		parsed, err := Parse(rawSQL)
		if err != nil {
			t.Fatalf("Parse(%q) failed: %v", rawSQL, err)
		}
		if parsed.String() != rawSQL {
			t.Fatalf("round-trip mismatch: got %q want %q", parsed.String(), rawSQL)
		}
		if !IsRawURI(rawSQL) {
			t.Fatalf("Cloud SQL URI must satisfy IsRawURI")
		}
		if ValidateFriendlyName(rawSQL) == nil {
			t.Fatalf("Cloud SQL URI must never pass ValidateFriendlyName")
		}

		// Legacy 4-segment URI must always be rejected.
		legacy := "example.com:" + rawSQL
		if _, err := Parse(legacy); err == nil {
			t.Fatalf("legacy 4-segment URI %q should be rejected", legacy)
		}

		cluster := slugGen.Draw(t, "cluster")
		rawAlloy := "projects/" + proj + "/locations/" + region + "/clusters/" + cluster + "/instances/" + inst
		parsedAlloy, err := Parse(rawAlloy)
		if err != nil {
			t.Fatalf("Parse(%q) failed: %v", rawAlloy, err)
		}
		if parsedAlloy.String() != rawAlloy {
			t.Fatalf("AlloyDB round-trip mismatch: got %q want %q", parsedAlloy.String(), rawAlloy)
		}
		if !IsRawURI(rawAlloy) || ValidateFriendlyName(rawAlloy) == nil {
			t.Fatalf("AlloyDB URI must be disjoint from friendly name")
		}
	})
}

func FuzzParseURI(f *testing.F) {
	f.Add("my-project:us-west1:my-inst")
	f.Add("example.com:my-project:us-west1:my-inst")
	f.Add("projects/my-project/locations/us-west1/clusters/c1/instances/primary")
	f.Add("friendly-name")
	f.Add("")

	f.Fuzz(func(t *testing.T, input string) {
		parsed, err := Parse(input)
		if err != nil {
			return
		}
		if !IsRawURI(parsed.String()) {
			t.Fatalf("valid URI %q does not satisfy IsRawURI", parsed.String())
		}
		if ValidateFriendlyName(parsed.String()) == nil {
			t.Fatalf("valid URI %q collided with ValidateFriendlyName", parsed.String())
		}
		reparsed, err := Parse(parsed.String())
		if err != nil || reparsed != parsed {
			t.Fatalf("re-parse mismatch for %q: %+v vs %+v (err=%v)", input, reparsed, parsed, err)
		}
	})
}
