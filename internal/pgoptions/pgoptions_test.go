package pgoptions

import (
	"slices"
	"strings"
	"testing"
)

func TestParseValidCases(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		raw  string
		want []Pair
	}{
		{name: "empty", raw: "", want: nil},
		{name: "whitespace_only", raw: "   \t ", want: nil},
		{
			name: "single_pair",
			raw:  "default_transaction_read_only=on",
			want: []Pair{{Key: "default_transaction_read_only", Value: "on"}},
		},
		{
			name: "multiple_pairs",
			raw:  "default_transaction_read_only=on statement_timeout=30s lock_timeout=5000",
			want: []Pair{
				{Key: "default_transaction_read_only", Value: "on"},
				{Key: "statement_timeout", Value: "30s"},
				{Key: "lock_timeout", Value: "5000"},
			},
		},
		{
			name: "custom_guc_and_empty_value",
			raw:  "myapp.tenant_id=acme search_path=",
			want: []Pair{
				{Key: "myapp.tenant_id", Value: "acme"},
				{Key: "search_path", Value: ""},
			},
		},
		{
			name: "quoted_and_escaped_spaces",
			raw:  `search_path="my schema,public" application_name='gcpg prod' timezone=America/Los\ Angeles`,
			want: []Pair{
				{Key: "search_path", Value: "my schema,public"},
				{Key: "application_name", Value: "gcpg prod"},
				{Key: "timezone", Value: "America/Los Angeles"},
			},
		},
		{
			name: "value_with_equals",
			raw:  "myapp.expr=a=b",
			want: []Pair{{Key: "myapp.expr", Value: "a=b"}},
		},
	}

	for _, tc := range cases {
		got, err := Parse(tc.raw)
		if err != nil {
			t.Fatalf("%s: Parse(%q) failed: %v", tc.name, tc.raw, err)
		}
		if !slices.Equal(got, tc.want) {
			t.Fatalf("%s: Parse(%q) = %+v, want %+v", tc.name, tc.raw, got, tc.want)
		}
	}
}

func TestParseRejectsInvalidInputs(t *testing.T) {
	t.Parallel()

	cases := []struct {
		raw     string
		wantSub string
	}{
		{raw: "-c default_transaction_read_only=on", wantSub: "without -c flags"},
		{raw: "--statement_timeout=5s", wantSub: "without -c flags"},
		{raw: "baretoken", wantSub: "expected key=value"},
		{raw: "=value", wantSub: "cannot be empty"},
		{raw: "user=postgres", wantSub: "reserved"},
		{raw: "DATABASE=other", wantSub: "reserved"},
		{raw: "options=-c", wantSub: "reserved"},
		{raw: "replication=true", wantSub: "reserved"},
		{raw: "1bad=on", wantSub: "must start with"},
		{raw: "bad!=on", wantSub: "invalid character"},
		{raw: "bad-hyphen=on", wantSub: "invalid character"},
		{raw: "a..b=on", wantSub: "at most one '.'"},
		{raw: "a.b.c=on", wantSub: "at most one '.'"},
		{raw: "a.1bad=on", wantSub: "must start with"},
		{raw: "_pq_.compression=zstd", wantSub: "reserved"},
		{raw: "_PQ_.custom=1", wantSub: "reserved"},
		{raw: "trailing.=on", wantSub: "cannot end with"},
		{raw: `search_path="unclosed`, wantSub: "unclosed"},
		{raw: `search_path=trailing\`, wantSub: "trailing backslash"},
		{raw: "statement_timeout=5s\x00", wantSub: "NUL"},
	}

	for _, tc := range cases {
		if got, err := Parse(tc.raw); err == nil || !strings.Contains(err.Error(), tc.wantSub) {
			t.Fatalf("Parse(%q) = (%+v, %v), want error containing %q", tc.raw, got, err, tc.wantSub)
		}
	}
}

func TestCanonicalNormalization(t *testing.T) {
	t.Parallel()

	c1, err := Canonical("default_transaction_read_only=on   statement_timeout=10s")
	if err != nil {
		t.Fatal(err)
	}
	c2, err := Canonical("STATEMENT_TIMEOUT=5s statement_timeout=10s Default_Transaction_Read_Only=on")
	if err != nil {
		t.Fatal(err)
	}
	if c1 != c2 {
		t.Fatalf("expected canonical equality: %q != %q", c1, c2)
	}

	cEmpty, err := Canonical("")
	if err != nil || cEmpty != "" {
		t.Fatalf("Canonical(\"\") = (%q, %v), want (\"\", nil)", cEmpty, err)
	}
	if c1 == cEmpty {
		t.Fatalf("non-empty canonical should differ from empty")
	}
}

func FuzzParse(f *testing.F) {
	f.Add("default_transaction_read_only=on statement_timeout=30s")
	f.Add("-c default_transaction_read_only=on")
	f.Add(`search_path="my schema,public"`)
	f.Add("user=postgres")
	f.Fuzz(func(_ *testing.T, raw string) {
		_, _ = Parse(raw)
		_, _ = Canonical(raw)
	})
}
