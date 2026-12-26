package shellquote

import (
	"strings"
	"testing"
)

func TestSanitizeAndQuote(t *testing.T) {
	t.Parallel()

	dirty := "my-val\x1b[31mRED\x1b[0m\n$(rm -rf /)'quote`"
	clean := Sanitize(dirty)
	if strings.ContainsAny(clean, "\x1b\n\r\x00") {
		t.Fatalf("Sanitize left control chars: %q", clean)
	}
	if strings.Contains(clean, "[31m") {
		t.Fatalf("Sanitize left ANSI CSI sequence: %q", clean)
	}

	quoted := Quote(dirty)
	if !strings.HasPrefix(quoted, "'") || !strings.HasSuffix(quoted, "'") {
		t.Fatalf("expected single-quoted output, got %q", quoted)
	}
	if !strings.Contains(quoted, `'\''`) {
		t.Fatalf("expected escaped single quote inside %q", quoted)
	}

	// UTF-8 8-bit CSI (U+009B) and BiDi override (U+202E) must be stripped.
	bidiDirty := "safe\u009b31mRED\u202espoof\u2066end"
	bidiClean := Sanitize(bidiDirty)
	if bidiClean != "safeREDspoofend" {
		t.Fatalf("Sanitize did not strip C1 CSI / BiDi controls: got %q", bidiClean)
	}

	// Escape-sequence edge cases: double-ESC, 8-bit ST (U+009C), DCS/SOS/PM/APC
	// (7-bit and 8-bit), charset designation, and Unicode line/paragraph separators.
	edgeCases := []struct {
		name string
		in   string
		want string
	}{
		{name: "double_esc_csi", in: "a\x1b\x1b[31mb", want: "ab"},
		{name: "osc_8bit_st", in: "a\x1b]52;c;evil\u009cb", want: "ab"},
		{name: "c1_osc_8bit_st", in: "a\u009d52;c;evil\u009cb", want: "ab"},
		{name: "dcs_7bit", in: "a\x1bP1$q\x1b\\b", want: "ab"},
		{name: "dcs_8bit", in: "a\u0090payload\u009cb", want: "ab"},
		{name: "sos_7bit", in: "a\x1bXhidden\x1b\\b", want: "ab"},
		{name: "pm_7bit", in: "a\x1b^private\x1b\\b", want: "ab"},
		{name: "apc_7bit", in: "a\x1b_appcmd\x1b\\b", want: "ab"},
		{name: "c1_apc", in: "a\u009fappcmd\u009cb", want: "ab"},
		{name: "esc_intermediate", in: "a\x1b(Bb", want: "ab"},
		{name: "line_para_sep", in: "a\u2028b\u2029c", want: "abc"},
	}
	for _, tc := range edgeCases {
		if got := Sanitize(tc.in); got != tc.want {
			t.Errorf("Sanitize(%s) = %q, want %q", tc.name, got, tc.want)
		}
	}

	// Leading '=' must be quoted to avoid zsh EQUALS expansion (=ls -> /bin/ls).
	if eq := Quote("=ls"); eq != "'=ls'" {
		t.Fatalf("Quote(\"=ls\") = %q, want \"'=ls'\"", eq)
	}

	// FormatChmodCommand prefixes leading-'-' relative paths with "./" to prevent option injection.
	if got := FormatChmodCommand("600", "/tmp/config.yaml"); got != "chmod 600 /tmp/config.yaml" {
		t.Fatalf("FormatChmodCommand normal = %q", got)
	}
	if got := FormatChmodCommand("600", "-R"); got != "chmod 600 ./-R" {
		t.Fatalf("FormatChmodCommand leading dash = %q, want %q", got, "chmod 600 ./-R")
	}
	if got := FormatChmodCommand("700", "--reference=/etc/passwd"); got != "chmod 700 ./--reference=/etc/passwd" {
		t.Fatalf("FormatChmodCommand long flag = %q", got)
	}
}

func TestFormatGCloudMapArgWithCommasAndSpecialChars(t *testing.T) {
	t.Parallel()

	simple, err := FormatGCloudMapArg("--database-flags", [][2]string{
		{"cloudsql.iam_authentication", "on"},
		{"max_connections", "200"},
	})
	if err != nil {
		t.Fatalf("simple FormatGCloudMapArg failed: %v", err)
	}
	if strings.Contains(simple, "^") {
		t.Fatalf("unexpected custom delimiter for simple flags: %s", simple)
	}

	// Leading '^' key without commas must still trigger custom delimiter escaping.
	leadingCaret, err := FormatGCloudMapArg("--database-flags", [][2]string{
		{"^evil^key", "1"},
		{"cloudsql.iam_authentication", "on"},
	})
	if err != nil {
		t.Fatalf("leading-caret FormatGCloudMapArg failed: %v", err)
	}
	if !strings.HasPrefix(leadingCaret, "--database-flags='^:^^evil^key=1:") {
		t.Fatalf("expected caret-escaped custom delimiter for leading ^ key, got %s", leadingCaret)
	}

	withComma, err := FormatGCloudMapArg("--database-flags", [][2]string{
		{"cloudsql.iam_authentication", "on"},
		{"shared_preload_libraries", "pg_stat_statements,pgaudit"},
	})
	if err != nil {
		t.Fatalf("comma FormatGCloudMapArg failed: %v", err)
	}
	want := `--database-flags='^:^cloudsql.iam_authentication=on:shared_preload_libraries=pg_stat_statements,pgaudit'`
	if withComma != want {
		t.Fatalf("got %s, want %s", withComma, want)
	}

	withColonAndComma, err := FormatGCloudMapArg("--database-flags", [][2]string{
		{"log_line_prefix", "%m [%p]: a,b $(evil)"},
		{"cloudsql.iam_authentication", "on"},
	})
	if err != nil {
		t.Fatalf("colon+comma FormatGCloudMapArg failed: %v", err)
	}
	if !strings.HasPrefix(withColonAndComma, "--database-flags='^;^") {
		t.Fatalf("expected fallback semicolon delimiter, got %s", withColonAndComma)
	}

	// Control characters and ANSI escapes must be rejected rather than silently stripped.
	for _, badVal := range []string{"foo\tbar", "foo\nbar", "%m\x1b[31m"} {
		if _, err := FormatGCloudMapArg("--database-flags", [][2]string{
			{"log_line_prefix", badVal},
			{"cloudsql.iam_authentication", "on"},
		}); err == nil {
			t.Fatalf("expected error for non-lossless flag value %q", badVal)
		}
	}

	// Multi-character delimiter boundary collision: '++' is inside value and trailing ':'
	// would collide with '::' (joining into ':::'), so FormatGCloudMapArg must skip both.
	allSingleDelims := ",:;|~#%@!+/?"
	pairs := [][2]string{
		{"log_line_prefix", allSingleDelims + "++:"},
		{"cloudsql.iam_authentication", "on"},
	}
	multi, err := FormatGCloudMapArg("--database-flags", pairs)
	if err != nil {
		t.Fatalf("multi-char delimiter FormatGCloudMapArg failed: %v", err)
	}
	if strings.Contains(multi, "'^::^") || strings.Contains(multi, "'^++^") {
		t.Fatalf("picked colliding multi-char delimiter: %s", multi)
	}
	// Verify round-trip extraction matches exact original pairs.
	prefix, rest, ok := strings.Cut(multi, "='^")
	if !ok || prefix != "--database-flags" {
		t.Fatalf("unexpected formatted arg %s", multi)
	}
	delim, bodyWithQuote, ok := strings.Cut(rest, "^")
	if !ok {
		t.Fatalf("missing closing caret in %s", multi)
	}
	body := strings.TrimSuffix(bodyWithQuote, "'")
	parts := strings.Split(body, delim)
	if len(parts) != 2 || parts[0] != "log_line_prefix="+allSingleDelims+"++:" || parts[1] != "cloudsql.iam_authentication=on" {
		t.Fatalf("round-trip split with delimiter %q corrupted flags: %q", delim, parts)
	}
}
