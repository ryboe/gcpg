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

	// Leading '=' must be quoted to avoid zsh EQUALS expansion (=ls -> /bin/ls).
	if eq := Quote("=ls"); eq != "'=ls'" {
		t.Fatalf("Quote(\"=ls\") = %q, want \"'=ls'\"", eq)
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
		{"log_line_prefix", "%m [%p]: a,b $(evil)\x1b[31m"},
		{"cloudsql.iam_authentication", "on"},
	})
	if err != nil {
		t.Fatalf("colon+comma FormatGCloudMapArg failed: %v", err)
	}
	if !strings.HasPrefix(withColonAndComma, "--database-flags='^;^") {
		t.Fatalf("expected fallback semicolon delimiter, got %s", withColonAndComma)
	}
	if strings.Contains(withColonAndComma, "\x1b") {
		t.Fatalf("ANSI escape leaked into flag arg: %q", withColonAndComma)
	}
}
