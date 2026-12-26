package shellquote

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Sanitize strips ANSI/ECMA-48 escape sequences (7-bit ESC and 8-bit C1 CSI,
// OSC, DCS, SOS, PM, APC), Unicode control characters (ASCII C0, DEL, C1),
// Unicode BiDi override characters, and Unicode line/paragraph separators
// (U+2028, U+2029) so untrusted strings cannot spoof terminal output or split
// copy-pasted shell commands across lines.
func Sanitize(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == 0x1b {
			i = skipANSISequence(s, i)
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if next, handled := skipC1Sequence(s, i+size, r); handled {
			i = next
			continue
		}
		if unicode.IsControl(r) || isDisallowedFormatRune(r) {
			i += size
			continue
		}
		b.WriteString(s[i : i+size])
		i += size
	}
	return b.String()
}

func skipC1Sequence(s string, after int, r rune) (int, bool) {
	switch r {
	case 0x009b: // 8-bit CSI
		return skipCSIBody(s, after), true
	case 0x009d: // 8-bit OSC (BEL or ST terminated)
		return skipControlString(s, after, true), true
	case 0x0090, 0x0098, 0x009e, 0x009f: // 8-bit DCS, SOS, PM, APC (ST terminated)
		return skipControlString(s, after, false), true
	default:
		return 0, false
	}
}

func skipANSISequence(s string, start int) int {
	n := len(s)
	i := start + 1
	if i >= n {
		return n
	}
	switch s[i] {
	case 0x1b:
		// Stray ESC immediately preceding another ESC: consume only the first
		// ESC so the outer loop parses the next sequence intact.
		return i
	case '[':
		return skipCSIBody(s, i+1)
	case ']':
		return skipControlString(s, i+1, true)
	case 'P', 'X', '^', '_': // DCS, SOS, PM, APC control strings
		return skipControlString(s, i+1, false)
	default:
		// Skip optional ECMA-48 intermediate bytes (0x20..0x2F) plus one final byte.
		for i < n && s[i] >= 0x20 && s[i] <= 0x2f {
			i++
		}
		if i < n && s[i] != 0x1b {
			i++
		}
		return i
	}
}

func skipControlString(s string, i int, allowBEL bool) int {
	n := len(s)
	for i < n {
		if allowBEL && s[i] == 0x07 {
			return i + 1
		}
		if s[i] == 0x1b && i+1 < n && s[i+1] == '\\' {
			return i + 2
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == 0x009c { // 8-bit ST (String Terminator)
			return i + size
		}
		i += size
	}
	return n
}

func skipCSIBody(s string, i int) int {
	n := len(s)
	for i < n && !isCSIFinalByte(s[i]) {
		i++
	}
	if i < n {
		i++
	}
	return i
}

func isCSIFinalByte(b byte) bool {
	return b >= 0x40 && b <= 0x7e
}

func isDisallowedFormatRune(r rune) bool {
	return r == 0x061C ||
		(r >= 0x200E && r <= 0x200F) ||
		r == 0x2028 || r == 0x2029 ||
		(r >= 0x202A && r <= 0x202E) ||
		(r >= 0x2066 && r <= 0x2069)
}

// Quote sanitizes s and returns a POSIX shell-safe single-quoted argument
// whenever quoting is required (or always safe bare token for simple safe words).
func Quote(s string) string {
	clean := Sanitize(s)
	if isSafeBareWord(clean) {
		return clean
	}
	return "'" + strings.ReplaceAll(clean, "'", `'\''`) + "'"
}

// ForceQuote sanitizes s and unconditionally wraps it in POSIX single quotes.
func ForceQuote(s string) string {
	clean := Sanitize(s)
	return "'" + strings.ReplaceAll(clean, "'", `'\''`) + "'"
}

func isSafeBareWord(s string) bool {
	if s == "" || s[0] == '=' {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !isSafeBareChar(c) {
			return false
		}
	}
	return true
}

func isSafeBareChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z':
		return true
	case c >= 'A' && c <= 'Z':
		return true
	case c >= '0' && c <= '9':
		return true
	case c == '-', c == '_', c == '.', c == '/', c == ':', c == '@', c == '=', c == '+':
		return true
	default:
		return false
	}
}

// FormatCommand formats a binary and argument list into a single copy-pasteable
// POSIX shell command string with all dynamic tokens sanitized and quoted.
func FormatCommand(cmd string, args ...string) string {
	parts := make([]string, 0, 1+len(args))
	parts = append(parts, Quote(cmd))
	for _, arg := range args {
		parts = append(parts, Quote(arg))
	}
	return strings.Join(parts, " ")
}

// FormatChmodCommand formats a portable `chmod <mode> <path>` command that works
// on both GNU Linux and macOS BSD while preventing leading-'-' relative paths
// from being interpreted as chmod flags.
func FormatChmodCommand(mode, path string) string {
	clean := Sanitize(path)
	if strings.HasPrefix(clean, "-") {
		clean = "./" + clean
	}
	return FormatCommand("chmod", mode, clean)
}

// FormatFlag formats a --flag=value token with value sanitized and safely quoted.
func FormatFlag(flagName, value string) string {
	return Sanitize(flagName) + "=" + Quote(value)
}

// FormatGCloudMapArg formats key=value pairs for gcloud flags such as
// --database-flags. If any key or value contains control/escape characters that
// cannot be losslessly preserved in a copy-pasteable command, it returns an
// error rather than silently mutating production flags. Whenever a comma or
// leading '^' would be ambiguous, it picks a custom gcloud delimiter (^DELIM^)
// verified to round-trip cleanly across join boundaries.
func FormatGCloudMapArg(flagName string, pairs [][2]string) (string, error) {
	for _, kv := range pairs {
		if err := validateLosslessMapPair(kv[0], kv[1]); err != nil {
			return "", err
		}
	}
	if isLosslessDelimiter(pairs, ",") {
		joined := joinKeyValues(pairs, ",")
		if !strings.HasPrefix(joined, "^") {
			return FormatFlag(flagName, joined), nil
		}
	}
	delim, err := chooseUnusedDelimiter(pairs)
	if err != nil {
		return "", err
	}
	val := fmt.Sprintf("^%s^%s", delim, joinKeyValues(pairs, delim))
	return fmt.Sprintf("%s=%s", Sanitize(flagName), ForceQuote(val)), nil
}

func validateLosslessMapPair(k, v string) error {
	if k == "" || strings.ContainsRune(k, '=') {
		return fmt.Errorf("invalid gcloud map flag key %q", Sanitize(k))
	}
	if Sanitize(k) != k || Sanitize(v) != v {
		return fmt.Errorf("gcloud map flag %q contains control or escape characters that cannot be safely formatted losslessly", Sanitize(k))
	}
	return nil
}

func joinKeyValues(pairs [][2]string, delim string) string {
	items := make([]string, 0, len(pairs))
	for _, kv := range pairs {
		items = append(items, kv[0]+"="+kv[1])
	}
	return strings.Join(items, delim)
}

func chooseUnusedDelimiter(pairs [][2]string) (string, error) {
	candidates := []string{":", ";", "|", "~", "#", "%", "@", "!", "+", "/", "?", "++", "::", ";;", "||", "~~", "##"}
	for _, cand := range candidates {
		if isLosslessDelimiter(pairs, cand) {
			return cand, nil
		}
	}
	return "", fmt.Errorf("unable to select safe gcloud delimiter for flag values")
}

// isLosslessDelimiter verifies that joining pairs with delim and splitting back
// left-to-right on delim reproduces the exact key=value elements (preventing
// multi-character delimiter boundary collisions such as trailing ':' + "::").
func isLosslessDelimiter(pairs [][2]string, delim string) bool {
	if delim == "" || strings.ContainsRune(delim, '^') {
		return false
	}
	if len(pairs) == 0 {
		return true
	}
	joined := joinKeyValues(pairs, delim)
	parts := strings.Split(joined, delim)
	if len(parts) != len(pairs) {
		return false
	}
	for i, kv := range pairs {
		if parts[i] != kv[0]+"="+kv[1] {
			return false
		}
	}
	return true
}
