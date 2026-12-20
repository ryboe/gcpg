package shellquote

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Sanitize strips ANSI CSI/OSC escape sequences (7-bit ESC and 8-bit U+009B),
// Unicode control characters (ASCII C0, DEL, C1), and Unicode BiDi override
// characters so untrusted strings cannot spoof terminal output or split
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
		if r == 0x009b {
			i = skipCSIBody(s, i+size)
			continue
		}
		if unicode.IsControl(r) || isBiDiControl(r) {
			i += size
			continue
		}
		b.WriteString(s[i : i+size])
		i += size
	}
	return b.String()
}

func skipANSISequence(s string, start int) int {
	n := len(s)
	i := start + 1
	if i >= n {
		return n
	}
	switch s[i] {
	case '[':
		return skipCSIBody(s, i+1)
	case ']':
		i++
		for i < n {
			if s[i] == 0x07 {
				return i + 1
			}
			if s[i] == 0x1b && i+1 < n && s[i+1] == '\\' {
				return i + 2
			}
			i++
		}
		return n
	default:
		return i + 1
	}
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

func isBiDiControl(r rune) bool {
	return r == 0x061C ||
		(r >= 0x200E && r <= 0x200F) ||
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

// FormatFlag formats a --flag=value token with value sanitized and safely quoted.
func FormatFlag(flagName, value string) string {
	return Sanitize(flagName) + "=" + Quote(value)
}

// FormatGCloudMapArg formats key=value pairs for gcloud flags such as
// --database-flags. If any key or value contains a comma, it picks an unused
// gcloud caret custom delimiter (^DELIM^) and single-quotes the full flag value.
func FormatGCloudMapArg(flagName string, pairs [][2]string) (string, error) {
	sanitized := make([][2]string, 0, len(pairs))
	needsCustomDelim := false
	for _, kv := range pairs {
		k := Sanitize(kv[0])
		v := Sanitize(kv[1])
		if strings.ContainsRune(k, ',') || strings.ContainsRune(v, ',') {
			needsCustomDelim = true
		}
		sanitized = append(sanitized, [2]string{k, v})
	}
	if !needsCustomDelim {
		joined := joinKeyValues(sanitized, ",")
		if !strings.HasPrefix(joined, "^") {
			return FormatFlag(flagName, joined), nil
		}
	}
	delim, err := chooseUnusedDelimiter(sanitized)
	if err != nil {
		return "", err
	}
	val := fmt.Sprintf("^%s^%s", delim, joinKeyValues(sanitized, delim))
	return fmt.Sprintf("%s=%s", Sanitize(flagName), ForceQuote(val)), nil
}

func joinKeyValues(pairs [][2]string, delim string) string {
	items := make([]string, 0, len(pairs))
	for _, kv := range pairs {
		items = append(items, kv[0]+"="+kv[1])
	}
	return strings.Join(items, delim)
}

func chooseUnusedDelimiter(pairs [][2]string) (string, error) {
	candidates := []string{":", ";", "|", "~", "#", "%", "@", "!", "++", "::", ";;"}
	for _, cand := range candidates {
		if !containsDelimiter(pairs, cand) {
			return cand, nil
		}
	}
	return "", fmt.Errorf("unable to select safe gcloud delimiter for flag values")
}

func containsDelimiter(pairs [][2]string, delim string) bool {
	for _, kv := range pairs {
		if strings.Contains(kv[0], delim) || strings.Contains(kv[1], delim) {
			return true
		}
	}
	return false
}
