package pgoptions

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Pair is a single validated PostgreSQL GUC key=value startup parameter.
type Pair struct {
	Key   string
	Value string
}

// Parse parses a space-separated list of PostgreSQL GUC key=value pairs
// (similar to PGOPTIONS without -c flags), supporting single/double quotes and
// backslash escapes for values containing whitespace.
func Parse(raw string) ([]Pair, error) {
	if strings.ContainsRune(raw, '\x00') {
		return nil, errors.New("pg_options cannot contain NUL bytes")
	}
	tokens, err := splitTokens(raw)
	if err != nil {
		return nil, err
	}
	if len(tokens) == 0 {
		return nil, nil
	}
	pairs := make([]Pair, 0, len(tokens))
	for _, tok := range tokens {
		pair, err := parsePairToken(tok)
		if err != nil {
			return nil, err
		}
		pairs = append(pairs, pair)
	}
	return pairs, nil
}

// Canonical validates raw and returns a deterministic canonical representation
// (case-folded keys, last-wins deduplication, sorted by key) suitable for
// config uniqueness checks and deterministic proxy port derivation.
func Canonical(raw string) (string, error) {
	pairs, err := Parse(raw)
	if err != nil {
		return "", err
	}
	if len(pairs) == 0 {
		return "", nil
	}
	byKey := make(map[string]string, len(pairs))
	for _, p := range pairs {
		byKey[strings.ToLower(p.Key)] = p.Value
	}
	keys := slices.Sorted(maps.Keys(byKey))
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteByte('\x00')
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(byKey[k])
	}
	return b.String(), nil
}

func parsePairToken(tok string) (Pair, error) {
	if strings.HasPrefix(tok, "-") {
		return Pair{}, fmt.Errorf("invalid pg_options token %q: expected key=value without -c flags (e.g. \"default_transaction_read_only=on\")", tok)
	}
	key, val, ok := strings.Cut(tok, "=")
	if !ok {
		return Pair{}, fmt.Errorf("invalid pg_options token %q: expected key=value", tok)
	}
	if err := validateGUCKey(key); err != nil {
		return Pair{}, err
	}
	return Pair{Key: key, Value: val}, nil
}

func validateGUCKey(key string) error {
	if key == "" {
		return errors.New("invalid pg_options entry: parameter key cannot be empty")
	}
	if isReservedStartupKey(key) {
		return fmt.Errorf("pg_options cannot override reserved PostgreSQL startup parameter %q", key)
	}
	if key[len(key)-1] == '.' {
		return fmt.Errorf("invalid pg_options key %q: cannot end with '.'", key)
	}
	if strings.Count(key, ".") > 1 {
		return fmt.Errorf("invalid pg_options key %q: at most one '.' qualifier is allowed", key)
	}
	for seg := range strings.SplitSeq(key, ".") {
		if err := validateGUCSegment(key, seg); err != nil {
			return err
		}
	}
	return nil
}

func validateGUCSegment(fullKey, seg string) error {
	if seg == "" || !isGUCStartChar(seg[0]) {
		return fmt.Errorf("invalid pg_options key %q: each identifier segment must start with an ASCII letter or underscore", fullKey)
	}
	for i := 1; i < len(seg); i++ {
		if !isGUCIdentChar(seg[i]) {
			return fmt.Errorf("invalid pg_options key %q: contains invalid character %q", fullKey, seg[i])
		}
	}
	return nil
}

func isReservedStartupKey(key string) bool {
	lower := strings.ToLower(key)
	if strings.HasPrefix(lower, "_pq_.") {
		return true
	}
	switch lower {
	case "user", "database", "options", "replication":
		return true
	default:
		return false
	}
}

func isGUCStartChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isGUCIdentChar(c byte) bool {
	return isGUCStartChar(c) || (c >= '0' && c <= '9')
}

func splitTokens(raw string) ([]string, error) {
	var tokens []string
	var cur strings.Builder
	inToken := false
	var quote byte

	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if quote != 0 {
			if c == quote {
				quote = 0
				continue
			}
			if quote == '"' && c == '\\' {
				if i+1 >= len(raw) {
					return nil, errors.New("unterminated escape sequence in pg_options")
				}
				next := raw[i+1]
				if next == '"' || next == '\\' {
					cur.WriteByte(next)
					i++
					continue
				}
			}
			cur.WriteByte(c)
			continue
		}

		switch {
		case isASCIIWhitespace(c):
			if inToken {
				tokens = append(tokens, cur.String())
				cur.Reset()
				inToken = false
			}
		case c == '\'' || c == '"':
			quote = c
			inToken = true
		case c == '\\':
			if i+1 >= len(raw) {
				return nil, errors.New("trailing backslash in pg_options")
			}
			i++
			cur.WriteByte(raw[i])
			inToken = true
		default:
			cur.WriteByte(c)
			inToken = true
		}
	}

	if quote != 0 {
		return nil, fmt.Errorf("unclosed %c quote in pg_options", quote)
	}
	if inToken {
		tokens = append(tokens, cur.String())
	}
	return tokens, nil
}

func isASCIIWhitespace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}
