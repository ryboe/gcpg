package tunnel

import (
	"crypto/sha256"
	"encoding/binary"
)

const (
	// DefaultProxyPortBase and DefaultProxyPortRange define [20000, 31999],
	// safely above common dev/DB ports (e.g. 5432) and below Linux (32768+)
	// and macOS (49152+) OS ephemeral port ranges.
	DefaultProxyPortBase  = 20000
	DefaultProxyPortRange = 12000
)

// DefaultProxyPort deterministically maps a canonical database URI (plus
// optional database name, credentials path, and canonical pg_options) to a
// stable loopback TCP port in [20000, 31999].
func DefaultProxyPort(canonURI, dbName, credsPath, canonicalPGOptions string) int {
	key := canonURI
	if dbName != "" && dbName != "postgres" {
		key += "\x00db:" + dbName
	}
	if credsPath != "" {
		key += "\x00" + credsPath
	}
	if canonicalPGOptions != "" {
		key += "\x00opt:" + canonicalPGOptions
	}
	sum := sha256.Sum256([]byte(key))
	n := binary.BigEndian.Uint32(sum[:4])
	return DefaultProxyPortBase + int(n%DefaultProxyPortRange)
}
