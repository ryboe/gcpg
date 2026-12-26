package relayserver

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"syscall"
)

var (
	// ErrBlockedIP indicates a resolved upstream socket address violates SSRF policy.
	ErrBlockedIP = errors.New("destination IP is not in an allowed private range")

	prefixCGNAT      = netip.MustParsePrefix("100.64.0.0/10")
	prefixGCPULA     = netip.MustParsePrefix("fd20::/20")
	addrIPv6Metadata = netip.MustParseAddr("fd20:ce::254")
)

// IsAllowedUpstreamAddr reports whether addr is strictly an allowed private DB
// destination IP: RFC 1918 IPv4, 100.64.0.0/10, or GCP internal IPv6 ULA
// (fd20::/20 excluding fd20:ce::254).
func IsAllowedUpstreamAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" || addr.Is4In6() {
		return false
	}
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	if addr.Is4() {
		return addr.IsPrivate() || prefixCGNAT.Contains(addr)
	}
	if addr.Is6() {
		return prefixGCPULA.Contains(addr) && addr != addrIPv6Metadata
	}
	return false
}

// ValidateSocketAddr verifies a net.Dialer.Control address string before connect(2).
func ValidateSocketAddr(address string) error {
	return validateSocketAddrWithAllowlist(address, nil)
}

func validateSocketAddrWithAllowlist(address string, allowedByPort map[uint16]map[netip.Addr]struct{}) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: invalid address %q", ErrBlockedIP, address)
	}
	if !IsAllowedUpstreamAddr(ap.Addr()) {
		return fmt.Errorf("%w: %s", ErrBlockedIP, ap.Addr())
	}
	if ipsForPort := allowedByPort[ap.Port()]; len(ipsForPort) > 0 {
		if _, ok := ipsForPort[ap.Addr()]; !ok {
			return fmt.Errorf("%w: resolved address %s is not in GCPG_ALLOWED_TARGETS", ErrBlockedIP, ap)
		}
	}
	return nil
}

func newDialControl(allowedByPort map[uint16]map[netip.Addr]struct{}) func(string, string, syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		return validateSocketAddrWithAllowlist(address, allowedByPort)
	}
}

// CanonicalizeHost validates and canonicalizes a /tunnel host parameter.
func CanonicalizeHost(host string) (string, error) {
	if host == "" || len(host) > 253 {
		return "", errors.New("host must be 1..253 bytes")
	}
	if hasForbiddenHostChars(host) {
		return "", errors.New("host contains forbidden characters")
	}
	if strings.Contains(host, ":") {
		return canonicalizeIPv6Host(host)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" || addr.Is4In6() {
			return "", errors.New("invalid IP host")
		}
		return addr.String(), nil
	}
	return canonicalizeDNSName(host)
}

func hasForbiddenHostChars(host string) bool {
	for i := range len(host) {
		c := host[i]
		if c <= 0x20 || c >= 0x7f || c == '/' || c == '@' || c == '[' || c == ']' || c == '%' {
			return true
		}
	}
	return false
}

func canonicalizeIPv6Host(host string) (string, error) {
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.Is6() || addr.Zone() != "" || addr.Is4In6() {
		return "", errors.New("colon in host requires a bare IPv6 literal without zone or IPv4-mapped form")
	}
	return addr.String(), nil
}

func canonicalizeDNSName(host string) (string, error) {
	clean := strings.TrimSuffix(strings.ToLower(host), ".")
	if clean == "" || len(clean) > 253 {
		return "", errors.New("invalid DNS hostname")
	}
	labels := strings.Split(clean, ".")
	for _, label := range labels {
		if !isValidDNSLabel(label) {
			return "", fmt.Errorf("invalid DNS label %q", label)
		}
	}
	return clean, nil
}

func isValidDNSLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 {
		return false
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := range len(label) {
		c := label[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isDigit && c != '-' {
			return false
		}
	}
	return true
}

// ValidatePort allows only Cloud SQL (3307) and AlloyDB (5433) connector ports.
func ValidatePort(port string) error {
	if port != "3307" && port != "5433" {
		return fmt.Errorf("unsupported port %q: only 3307 and 5433 are allowed", port)
	}
	return nil
}
