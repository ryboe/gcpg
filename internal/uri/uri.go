package uri

import (
	"errors"
	"fmt"
	"strings"
)

// DBType identifies the managed PostgreSQL service type.
type DBType string

const (
	TypeCloudSQL DBType = "cloudsql"
	TypeAlloyDB  DBType = "alloydb"
)

// Target represents a parsed Cloud SQL or AlloyDB PostgreSQL connection URI.
type Target struct {
	Type     DBType
	Project  string
	Region   string
	Cluster  string // Empty for Cloud SQL.
	Instance string
}

// String returns the canonical connection URI for the target.
func (t Target) String() string {
	if t.Type == TypeAlloyDB {
		return fmt.Sprintf("projects/%s/locations/%s/clusters/%s/instances/%s",
			t.Project, t.Region, t.Cluster, t.Instance)
	}
	return fmt.Sprintf("%s:%s:%s", t.Project, t.Region, t.Instance)
}

// DefaultPort returns the connector dataplane TCP port for this database type.
func (t Target) DefaultPort() int {
	if t.Type == TypeAlloyDB {
		return 5433
	}
	return 3307
}

// IsRawURI reports whether s contains ':' or '/' and must be parsed as a raw URI
// rather than looked up as a friendly name slug.
func IsRawURI(s string) bool {
	return strings.ContainsAny(s, ":/")
}

// Parse parses a raw Cloud SQL or AlloyDB connection URI.
func Parse(raw string) (Target, error) {
	if raw == "" {
		return Target{}, errors.New("connection URI cannot be empty")
	}
	if strings.Contains(raw, "/") {
		return parseAlloyDB(raw)
	}
	if strings.Contains(raw, ":") {
		return parseCloudSQL(raw)
	}
	return Target{}, fmt.Errorf("invalid connection URI %q: expected Cloud SQL (<project>:<region>:<instance>) or AlloyDB (projects/<project>/locations/<region>/clusters/<cluster>/instances/<instance>)", raw)
}

func parseCloudSQL(raw string) (Target, error) {
	parts := strings.Split(raw, ":")
	if len(parts) == 4 {
		return Target{}, fmt.Errorf("unsupported legacy 4-segment domain-scoped Cloud SQL URI %q: only standard 3-segment <project>:<region>:<instance> URIs are supported", raw)
	}
	if len(parts) != 3 {
		return Target{}, fmt.Errorf("invalid Cloud SQL URI %q: expected <project>:<region>:<instance>", raw)
	}
	project, region, instance := parts[0], parts[1], parts[2]
	if err := ValidateProjectID(project); err != nil {
		return Target{}, fmt.Errorf("invalid Cloud SQL URI %q: %w", raw, err)
	}
	if err := ValidateResourceSegment("region", region); err != nil {
		return Target{}, fmt.Errorf("invalid Cloud SQL URI %q: %w", raw, err)
	}
	if err := validateCloudSQLInstanceID(instance); err != nil {
		return Target{}, fmt.Errorf("invalid Cloud SQL URI %q: %w", raw, err)
	}
	return Target{
		Type:     TypeCloudSQL,
		Project:  project,
		Region:   region,
		Instance: instance,
	}, nil
}

func parseAlloyDB(raw string) (Target, error) {
	if strings.Contains(raw, ":") {
		return Target{}, fmt.Errorf("invalid AlloyDB URI %q: must not contain ':'", raw)
	}
	parts := strings.Split(raw, "/")
	if len(parts) != 8 || parts[0] != "projects" || parts[2] != "locations" || parts[4] != "clusters" || parts[6] != "instances" {
		return Target{}, fmt.Errorf("invalid AlloyDB URI %q: expected projects/<project>/locations/<region>/clusters/<cluster>/instances/<instance>", raw)
	}
	project, region, cluster, instance := parts[1], parts[3], parts[5], parts[7]
	if err := ValidateProjectID(project); err != nil {
		return Target{}, fmt.Errorf("invalid AlloyDB URI %q: %w", raw, err)
	}
	if err := ValidateResourceSegment("region", region); err != nil {
		return Target{}, fmt.Errorf("invalid AlloyDB URI %q: %w", raw, err)
	}
	if err := ValidateResourceSegment("cluster", cluster); err != nil {
		return Target{}, fmt.Errorf("invalid AlloyDB URI %q: %w", raw, err)
	}
	if err := ValidateResourceSegment("instance", instance); err != nil {
		return Target{}, fmt.Errorf("invalid AlloyDB URI %q: %w", raw, err)
	}
	return Target{
		Type:     TypeAlloyDB,
		Project:  project,
		Region:   region,
		Cluster:  cluster,
		Instance: instance,
	}, nil
}

// ValidateFriendlyName validates a config friendly name slug.
func ValidateFriendlyName(name string) error {
	if !isLowerRFC1035Slug(name) {
		return fmt.Errorf("invalid friendly name %q: must match ^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$", name)
	}
	if isReservedYAMLLiteral(name) {
		return fmt.Errorf("invalid friendly name %q: must not be a reserved YAML literal (true, false, null)", name)
	}
	return nil
}

func isReservedYAMLLiteral(s string) bool {
	switch s {
	case "true", "false", "null":
		return true
	default:
		return false
	}
}

// ValidateProjectID validates a standard lowercase GCP project ID.
func ValidateProjectID(project string) error {
	if !isLowerRFC1035Slug(project) || len(project) > 30 {
		return fmt.Errorf("invalid project ID %q: must be a standard lowercase GCP project ID without ':' or '/'", project)
	}
	return nil
}

const (
	maxRFC1035SlugLen      = 63
	maxCloudSQLInstanceLen = 98
)

func validateCloudSQLInstanceID(value string) error {
	if !isLowerSlugWithMaxLen(value, maxCloudSQLInstanceLen) {
		return fmt.Errorf("invalid instance %q: must match lowercase Cloud SQL instance ID (1-%d chars, [a-z0-9-])", value, maxCloudSQLInstanceLen)
	}
	return nil
}

// ValidateResourceSegment validates a lowercase RFC 1035 GCP resource name
// segment (such as a region, VPC network, cluster, or AlloyDB instance ID).
func ValidateResourceSegment(kind, value string) error {
	if !isLowerRFC1035Slug(value) {
		return fmt.Errorf("invalid %s %q: must match lowercase RFC 1035 identifier", kind, value)
	}
	return nil
}

func isLowerRFC1035Slug(s string) bool {
	return isLowerSlugWithMaxLen(s, maxRFC1035SlugLen)
}

func isLowerSlugWithMaxLen(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen {
		return false
	}
	if !isLowerAlpha(s[0]) {
		return false
	}
	if s[len(s)-1] == '-' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !isLowerAlpha(c) && !isDigit(c) && c != '-' {
			return false
		}
	}
	return true
}

func isLowerAlpha(c byte) bool {
	return c >= 'a' && c <= 'z'
}

func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}
