package config

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	oneyaml "oneyaml.dev/go"

	"github.com/ryboe/gcpg/internal/pgoptions"
	"github.com/ryboe/gcpg/internal/uri"
)

const (
	DefaultPostgresClient = "psql"
	DefaultDBName         = "postgres"
)

var (
	// ErrTargetNotFound is returned when a target does not match any configured instance.
	ErrTargetNotFound = errors.New("instance not found")
	// ErrAmbiguousTarget is returned when a raw connection URI matches multiple configured instances.
	ErrAmbiguousTarget = errors.New("ambiguous connection URI")
)

type instanceEndpointKey struct {
	ConnectionURI   string
	DefaultDBName   string
	CredentialsPath string
	PGOptions       string
}

func makeInstanceEndpointKey(canonURI string, inst Instance) instanceEndpointKey {
	canonOpts, err := pgoptions.Canonical(inst.PGOptions)
	if err != nil {
		canonOpts = strings.TrimSpace(inst.PGOptions)
	}
	return instanceEndpointKey{
		ConnectionURI:   canonURI,
		DefaultDBName:   inst.EffectiveDBName(),
		CredentialsPath: CanonicalCredentialsPath(inst.CredentialsPath),
		PGOptions:       canonOpts,
	}
}

// Config represents the validated contents of config.yaml.
type Config struct {
	DefaultPostgresClient string     `yaml:"default_postgres_client,omitempty"`
	Instances             []Instance `yaml:"instances,omitempty"`
}

// Instance represents one configured PostgreSQL target in config.yaml.
type Instance struct {
	Name            string `yaml:"name"`
	ConnectionURI   string `yaml:"connection_uri"`
	CredentialsPath string `yaml:"credentials_path,omitempty"`
	DefaultDBName   string `yaml:"default_db_name,omitempty"`
	PGOptions       string `yaml:"pg_options,omitempty"`
}

// LoadedConfig bundles a validated Config with its path, existence state, and
// raw YAML bytes for comment-preserving writes.
type LoadedConfig struct {
	Path   string
	Exists bool
	Config Config
	Raw    []byte
}

// EffectiveClient returns the configured default_postgres_client or "psql".
func (c Config) EffectiveClient() string {
	if c.DefaultPostgresClient != "" {
		return c.DefaultPostgresClient
	}
	return DefaultPostgresClient
}

// EffectiveDBName returns the instance's default_db_name or "postgres".
func (i Instance) EffectiveDBName() string {
	if i.DefaultDBName != "" {
		return i.DefaultDBName
	}
	return DefaultDBName
}

// Load securely loads and validates config.yaml from path. If the file does not
// exist, Load returns an empty LoadedConfig with Exists == false and nil error.
func Load(path string) (*LoadedConfig, error) {
	data, exists, err := openAndReadSecurely(path)
	if err != nil {
		return nil, err
	}
	if !exists {
		return &LoadedConfig{
			Path:   path,
			Exists: false,
		}, nil
	}
	cfg, err := ParseAndValidate(data)
	if err != nil {
		return nil, fmt.Errorf("invalid config %s: %w", path, err)
	}
	return &LoadedConfig{
		Path:   path,
		Exists: true,
		Config: cfg,
		Raw:    data,
	}, nil
}

// ParseAndValidate strictly parses YAML 1.2 bytes with oneyaml.dev/go,
// rejecting unknown fields, duplicate keys, and invalid values.
func ParseAndValidate(data []byte) (Config, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return Config{}, nil
	}
	doc, err := oneyaml.Parse(data)
	if err != nil {
		return Config{}, fmt.Errorf("parse YAML: %w", err)
	}
	if doc.Len() > 1 {
		return Config{}, errors.New("config.yaml must contain a single YAML document")
	}

	var cfg Config
	if err := doc.Decode(&cfg, oneyaml.KnownFields()); err != nil {
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	if err := Validate(cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks semantic invariants across the entire Config upfront.
func Validate(cfg Config) error {
	if cfg.DefaultPostgresClient != "" {
		if err := validateConfigString("default_postgres_client", cfg.DefaultPostgresClient); err != nil {
			return err
		}
	}
	seenNames := make(map[string]struct{}, len(cfg.Instances))
	seenEndpoints := make(map[instanceEndpointKey]string, len(cfg.Instances))
	for i, inst := range cfg.Instances {
		if err := validateInstance(i, inst, seenNames, seenEndpoints); err != nil {
			return err
		}
	}
	return nil
}

func validateInstance(idx int, inst Instance, seenNames map[string]struct{}, seenEndpoints map[instanceEndpointKey]string) error {
	if inst.Name == "" {
		return fmt.Errorf("instances[%d].name is required", idx)
	}
	if err := uri.ValidateFriendlyName(inst.Name); err != nil {
		return fmt.Errorf("instances[%d]: %w", idx, err)
	}
	if _, dup := seenNames[inst.Name]; dup {
		return fmt.Errorf("duplicate instance name %q", inst.Name)
	}
	seenNames[inst.Name] = struct{}{}

	if inst.ConnectionURI == "" {
		return fmt.Errorf("instances[%d].connection_uri is required", idx)
	}
	parsed, err := uri.Parse(inst.ConnectionURI)
	if err != nil {
		return fmt.Errorf("instances[%d]: %w", idx, err)
	}
	canonURI := parsed.String()

	if inst.DefaultDBName != "" {
		if err := validateConfigString("default_db_name", inst.DefaultDBName); err != nil {
			return fmt.Errorf("instances[%d]: %w", idx, err)
		}
	}
	if inst.CredentialsPath != "" {
		if err := validateConfigString("credentials_path", inst.CredentialsPath); err != nil {
			return fmt.Errorf("instances[%d]: %w", idx, err)
		}
	}
	if inst.PGOptions != "" {
		if err := validateConfigString("pg_options", inst.PGOptions); err != nil {
			return fmt.Errorf("instances[%d]: %w", idx, err)
		}
		if _, err := pgoptions.Parse(inst.PGOptions); err != nil {
			return fmt.Errorf("instances[%d]: %w", idx, err)
		}
	}

	epKey := makeInstanceEndpointKey(canonURI, inst)
	if prevName, dup := seenEndpoints[epKey]; dup {
		return fmt.Errorf("duplicate connection_uri %q (matches %q with same default_db_name %q, credentials_path %s, and pg_options %s; entries sharing a connection_uri must differ in default_db_name, credentials_path, or pg_options)",
			canonURI, prevName, inst.EffectiveDBName(), inst.DisplayCreds(), inst.DisplayPGOptions())
	}
	seenEndpoints[epKey] = inst.Name
	return nil
}

func validateConfigString(field, val string) error {
	if strings.TrimSpace(val) == "" {
		return fmt.Errorf("%s cannot be whitespace-only", field)
	}
	if strings.TrimSpace(val) != val {
		return fmt.Errorf("%s cannot have leading or trailing whitespace", field)
	}
	for i := range len(val) {
		c := val[i]
		if c == '\x00' {
			return fmt.Errorf("%s cannot contain NUL bytes", field)
		}
		if c < 0x20 || c == 0x7f {
			return fmt.Errorf("%s cannot contain control characters or newlines", field)
		}
	}
	return nil
}

// FindByTarget locates a unique instance by friendly name or raw connection URI.
// Returns ErrTargetNotFound if no instance matches, or ErrAmbiguousTarget if a
// raw connection URI matches multiple configured instances.
func (c Config) FindByTarget(target string) (int, Instance, error) {
	if uri.IsRawURI(target) {
		parsed, err := uri.Parse(target)
		if err != nil {
			return -1, Instance{}, err
		}
		indices, matches := findAllByCanonicalURI(c, parsed.String())
		switch len(matches) {
		case 0:
			return -1, Instance{}, fmt.Errorf("%w: %q", ErrTargetNotFound, target)
		case 1:
			return indices[0], matches[0], nil
		default:
			return -1, Instance{}, ambiguousURIError(target, matches)
		}
	}
	for i, inst := range c.Instances {
		if inst.Name == target {
			return i, inst, nil
		}
	}
	return -1, Instance{}, fmt.Errorf("%w: %q", ErrTargetNotFound, target)
}

func findAllByCanonicalURI(cfg Config, canonURI string) ([]int, []Instance) {
	var indices []int
	var matches []Instance
	for i, inst := range cfg.Instances {
		if p, err := uri.Parse(inst.ConnectionURI); err == nil && p.String() == canonURI {
			indices = append(indices, i)
			matches = append(matches, inst)
		}
	}
	return indices, matches
}

func ambiguousURIError(rawTarget string, matches []Instance) error {
	names := make([]string, len(matches))
	for i, m := range matches {
		names[i] = m.Name
	}
	return fmt.Errorf("%w: %q matches multiple configured instances (%s); specify a friendly name instead",
		ErrAmbiguousTarget, rawTarget, strings.Join(names, ", "))
}

// ResolvedTarget combines a parsed URI with effective defaults from config.yaml
// (or ad-hoc defaults if a raw URI is not present in config.yaml).
type ResolvedTarget struct {
	Name            string // Empty for ad-hoc raw URIs.
	URI             uri.Target
	CredentialsPath string // Raw value from config (may contain ~); empty means default ADC.
	DBName          string // Defaults to "postgres".
	PGOptions       string // Optional space-separated GUC key=value pairs.
	Client          string // Defaults to "psql".
}

func resolvedFromInstance(inst Instance, parsed uri.Target, client string) ResolvedTarget {
	return ResolvedTarget{
		Name:            inst.Name,
		URI:             parsed,
		CredentialsPath: inst.CredentialsPath,
		DBName:          inst.EffectiveDBName(),
		PGOptions:       inst.PGOptions,
		Client:          client,
	}
}

// ResolveTarget resolves a friendly name or raw URI against the loaded config.
func (l *LoadedConfig) ResolveTarget(target string) (ResolvedTarget, error) {
	client := l.Config.EffectiveClient()
	if uri.IsRawURI(target) {
		parsed, err := uri.Parse(target)
		if err != nil {
			return ResolvedTarget{}, err
		}
		_, matches := findAllByCanonicalURI(l.Config, parsed.String())
		switch len(matches) {
		case 1:
			return resolvedFromInstance(matches[0], parsed, client), nil
		case 0:
			return ResolvedTarget{
				URI:    parsed,
				DBName: DefaultDBName,
				Client: client,
			}, nil
		default:
			return ResolvedTarget{}, ambiguousURIError(target, matches)
		}
	}

	if err := uri.ValidateFriendlyName(target); err != nil {
		return ResolvedTarget{}, err
	}
	_, inst, err := l.Config.FindByTarget(target)
	if err != nil {
		if errors.Is(err, ErrTargetNotFound) {
			return ResolvedTarget{}, fmt.Errorf("instance %q not found in %s", target, l.Path)
		}
		return ResolvedTarget{}, err
	}
	parsed, err := uri.Parse(inst.ConnectionURI)
	if err != nil {
		return ResolvedTarget{}, err
	}
	return resolvedFromInstance(inst, parsed, client), nil
}
