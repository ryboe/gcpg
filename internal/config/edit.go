package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	oneyaml "oneyaml.dev/go"

	"github.com/ryboe/gcpg/internal/pgoptions"
	"github.com/ryboe/gcpg/internal/shellquote"
	"github.com/ryboe/gcpg/internal/uri"
)

// UpdatePatch specifies optional field updates for an existing instance.
// Nil pointer means leave unchanged; pointer to empty string clears optional fields.
type UpdatePatch struct {
	Name            *string
	ConnectionURI   *string
	DBName          *string
	CredentialsPath *string
	PGOptions       *string
}

// AddInstance adds a new instance to config.yaml losslessly under an exclusive
// cross-process lock, creating parent directories (0700) and config.yaml (0600)
// if absent, and refreshes l's in-memory state after writing.
func (l *LoadedConfig) AddInstance(inst Instance) (createdFile bool, err error) {
	inst = normalizeInstance(inst)
	err = withConfigLock(l.Path, func() error {
		if err := l.reloadLocked(); err != nil {
			return err
		}
		if err := validateNewInstance(l.Config, inst); err != nil {
			return err
		}

		createdFile = !l.Exists
		outBytes, err := buildAfterAdd(l, inst)
		if err != nil {
			return err
		}
		cfg, err := writeValidatedAtomic(l.Path, outBytes)
		if err != nil {
			return err
		}
		l.applyCommitted(cfg, outBytes)
		return nil
	})
	return createdFile, err
}

// UpdateInstance updates an existing instance identified by target (friendly name
// or connection URI) under an exclusive cross-process lock, preserving comments
// and formatting. Returns changed=false when all requested values already match.
func (l *LoadedConfig) UpdateInstance(target string, patch UpdatePatch) (changed bool, updated Instance, err error) {
	err = withConfigLock(l.Path, func() error {
		if err := l.reloadLocked(); err != nil {
			return err
		}
		idx, cur, err := l.Config.FindByTarget(target)
		if err != nil {
			return err
		}
		next, didChange, err := applyPatchValues(cur, patch)
		if err != nil {
			return err
		}
		if !didChange {
			updated = cur
			return nil
		}

		candidate := cloneConfig(l.Config)
		candidate.Instances[idx] = next
		if err := Validate(candidate); err != nil {
			return err
		}

		outBytes, err := buildAfterUpdate(l, idx, cur, next)
		if err != nil {
			return err
		}
		cfg, err := writeValidatedAtomic(l.Path, outBytes)
		if err != nil {
			return err
		}
		l.applyCommitted(cfg, outBytes)
		changed = true
		updated = next
		return nil
	})
	return changed, updated, err
}

// RemoveInstance removes the matching instance (by friendly name or connection
// URI) losslessly from config.yaml under an exclusive cross-process lock.
func (l *LoadedConfig) RemoveInstance(target string) (removed Instance, err error) {
	err = withConfigLock(l.Path, func() error {
		if err := l.reloadLocked(); err != nil {
			return err
		}
		idx, cur, err := l.Config.FindByTarget(target)
		if err != nil {
			return err
		}
		outBytes, err := buildAfterRemove(l, idx)
		if err != nil {
			return err
		}
		cfg, err := writeValidatedAtomic(l.Path, outBytes)
		if err != nil {
			return err
		}
		l.applyCommitted(cfg, outBytes)
		removed = cur
		return nil
	})
	return removed, err
}

func (l *LoadedConfig) reloadLocked() error {
	fresh, err := Load(l.Path)
	if err != nil {
		return err
	}
	l.Exists = fresh.Exists
	l.Config = fresh.Config
	l.Raw = fresh.Raw
	return nil
}

func (l *LoadedConfig) applyCommitted(cfg Config, raw []byte) {
	l.Exists = true
	l.Config = cfg
	l.Raw = bytes.Clone(raw)
}

func normalizeInstance(inst Instance) Instance {
	if inst.DefaultDBName == DefaultDBName {
		inst.DefaultDBName = ""
	}
	return inst
}

func validateNewInstance(cfg Config, inst Instance) error {
	candidate := cloneConfig(cfg)
	candidate.Instances = append(candidate.Instances, inst)
	return Validate(candidate)
}

func applyPatchValues(cur Instance, patch UpdatePatch) (Instance, bool, error) {
	next := cur
	changed := false

	if patch.Name != nil {
		if err := uri.ValidateFriendlyName(*patch.Name); err != nil {
			return Instance{}, false, err
		}
		if next.Name != *patch.Name {
			next.Name = *patch.Name
			changed = true
		}
	}
	if patch.ConnectionURI != nil {
		parsed, err := uri.Parse(*patch.ConnectionURI)
		if err != nil {
			return Instance{}, false, err
		}
		canon := parsed.String()
		if next.ConnectionURI != canon {
			next.ConnectionURI = canon
			changed = true
		}
	}
	if patch.DBName != nil {
		val := *patch.DBName
		if val == DefaultDBName {
			val = ""
		}
		if next.DefaultDBName != val {
			next.DefaultDBName = val
			changed = true
		}
	}
	if patch.CredentialsPath != nil {
		if next.CredentialsPath != *patch.CredentialsPath {
			next.CredentialsPath = *patch.CredentialsPath
			changed = true
		}
	}
	if patch.PGOptions != nil {
		if *patch.PGOptions != "" {
			if _, err := pgoptions.Parse(*patch.PGOptions); err != nil {
				return Instance{}, false, err
			}
		}
		if next.PGOptions != *patch.PGOptions {
			next.PGOptions = *patch.PGOptions
			changed = true
		}
	}
	return next, changed, nil
}

func buildAfterAdd(l *LoadedConfig, inst Instance) ([]byte, error) {
	if !l.Exists || len(bytes.TrimSpace(l.Raw)) == 0 {
		cfg := Config{Instances: []Instance{inst}}
		return marshalFresh(cfg)
	}
	doc, err := oneyaml.Parse(l.Raw)
	if err != nil {
		return nil, err
	}
	if doc.Len() == 0 || doc.Root().Kind() != oneyaml.MappingNode {
		if err := doc.Set("", Config{Instances: []Instance{inst}}); err != nil {
			return nil, fmt.Errorf("initialize config document: %w", err)
		}
		return ensureTrailingNewline(doc.Bytes()), nil
	}

	var existing []Instance
	getErr := doc.Get("/instances", &existing)
	if getErr != nil && !errors.Is(getErr, oneyaml.ErrNotFound) {
		return nil, fmt.Errorf("read instances node: %w", getErr)
	}
	if errors.Is(getErr, oneyaml.ErrNotFound) || len(existing) == 0 {
		if err := doc.Set("/instances", []Instance{inst}); err != nil {
			return nil, fmt.Errorf("set instances: %w", err)
		}
		return ensureTrailingNewline(doc.Bytes()), nil
	}
	if err := doc.Apply(oneyaml.PatchAdd("/instances/-", inst)); err != nil {
		return nil, fmt.Errorf("append instance: %w", err)
	}
	return ensureTrailingNewline(doc.Bytes()), nil
}

func buildAfterUpdate(l *LoadedConfig, idx int, cur, next Instance) ([]byte, error) {
	if len(bytes.TrimSpace(l.Raw)) == 0 {
		candidate := cloneConfig(l.Config)
		candidate.Instances[idx] = next
		return marshalFresh(candidate)
	}
	doc, err := oneyaml.Parse(l.Raw)
	if err != nil {
		return nil, err
	}
	base := "/instances/" + strconv.Itoa(idx)

	if next.Name != cur.Name {
		if err := doc.Set(base+"/name", next.Name); err != nil {
			return nil, fmt.Errorf("update name: %w", err)
		}
	}
	if next.ConnectionURI != cur.ConnectionURI {
		if err := doc.Set(base+"/connection_uri", next.ConnectionURI); err != nil {
			return nil, fmt.Errorf("update connection_uri: %w", err)
		}
	}
	if err := applyOptionalStringField(doc, base+"/default_db_name", cur.DefaultDBName, next.DefaultDBName); err != nil {
		return nil, fmt.Errorf("update default_db_name: %w", err)
	}
	if err := applyOptionalStringField(doc, base+"/credentials_path", cur.CredentialsPath, next.CredentialsPath); err != nil {
		return nil, fmt.Errorf("update credentials_path: %w", err)
	}
	if err := applyOptionalStringField(doc, base+"/pg_options", cur.PGOptions, next.PGOptions); err != nil {
		return nil, fmt.Errorf("update pg_options: %w", err)
	}
	return ensureTrailingNewline(doc.Bytes()), nil
}

func applyOptionalStringField(doc *oneyaml.Document, ptr, curVal, nextVal string) error {
	if nextVal == curVal {
		return nil
	}
	if nextVal == "" {
		err := doc.Remove(ptr)
		if errors.Is(err, oneyaml.ErrNotFound) {
			return nil
		}
		return err
	}
	return doc.Set(ptr, nextVal)
}

func buildAfterRemove(l *LoadedConfig, idx int) ([]byte, error) {
	if len(bytes.TrimSpace(l.Raw)) == 0 {
		candidate := cloneConfig(l.Config)
		candidate.Instances = append(candidate.Instances[:idx], candidate.Instances[idx+1:]...)
		return marshalFresh(candidate)
	}
	doc, err := oneyaml.Parse(l.Raw)
	if err != nil {
		return nil, err
	}
	ptr := "/instances/" + strconv.Itoa(idx)
	if err := doc.Remove(ptr); err != nil {
		return nil, fmt.Errorf("remove instance at %s: %w", ptr, err)
	}
	return ensureTrailingNewline(doc.Bytes()), nil
}

func marshalFresh(cfg Config) ([]byte, error) {
	data, err := oneyaml.Marshal(cfg, oneyaml.Indent(2))
	if err != nil {
		return nil, fmt.Errorf("marshal config: %w", err)
	}
	return ensureTrailingNewline(data), nil
}

func ensureTrailingNewline(b []byte) []byte {
	if len(b) == 0 || b[len(b)-1] == '\n' {
		return b
	}
	out := make([]byte, len(b)+1)
	copy(out, b)
	out[len(b)] = '\n'
	return out
}

func cloneConfig(cfg Config) Config {
	out := cfg
	out.Instances = slices.Clone(cfg.Instances)
	return out
}

func writeValidatedAtomic(path string, data []byte) (Config, error) {
	cfg, err := ParseAndValidate(data)
	if err != nil {
		return Config{}, fmt.Errorf("refusing to write invalid config: %w", err)
	}

	dir := filepath.Dir(path)
	if err := ensureSecureDir(dir); err != nil {
		return Config{}, err
	}

	tmp, err := os.CreateTemp(dir, ".gcpg-config-*.yaml")
	if err != nil {
		return Config{}, fmt.Errorf("create temp config file: %w", err)
	}
	tmpPath := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return Config{}, fmt.Errorf("chmod temp config file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return Config{}, fmt.Errorf("write temp config file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return Config{}, fmt.Errorf("sync temp config file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return Config{}, fmt.Errorf("close temp config file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return Config{}, fmt.Errorf("rename temp config file: %w", err)
	}
	success = true
	return cfg, nil
}

func ensureSecureDir(dir string) error {
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
			return fmt.Errorf("create config directory %s: %w", shellquote.Sanitize(dir), mkErr)
		}
	}
	return validateParentDir(dir)
}

func withConfigLock(path string, fn func() error) error {
	dir := filepath.Dir(path)
	if err := ensureSecureDir(dir); err != nil {
		return err
	}
	root, err := openSecureParentDir(dir)
	if err != nil {
		return err
	}
	defer func() {
		_ = root.Close()
	}()

	lockName := "." + filepath.Base(path) + ".lock"
	lockFile, err := openLockFileInRoot(root, lockName)
	if err != nil {
		return fmt.Errorf("open config lock file %s: %w", shellquote.Sanitize(filepath.Join(dir, lockName)), err)
	}
	defer func() {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
	}()

	info, err := lockFile.Stat()
	if err != nil {
		return fmt.Errorf("stat config lock file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("config lock path %s is not a regular file", shellquote.Sanitize(filepath.Join(dir, lockName)))
	}
	if err := checkOwnerUID(info, filepath.Join(dir, lockName), false); err != nil {
		return err
	}
	if err := flockExclusive(int(lockFile.Fd())); err != nil {
		return fmt.Errorf("acquire config lock %s: %w", shellquote.Sanitize(filepath.Join(dir, lockName)), err)
	}
	return fn()
}

func openLockFileInRoot(root *os.Root, lockName string) (*os.File, error) {
	// Avoid calling openat(O_CREAT|O_NOFOLLOW) without O_EXCL concurrently:
	// macOS XNU can return spurious ENOENT when two threads/processes race to
	// create the same file via O_CREAT|O_NOFOLLOW (Go issue #83476).
	const maxAttempts = 8
	var lastErr error
	for range maxAttempts {
		f, err := root.OpenFile(lockName, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		f, createErr := root.OpenFile(lockName, os.O_CREATE|os.O_EXCL|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
		if createErr == nil {
			return f, nil
		}
		if errors.Is(createErr, os.ErrExist) {
			lastErr = createErr
			continue
		}
		return nil, createErr
	}
	return nil, lastErr
}

func flockExclusive(fd int) error {
	for {
		err := syscall.Flock(fd, syscall.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			return err
		}
	}
}

// FindConflict reports whether adding cand conflicts with an existing instance
// on "name" or on an identical (connection_uri, default_db_name, credentials_path, pg_options) tuple.
func FindConflict(cfg Config, cand Instance) (conflictField string, existing Instance, found bool) {
	for _, inst := range cfg.Instances {
		if inst.Name == cand.Name {
			return "name", inst, true
		}
	}
	parsed, err := uri.Parse(cand.ConnectionURI)
	if err != nil {
		return "", Instance{}, false
	}
	candKey := makeInstanceEndpointKey(parsed.String(), cand)
	for _, inst := range cfg.Instances {
		p, err := uri.Parse(inst.ConnectionURI)
		if err != nil {
			continue
		}
		if makeInstanceEndpointKey(p.String(), inst) == candKey {
			return "connection_uri", inst, true
		}
	}
	return "", Instance{}, false
}

// IsEmpty reports whether the loaded config has zero configured instances.
func (l *LoadedConfig) IsEmpty() bool {
	return !l.Exists || len(l.Config.Instances) == 0
}

// DisplayCreds returns "default" when empty, else the stored credentials_path.
func (i Instance) DisplayCreds() string {
	if strings.TrimSpace(i.CredentialsPath) == "" {
		return "default"
	}
	return i.CredentialsPath
}

// DisplayPGOptions returns "-" when empty, else the stored pg_options.
func (i Instance) DisplayPGOptions() string {
	if strings.TrimSpace(i.PGOptions) == "" {
		return "-"
	}
	return i.PGOptions
}
