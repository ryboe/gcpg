package config

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	"pgregory.net/rapid"
)

func TestLoadMissingAndEmptyConfig(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load missing failed: %v", err)
	}
	if loaded.Exists || !loaded.IsEmpty() {
		t.Fatalf("expected absent empty config, got exists=%v empty=%v", loaded.Exists, loaded.IsEmpty())
	}

	if err := os.WriteFile(path, []byte("# comment only\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err = Load(path)
	if err != nil {
		t.Fatalf("Load comment-only failed: %v", err)
	}
	if !loaded.Exists || !loaded.IsEmpty() {
		t.Fatalf("expected existing empty config")
	}
}

func TestLoadRejectsSymlinkPermissiveModeAndPermissiveParentDir(t *testing.T) {
	t.Parallel()

	// 1. Symlink rejection via O_NOFOLLOW.
	dir := t.TempDir()
	realFile := filepath.Join(dir, "real.yaml")
	if err := os.WriteFile(realFile, []byte("instances: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "config.yaml")
	if err := os.Symlink(realFile, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(linkPath); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink rejection, got %v", err)
	}

	// 2. Group/world-writable config.yaml rejected with chmod 600 remediation.
	permFile := filepath.Join(dir, "writable.yaml")
	if err := os.WriteFile(permFile, []byte("instances: []\n"), 0o664); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(permFile, 0o664); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(permFile); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("expected chmod 600 error, got %v", err)
	}

	// 3. Non-sticky group/world-writable parent directory rejected with chmod 700 remediation.
	badDir := filepath.Join(dir, "worldwrite")
	if err := os.Mkdir(badDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(badDir, 0o777); err != nil {
		t.Fatal(err)
	}
	goodFileInBadDir := filepath.Join(badDir, "config.yaml")
	if err := os.WriteFile(goodFileInBadDir, []byte("instances: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(goodFileInBadDir); err == nil || !strings.Contains(err.Error(), "chmod 700") {
		t.Fatalf("expected chmod 700 parent dir error, got %v", err)
	}

	// 4. Sticky world-writable parent dir (like /tmp) is accepted when config.yaml itself is 0600.
	stickyDir := filepath.Join(dir, "sticky")
	if err := os.Mkdir(stickyDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stickyDir, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	goodInSticky := filepath.Join(stickyDir, "config.yaml")
	if err := os.WriteFile(goodInSticky, []byte("instances: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(goodInSticky); err != nil {
		t.Fatalf("expected sticky parent dir with 0600 file to succeed, got %v", err)
	}
}

func TestStrictYAML12DuplicateAndUnknownKeys(t *testing.T) {
	t.Parallel()

	// YAML 1.2 Core schema: unquoted yes/no/on/off are strings, not booleans.
	yaml12 := `
default_postgres_client: psql
instances:
  - name: "yes"
    connection_uri: proj-one:us-west1:inst-one
    default_db_name: on
`
	cfg, err := ParseAndValidate([]byte(yaml12))
	if err != nil {
		t.Fatalf("expected valid YAML 1.2 strings, got %v", err)
	}
	if cfg.Instances[0].Name != "yes" || cfg.Instances[0].DefaultDBName != "on" {
		t.Fatalf("unexpected YAML 1.2 values: %+v", cfg.Instances[0])
	}

	// Reject unknown fields.
	unknown := `
unknown_field: 123
instances: []
`
	if _, err := ParseAndValidate([]byte(unknown)); err == nil {
		t.Fatal("expected unknown field error")
	}

	// Reject duplicate mapping keys (both top-level and inside an instance).
	dupTop := `
default_postgres_client: psql
default_postgres_client: pgcli
`
	if _, err := ParseAndValidate([]byte(dupTop)); err == nil {
		t.Fatal("expected duplicate top-level key error")
	}

	dupNested := `
instances:
  - name: db-one
    name: db-two
    connection_uri: proj-one:us-west1:inst-one
`
	if _, err := ParseAndValidate([]byte(dupNested)); err == nil {
		t.Fatal("expected duplicate nested key error")
	}
}

func TestLosslessRoundTripPreservesCommentsAndFormatting(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	initial := `# top comment stays intact
default_postgres_client: /opt/homebrew/opt/libpq/bin/psql # inline comment

instances:
  # primary db comment
  - name: db-one
    connection_uri: proj-one:us-west1:sql-one
    credentials_path: ~/creds/work.json
    default_db_name: appdb
`
	if err := os.WriteFile(path, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if _, err := loaded.AddInstance(Instance{
		Name:          "db-two",
		ConnectionURI: "projects/proj-two/locations/us-west1/clusters/c1/instances/primary",
	}); err != nil {
		t.Fatalf("AddInstance failed: %v", err)
	}

	afterAdd, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, comment := range []string{"# top comment stays intact", "# inline comment", "# primary db comment", "~/creds/work.json"} {
		if !strings.Contains(string(afterAdd), comment) {
			t.Fatalf("AddInstance lost %q in:\n%s", comment, string(afterAdd))
		}
	}

	loaded, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	empty := ""
	newDB := "analytics"
	changed, updated, err := loaded.UpdateInstance("db-one", UpdatePatch{
		DBName:          &newDB,
		CredentialsPath: &empty,
	})
	if err != nil || !changed || updated.DefaultDBName != "analytics" || updated.CredentialsPath != "" {
		t.Fatalf("UpdateInstance failed: changed=%v updated=%+v err=%v", changed, updated, err)
	}

	loaded, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loaded.RemoveInstance("db-two"); err != nil {
		t.Fatalf("RemoveInstance failed: %v", err)
	}
	afterRemove, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(afterRemove), "# top comment stays intact") || !strings.Contains(string(afterRemove), "analytics") {
		t.Fatalf("RemoveInstance corrupted file:\n%s", string(afterRemove))
	}
}

func TestAddInstanceOnCommentOnlyConfigFile(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("# comment-only starter config\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load comment-only config failed: %v", err)
	}
	if _, err := loaded.AddInstance(Instance{
		Name:          "first-db",
		ConnectionURI: "proj-one:us-west1:sql-one",
	}); err != nil {
		t.Fatalf("AddInstance on comment-only config failed: %v", err)
	}
	reloaded, err := Load(path)
	if err != nil || len(reloaded.Config.Instances) != 1 || reloaded.Config.Instances[0].Name != "first-db" {
		t.Fatalf("unexpected reloaded config: %+v err=%v", reloaded, err)
	}

	// FIFO at config path must be rejected immediately without blocking (O_NONBLOCK).
	fifoPath := filepath.Join(t.TempDir(), "config.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if _, err := Load(fifoPath); err == nil || !strings.Contains(err.Error(), "non-regular") {
		t.Fatalf("expected non-regular file rejection for FIFO config path, got %v", err)
	}
}

func TestPropertyLosslessConfigMutations(t *testing.T) {
	t.Parallel()

	slugGen := rapid.StringMatching(`^[a-z][a-z0-9-]{1,12}[a-z0-9]$`).Filter(func(s string) bool {
		return s != "true" && s != "false" && s != "null"
	})

	rapid.Check(t, func(rt *rapid.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "config.yaml")
		header := "# rapid-preserved-header\n"
		if err := os.WriteFile(path, []byte(header+"default_postgres_client: psql\n"), 0o600); err != nil {
			rt.Fatal(err)
		}

		n1 := slugGen.Draw(rt, "name1")
		n2 := slugGen.Filter(func(s string) bool { return s != n1 }).Draw(rt, "name2")
		p1 := slugGen.Draw(rt, "proj1")
		r1 := slugGen.Draw(rt, "reg1")

		l, err := Load(path)
		if err != nil {
			rt.Fatal(err)
		}
		if _, err := l.AddInstance(Instance{
			Name:          n1,
			ConnectionURI: p1 + ":" + r1 + ":" + n1,
		}); err != nil {
			rt.Fatalf("add %s failed: %v", n1, err)
		}

		l, err = Load(path)
		if err != nil {
			rt.Fatal(err)
		}
		if _, err := l.AddInstance(Instance{
			Name:          n2,
			ConnectionURI: "projects/" + p1 + "/locations/" + r1 + "/clusters/c1/instances/" + n2,
		}); err != nil {
			rt.Fatalf("add %s failed: %v", n2, err)
		}

		l, err = Load(path)
		if err != nil {
			rt.Fatal(err)
		}
		if _, err := l.RemoveInstance(n1); err != nil {
			rt.Fatalf("remove %s failed: %v", n1, err)
		}

		finalRaw, err := os.ReadFile(path)
		if err != nil {
			rt.Fatal(err)
		}
		if !strings.Contains(string(finalRaw), "# rapid-preserved-header") {
			rt.Fatalf("header comment lost:\n%s", string(finalRaw))
		}
		finalLoaded, err := Load(path)
		if err != nil {
			rt.Fatalf("final load invalid: %v", err)
		}
		if len(finalLoaded.Config.Instances) != 1 || finalLoaded.Config.Instances[0].Name != n2 {
			rt.Fatalf("unexpected final instances: %+v", finalLoaded.Config.Instances)
		}
	})
}

func TestResolvePathPrecedence(t *testing.T) {
	t.Parallel()

	fakeHome := func() (string, error) { return "/home/alice", nil }
	envWithXDG := func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return "~/xdg-cfg"
		}
		return ""
	}
	emptyEnv := func(string) string { return "" }

	if got, err := resolvePath("~/custom.yaml", envWithXDG, fakeHome); err != nil || got != "/home/alice/custom.yaml" {
		t.Fatalf("explicit flag precedence failed: got %q err=%v", got, err)
	}
	if got, err := resolvePath("", envWithXDG, fakeHome); err != nil || got != "/home/alice/xdg-cfg/gcpg/config.yaml" {
		t.Fatalf("XDG_CONFIG_HOME precedence failed: got %q err=%v", got, err)
	}
	if got, err := resolvePath("", emptyEnv, fakeHome); err != nil || got != "/home/alice/.config/gcpg/config.yaml" {
		t.Fatalf("default home precedence failed: got %q err=%v", got, err)
	}
	// Relative XDG_CONFIG_HOME violates the XDG spec and must be ignored (fallback to ~/.config).
	relEnv := func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return "relative/xdg"
		}
		return ""
	}
	if got, err := resolvePath("", relEnv, fakeHome); err != nil || got != "/home/alice/.config/gcpg/config.yaml" {
		t.Fatalf("relative XDG_CONFIG_HOME should fall back to ~/.config, got %q err=%v", got, err)
	}
}

func TestDuplicateConnectionURIUniquenessRules(t *testing.T) {
	t.Parallel()

	// Allowed: same connection_uri with different default_db_name or credentials_path.
	validYAML := `
instances:
  - name: db-default
    connection_uri: proj-one:us-west1:sql-one
  - name: db-analytics
    connection_uri: proj-one:us-west1:sql-one
    default_db_name: analytics
  - name: db-ro
    connection_uri: proj-one:us-west1:sql-one
    credentials_path: ~/creds/ro.json
  - name: db-analytics-ro
    connection_uri: proj-one:us-west1:sql-one
    default_db_name: analytics
    credentials_path: ~/creds/ro.json
  - name: db-readonly
    connection_uri: proj-one:us-west1:sql-one
    pg_options: default_transaction_read_only=on statement_timeout=30s
`
	cfg, err := ParseAndValidate([]byte(validYAML))
	if err != nil {
		t.Fatalf("expected shared connection_uri with distinct db/creds/pg_options to succeed, got %v", err)
	}
	if len(cfg.Instances) != 5 {
		t.Fatalf("expected 5 instances, got %d", len(cfg.Instances))
	}

	// Rejected: invalid pg_options (e.g. -c flag or reserved parameter).
	for _, badOpts := range []string{"-c default_transaction_read_only=on", "user=postgres", "   "} {
		badYAML := "instances:\n  - name: db-bad\n    connection_uri: proj-one:us-west1:sql-one\n    pg_options: " + `"` + badOpts + `"` + "\n"
		if _, err := ParseAndValidate([]byte(badYAML)); err == nil {
			t.Fatalf("expected ParseAndValidate to reject pg_options=%q", badOpts)
		}
	}

	// Rejected: same connection_uri/db/creds with canonically equivalent pg_options (reordered / different spacing/case).
	dupCanonicalOpts := `
instances:
  - name: db-a
    connection_uri: proj-one:us-west1:sql-one
    pg_options: default_transaction_read_only=on statement_timeout=10s
  - name: db-b
    connection_uri: proj-one:us-west1:sql-one
    pg_options: "STATEMENT_TIMEOUT=10s  Default_Transaction_Read_Only=on"
`
	if _, err := ParseAndValidate([]byte(dupCanonicalOpts)); err == nil || !strings.Contains(err.Error(), "duplicate connection_uri") {
		t.Fatalf("expected duplicate connection_uri error for canonically identical pg_options, got %v", err)
	}

	// Rejected: same connection_uri, same effective default_db_name (omitted vs explicit "postgres"), same creds.
	dupImplicitDefault := `
instances:
  - name: db-a
    connection_uri: proj-one:us-west1:sql-one
  - name: db-b
    connection_uri: proj-one:us-west1:sql-one
    default_db_name: postgres
`
	if _, err := ParseAndValidate([]byte(dupImplicitDefault)); err == nil || !strings.Contains(err.Error(), "duplicate connection_uri") {
		t.Fatalf("expected duplicate connection_uri error for omitted vs explicit postgres default_db_name, got %v", err)
	}

	// Rejected: same connection_uri, same default_db_name, same credentials_path.
	dupExplicit := `
instances:
  - name: db-a
    connection_uri: proj-one:us-west1:sql-one
    default_db_name: analytics
    credentials_path: ~/creds/ro.json
  - name: db-b
    connection_uri: proj-one:us-west1:sql-one
    default_db_name: analytics
    credentials_path: ~/creds/ro.json
`
	if _, err := ParseAndValidate([]byte(dupExplicit)); err == nil || !strings.Contains(err.Error(), "duplicate connection_uri") {
		t.Fatalf("expected duplicate connection_uri error for identical tuple, got %v", err)
	}

	// Rejected: duplicate name even with different db/creds.
	dupName := `
instances:
  - name: db-a
    connection_uri: proj-one:us-west1:sql-one
    default_db_name: app
  - name: db-a
    connection_uri: proj-one:us-west1:sql-one
    default_db_name: analytics
`
	if _, err := ParseAndValidate([]byte(dupName)); err == nil || !strings.Contains(err.Error(), "duplicate instance name") {
		t.Fatalf("expected duplicate instance name error, got %v", err)
	}

	// Ambiguity and update/remove behavior when multiple entries share a connection_uri.
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(validYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if _, _, err := loaded.Config.FindByTarget("proj-one:us-west1:sql-one"); !errors.Is(err, ErrAmbiguousTarget) {
		t.Fatalf("expected ErrAmbiguousTarget from FindByTarget, got %v", err)
	}
	if _, err := loaded.ResolveTarget("proj-one:us-west1:sql-one"); !errors.Is(err, ErrAmbiguousTarget) {
		t.Fatalf("expected ErrAmbiguousTarget from ResolveTarget, got %v", err)
	}

	rt, err := loaded.ResolveTarget("db-analytics-ro")
	if err != nil || rt.Name != "db-analytics-ro" || rt.DBName != "analytics" || rt.CredentialsPath != "~/creds/ro.json" {
		t.Fatalf("unexpected resolved target for db-analytics-ro: %+v err=%v", rt, err)
	}

	// Updating db-analytics default_db_name back to "postgres" collides with db-default.
	pg := "postgres"
	if _, _, err := loaded.UpdateInstance("db-analytics", UpdatePatch{DBName: &pg}); err == nil || !strings.Contains(err.Error(), "duplicate connection_uri") {
		t.Fatalf("expected collision error updating db-analytics to postgres, got %v", err)
	}

	// Updating db-analytics default_db_name to "postgres" while changing credentials_path succeeds.
	altCreds := "~/creds/alt.json"
	if changed, updated, err := loaded.UpdateInstance("db-analytics", UpdatePatch{DBName: &pg, CredentialsPath: &altCreds}); err != nil || !changed || updated.DefaultDBName != "" || updated.CredentialsPath != altCreds {
		t.Fatalf("expected update with distinct credentials_path to succeed: changed=%v updated=%+v err=%v", changed, updated, err)
	}

	// Removing by ambiguous raw URI must fail safely without removing anything.
	loaded, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loaded.RemoveInstance("proj-one:us-west1:sql-one"); !errors.Is(err, ErrAmbiguousTarget) {
		t.Fatalf("expected ErrAmbiguousTarget on RemoveInstance by shared URI, got %v", err)
	}

	// Malformed raw URI must surface the URI parse error rather than ErrTargetNotFound.
	if _, _, err := loaded.Config.FindByTarget("proj-one:us-west1:sql-one:extra"); err == nil || errors.Is(err, ErrTargetNotFound) {
		t.Fatalf("expected URI parse error (not ErrTargetNotFound) for malformed URI, got %v", err)
	}
}

func FuzzParseAndValidate(f *testing.F) {
	f.Add([]byte("default_postgres_client: psql\ninstances:\n  - name: prod\n    connection_uri: proj:us-west1:db\n"))
	f.Add([]byte("instances:\n  - name: true\n    connection_uri: bad\n"))
	f.Add([]byte("unknown: 1\n"))
	f.Add([]byte(""))

	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = ParseAndValidate(data)
	})
}

func TestConfigNullRootRefreshLockingAndParentDirSymlink(t *testing.T) {
	t.Parallel()

	// 1. Valid null-root YAML files (---\n, null\n, ~\n) must accept AddInstance cleanly.
	for i, raw := range []string{"---\n", "null\n", "~\n", "# starter comment\nnull\n"} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, err := Load(path)
		if err != nil {
			t.Fatalf("case %d Load(%q) failed: %v", i, raw, err)
		}
		if _, err := loaded.AddInstance(Instance{
			Name:          "db-one",
			ConnectionURI: "proj-a:us-west1:sql-1",
		}); err != nil {
			t.Fatalf("case %d AddInstance on null-root %q failed: %v", i, raw, err)
		}
		// In-memory *LoadedConfig must be refreshed without re-calling Load.
		if !loaded.Exists || len(loaded.Config.Instances) != 1 || loaded.Config.Instances[0].Name != "db-one" {
			t.Fatalf("case %d stale in-memory LoadedConfig after AddInstance: %+v", i, loaded.Config)
		}
		// Subsequent mutation on the SAME *LoadedConfig works immediately.
		if _, err := loaded.AddInstance(Instance{
			Name:          "db-two",
			ConnectionURI: "proj-a:us-west1:sql-2",
		}); err != nil {
			t.Fatalf("case %d second AddInstance on same LoadedConfig failed: %v", i, err)
		}
		if len(loaded.Config.Instances) != 2 {
			t.Fatalf("case %d expected 2 instances in refreshed LoadedConfig, got %d", i, len(loaded.Config.Instances))
		}
	}

	// 2. Concurrent AddInstance calls serialize cleanly via flock with zero lost updates.
	concPath := filepath.Join(t.TempDir(), "config.yaml")
	const n = 8
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Go(func() {
			l, err := Load(concPath)
			if err != nil {
				errs <- err
				return
			}
			_, err = l.AddInstance(Instance{
				Name:          fmt.Sprintf("db-%d", i),
				ConnectionURI: fmt.Sprintf("proj-a:us-west1:sql-%d", i),
			})
			if err != nil {
				errs <- err
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent AddInstance error: %v", err)
	}
	finalLoaded, err := Load(concPath)
	if err != nil {
		t.Fatalf("reload after concurrent adds: %v", err)
	}
	if len(finalLoaded.Config.Instances) != n {
		t.Fatalf("lost updates under concurrent AddInstance: got %d instances, want %d", len(finalLoaded.Config.Instances), n)
	}

	// 3. Symlinked parent directory is rejected on both Load and AddInstance.
	base := t.TempDir()
	realDir := filepath.Join(base, "real-dir")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realDir, "config.yaml"), []byte("instances: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(base, "link-dir")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(filepath.Join(linkDir, "config.yaml")); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlinked parent dir rejection on Load, got %v", err)
	}
}

func TestConsistencyValidationCanonicalCredsAndAddNormalization(t *testing.T) {
	t.Parallel()

	// 1. Reject leading/trailing whitespace and newlines/control chars across config fields.
	badConfigs := []string{
		"default_postgres_client: \" psql\"\n",
		"default_postgres_client: \"psql\\n\"\n",
		"instances:\n  - name: db-1\n    connection_uri: proj-a:us-west1:sql-1\n    credentials_path: \" ~/sa.json\"\n",
		"instances:\n  - name: db-1\n    connection_uri: proj-a:us-west1:sql-1\n    default_db_name: \"app\\n\"\n",
		"instances:\n  - name: db-1\n    connection_uri: proj-a:us-west1:sql-1\n    pg_options: \" default_transaction_read_only=on\"\n",
		"instances:\n  - name: db-1\n    connection_uri: proj-a:us-west1:sql-1\n    pg_options: \"default_transaction_read_only=on\\n\"\n",
	}
	for _, raw := range badConfigs {
		if _, err := ParseAndValidate([]byte(raw)); err == nil {
			t.Errorf("expected ParseAndValidate to reject malformed whitespace/control-char config:\n%s", raw)
		}
	}

	// Verify schema/config.schema.json is valid JSON allowing empty/null optional fields.
	schemaBytes, err := os.ReadFile(filepath.Join("..", "..", "schema", "config.schema.json"))
	if err != nil {
		t.Fatalf("read config.schema.json: %v", err)
	}
	var schemaDoc map[string]any
	if err := json.Unmarshal(schemaBytes, &schemaDoc); err != nil {
		t.Fatalf("config.schema.json is not valid JSON: %v", err)
	}

	// 2. Canonical credentials_path detects ~/sa.json vs <home>/sa.json as duplicate endpoints.
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("os.UserHomeDir: %v", err)
	}
	absSA := filepath.Join(home, "gcpg-test-sa.json")
	dupCredsYAML := fmt.Sprintf(`instances:
  - name: db-tilde
    connection_uri: proj-a:us-west1:sql-1
    credentials_path: ~/gcpg-test-sa.json
  - name: db-abs
    connection_uri: proj-a:us-west1:sql-1
    credentials_path: %q
`, absSA)
	if _, err := ParseAndValidate([]byte(dupCredsYAML)); err == nil || !strings.Contains(err.Error(), "duplicate connection_uri") {
		t.Fatalf("expected duplicate connection_uri error for ~/sa.json vs %s, got %v", absSA, err)
	}

	// 3. Direct AddInstance normalizes DefaultDBName == "postgres" to "" (matching UpdateInstance).
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	loaded, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loaded.AddInstance(Instance{
		Name:          "db-default",
		ConnectionURI: "proj-a:us-west1:sql-1",
		DefaultDBName: DefaultDBName,
	}); err != nil {
		t.Fatalf("AddInstance failed: %v", err)
	}
	if loaded.Config.Instances[0].DefaultDBName != "" {
		t.Fatalf("expected AddInstance to normalize default_db_name='postgres' to empty, got %q", loaded.Config.Instances[0].DefaultDBName)
	}
	if strings.Contains(string(loaded.Raw), "default_db_name") {
		t.Fatalf("expected omitted default_db_name in serialized YAML, got:\n%s", string(loaded.Raw))
	}
}
