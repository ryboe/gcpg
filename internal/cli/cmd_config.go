package cli

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/ryboe/gcpg/internal/config"
	"github.com/ryboe/gcpg/internal/pgoptions"
	"github.com/ryboe/gcpg/internal/shellquote"
	"github.com/ryboe/gcpg/internal/tunnel"
	"github.com/ryboe/gcpg/internal/uri"
)

type configCmd struct {
	Add    addCmd    `cmd:"" help:"Add a PostgreSQL database instance to config.yaml."`
	Update updateCmd `cmd:"" help:"Update an existing instance in config.yaml."`
	Remove removeCmd `cmd:"" help:"Remove an instance from config.yaml."`
	List   listCmd   `cmd:"" help:"List configured database instances."`
}

type addCmd struct {
	Name            string `arg:"" help:"Friendly lowercase slug name for this database."`
	ConnectionURI   string `name:"connection-uri" required:"" help:"Cloud SQL (<project>:<region>:<instance>) or AlloyDB URI."`
	DBName          string `name:"db-name" help:"Optional default PostgreSQL database name (defaults to postgres)."`
	CredentialsPath string `name:"credentials-path" help:"Optional path to ADC or Service Account JSON (~ preserved)."`
	PGOptions       string `name:"pg-options" help:"Optional space-separated PostgreSQL GUC key=value options (e.g. 'default_transaction_read_only=on')."`
}

func (c *addCmd) Run(rc *runContext) error {
	loaded, err := rc.loadConfig()
	if err != nil {
		return err
	}
	if err := uri.ValidateFriendlyName(c.Name); err != nil {
		return err
	}
	parsed, err := uri.Parse(c.ConnectionURI)
	if err != nil {
		return err
	}
	canonURI := parsed.String()
	if c.PGOptions != "" {
		if _, err := pgoptions.Parse(c.PGOptions); err != nil {
			return err
		}
	}

	dbName := c.DBName
	if dbName == config.DefaultDBName {
		dbName = ""
	}
	inst := config.Instance{
		Name:            c.Name,
		ConnectionURI:   canonURI,
		DefaultDBName:   dbName,
		CredentialsPath: c.CredentialsPath,
		PGOptions:       c.PGOptions,
	}

	if field, existing, conflict := config.FindConflict(loaded.Config, inst); conflict {
		updateHint := formatEquivalentUpdateCmd(existing.Name, c.Name, canonURI, c.DBName, c.CredentialsPath, c.PGOptions)
		if field == "name" {
			return fmt.Errorf("an instance with name %q already exists; to modify it, run:\n  %s",
				c.Name, updateHint)
		}
		return fmt.Errorf("an instance with connection_uri %q, default_db_name %q, credentials_path %s, and pg_options %s already exists (%s); specify a different --db-name, --credentials-path, or --pg-options, or to modify it, run:\n  %s",
			canonURI, inst.EffectiveDBName(), inst.DisplayCreds(), inst.DisplayPGOptions(), existing.Name, updateHint)
	}
	created, err := loaded.AddInstance(inst)
	if err != nil {
		return err
	}
	if created {
		_, _ = fmt.Fprintf(rc.app.Stdout, "Created %s and added %q (%s)\n", loaded.Path, inst.Name, inst.ConnectionURI)
	} else {
		_, _ = fmt.Fprintf(rc.app.Stdout, "Added %q (%s) to %s\n", inst.Name, inst.ConnectionURI, loaded.Path)
	}
	return nil
}

func formatEquivalentUpdateCmd(existingName, name, connURI, dbName, credsPath, pgOpts string) string {
	parts := []string{"gcpg", "config", "update", shellquote.Quote(existingName)}
	if name != "" && name != existingName {
		parts = append(parts, shellquote.FormatFlag("--name", name))
	}
	if connURI != "" {
		parts = append(parts, shellquote.FormatFlag("--connection-uri", connURI))
	}
	if dbName != "" {
		parts = append(parts, shellquote.FormatFlag("--db-name", dbName))
	}
	if credsPath != "" {
		parts = append(parts, shellquote.FormatFlag("--credentials-path", credsPath))
	}
	if pgOpts != "" {
		parts = append(parts, shellquote.FormatFlag("--pg-options", pgOpts))
	}
	return strings.Join(parts, " ")
}

type updateCmd struct {
	Target          string  `arg:"" help:"Existing instance friendly name or connection URI."`
	Name            *string `name:"name" help:"New friendly name."`
	ConnectionURI   *string `name:"connection-uri" help:"New Cloud SQL or AlloyDB connection URI."`
	DBName          *string `name:"db-name" help:"New default database name (empty string resets to postgres)."`
	CredentialsPath *string `name:"credentials-path" help:"New credentials path (empty string resets to default ADC)."`
	PGOptions       *string `name:"pg-options" help:"New space-separated PostgreSQL GUC key=value options (empty string clears)."`
}

func (c *updateCmd) Run(rc *runContext) error {
	loaded, err := rc.loadConfig()
	if err != nil {
		return err
	}
	if _, _, err := loaded.Config.FindByTarget(c.Target); err != nil {
		if errors.Is(err, config.ErrTargetNotFound) {
			addHint := formatEquivalentAddCmd(c.Target, c.Name, c.ConnectionURI, c.DBName, c.CredentialsPath, c.PGOptions)
			return fmt.Errorf("instance %q not found in %s; to add it, run:\n  %s", c.Target, loaded.Path, addHint)
		}
		return err
	}

	changed, updated, err := loaded.UpdateInstance(c.Target, config.UpdatePatch{
		Name:            c.Name,
		ConnectionURI:   c.ConnectionURI,
		DBName:          c.DBName,
		CredentialsPath: c.CredentialsPath,
		PGOptions:       c.PGOptions,
	})
	if err != nil {
		return err
	}
	if !changed {
		_, _ = fmt.Fprintf(rc.app.Stdout, "No update needed for %q\n", updated.Name)
		return nil
	}
	_, _ = fmt.Fprintf(rc.app.Stdout, "Updated %q (%s) in %s\n", updated.Name, updated.ConnectionURI, loaded.Path)
	return nil
}

func formatEquivalentAddCmd(target string, name, connURI, dbName, credsPath, pgOpts *string) string {
	n := "<name>"
	u := "<connection-uri>"
	if uri.IsRawURI(target) {
		u = target
	} else {
		n = target
	}
	if name != nil && *name != "" {
		n = *name
	}
	if connURI != nil && *connURI != "" {
		u = *connURI
	}
	parts := []string{
		"gcpg", "config", "add",
		shellquote.Quote(n),
		shellquote.FormatFlag("--connection-uri", u),
	}
	if dbName != nil && *dbName != "" {
		parts = append(parts, shellquote.FormatFlag("--db-name", *dbName))
	}
	if credsPath != nil && *credsPath != "" {
		parts = append(parts, shellquote.FormatFlag("--credentials-path", *credsPath))
	}
	if pgOpts != nil && *pgOpts != "" {
		parts = append(parts, shellquote.FormatFlag("--pg-options", *pgOpts))
	}
	return strings.Join(parts, " ")
}

type removeCmd struct {
	Target   string `arg:"" help:"Instance friendly name or connection URI to remove."`
	IfExists bool   `name:"if-exists" help:"Succeed as a no-op if the target does not exist in config.yaml."`
}

func (c *removeCmd) Run(rc *runContext) error {
	loaded, err := rc.loadConfig()
	if err != nil {
		return err
	}
	removed, err := loaded.RemoveInstance(c.Target)
	if err != nil {
		if errors.Is(err, config.ErrTargetNotFound) {
			if c.IfExists {
				_, _ = fmt.Fprintf(rc.app.Stdout, "Instance %q not found in %s (nothing to remove)\n", c.Target, loaded.Path)
				return nil
			}
			return fmt.Errorf("instance %q not found in %s", c.Target, loaded.Path)
		}
		return err
	}
	_, _ = fmt.Fprintf(rc.app.Stdout, "Removed %q (%s) from %s\n", removed.Name, removed.ConnectionURI, loaded.Path)
	return nil
}

type listCmd struct {
	JSON bool `name:"json" help:"Output JSON array."`
}

type listItemJSON struct {
	Name            string `json:"name"`
	Type            string `json:"type"`
	Project         string `json:"project"`
	Region          string `json:"region"`
	Cluster         string `json:"cluster"`
	Instance        string `json:"instance"`
	DefaultDBName   string `json:"default_db_name"`
	CredentialsPath string `json:"credentials_path"`
	PGOptions       string `json:"pg_options"`
	ProxyPort       int    `json:"proxy_port"`
}

func (c *listCmd) Run(rc *runContext) error {
	loaded, err := rc.loadConfig()
	if err != nil {
		return err
	}
	if loaded.IsEmpty() {
		hint := fmt.Sprintf("No instances configured in %s. Run `gcpg config add <name> --connection-uri=<uri>` to add one.", loaded.Path)
		return writeEmptyList(rc.app, c.JSON, listHeaders(), hint)
	}

	items := make([]listItemJSON, 0, len(loaded.Config.Instances))
	rows := make([][]string, 0, len(loaded.Config.Instances))
	for _, inst := range loaded.Config.Instances {
		parsed, err := uri.Parse(inst.ConnectionURI)
		if err != nil {
			return err
		}
		canonOpts, err := pgoptions.Canonical(inst.PGOptions)
		if err != nil {
			return err
		}
		proxyPort := tunnel.DefaultProxyPort(parsed.String(), inst.EffectiveDBName(), config.CanonicalCredentialsPath(inst.CredentialsPath), canonOpts)
		items = append(items, listItemJSON{
			Name:            inst.Name,
			Type:            string(parsed.Type),
			Project:         parsed.Project,
			Region:          parsed.Region,
			Cluster:         parsed.Cluster,
			Instance:        parsed.Instance,
			DefaultDBName:   inst.EffectiveDBName(),
			CredentialsPath: inst.CredentialsPath,
			PGOptions:       inst.PGOptions,
			ProxyPort:       proxyPort,
		})
		clusterCell := parsed.Cluster
		if clusterCell == "" {
			clusterCell = "-"
		}
		rows = append(rows, []string{
			inst.Name,
			string(parsed.Type),
			parsed.Project,
			parsed.Region,
			clusterCell,
			parsed.Instance,
			inst.EffectiveDBName(),
			inst.DisplayCreds(),
			inst.DisplayPGOptions(),
			strconv.Itoa(proxyPort),
		})
	}
	if c.JSON {
		return writeJSON(rc.app.Stdout, items)
	}
	return writeTable(rc.app.Stdout, listHeaders(), rows)
}

func listHeaders() []string {
	return []string{"NAME", "TYPE", "PROJECT", "REGION", "CLUSTER", "INSTANCE", "DB", "CREDS", "PG_OPTIONS", "PROXY_PORT"}
}
