package gcp

import (
	"maps"
	"slices"
	"strings"

	"github.com/ryboe/gcpg/internal/shellquote"
)

// EnableAPICommand returns a sanitized copy-pasteable gcloud command to enable an API.
func EnableAPICommand(project, service string) string {
	return strings.Join([]string{
		"gcloud", "services", "enable",
		shellquote.Quote(service),
		shellquote.FormatFlag("--project", project),
	}, " ")
}

// GrantProjectRoleCommand returns a sanitized copy-pasteable gcloud command to
// grant a project-level IAM role.
func GrantProjectRoleCommand(project, member, role string) string {
	return strings.Join([]string{
		"gcloud", "projects", "add-iam-policy-binding",
		shellquote.Quote(project),
		shellquote.FormatFlag("--member", member),
		shellquote.FormatFlag("--role", role),
	}, " ")
}

// GrantCloudRunServiceRoleCommand returns a sanitized copy-pasteable gcloud
// command binding a role directly on a specific Cloud Run relay service.
func GrantCloudRunServiceRoleCommand(project, region, service, member, role string) string {
	return strings.Join([]string{
		"gcloud", "run", "services", "add-iam-policy-binding",
		shellquote.Quote(service),
		shellquote.FormatFlag("--project", project),
		shellquote.FormatFlag("--region", region),
		shellquote.FormatFlag("--member", member),
		shellquote.FormatFlag("--role", role),
	}, " ")
}

// CloudSQLIAMFlagFixCommand merges all existing Cloud SQL databaseFlags with
// cloudsql.iam_authentication=on, choosing an unused gcloud caret delimiter
// (^DELIM^) whenever any key or value contains a comma so production flags are
// never wiped or corrupted.
func CloudSQLIAMFlagFixCommand(project, instance string, existing []CloudSQLDatabaseFlag) (string, error) {
	merged := mergeCloudSQLFlags(existing, "cloudsql.iam_authentication", "on")
	flagArg, err := shellquote.FormatGCloudMapArg("--database-flags", merged)
	if err != nil {
		return "", err
	}
	return strings.Join([]string{
		"gcloud", "sql", "instances", "patch",
		shellquote.Quote(instance),
		shellquote.FormatFlag("--project", project),
		flagArg,
	}, " "), nil
}

func mergeCloudSQLFlags(existing []CloudSQLDatabaseFlag, key, value string) [][2]string {
	byName := make(map[string]string, len(existing)+1)
	for _, f := range existing {
		if f.Name != "" {
			byName[f.Name] = f.Value
		}
	}
	byName[key] = value
	return sortedFlagPairs(byName)
}

// AlloyDBIAMFlagFixCommand builds a sanitized copy-pasteable gcloud command to
// enable alloydb.iam_authentication=on while preserving existing flags.
func AlloyDBIAMFlagFixCommand(project, region, cluster, instance string, existing map[string]string) (string, error) {
	byName := make(map[string]string, len(existing)+1)
	for k, v := range existing {
		if k != "" {
			byName[k] = v
		}
	}
	byName["alloydb.iam_authentication"] = "on"

	flagArg, err := shellquote.FormatGCloudMapArg("--database-flags", sortedFlagPairs(byName))
	if err != nil {
		return "", err
	}
	return strings.Join([]string{
		"gcloud", "alloydb", "instances", "update",
		shellquote.Quote(instance),
		shellquote.FormatFlag("--cluster", cluster),
		shellquote.FormatFlag("--region", region),
		shellquote.FormatFlag("--project", project),
		flagArg,
	}, " "), nil
}

func sortedFlagPairs(byName map[string]string) [][2]string {
	pairs := make([][2]string, 0, len(byName))
	for _, k := range slices.Sorted(maps.Keys(byName)) {
		pairs = append(pairs, [2]string{k, byName[k]})
	}
	return pairs
}

// RelayCreateCommand returns a sanitized copy-pasteable `gcpg relay create` command.
func RelayCreateCommand(target string) string {
	return shellquote.FormatCommand("gcpg", "relay", "create", target)
}

// EnableServiceAccountCommand returns a sanitized copy-pasteable gcloud command
// to re-enable a disabled IAM service account.
func EnableServiceAccountCommand(project, email string) string {
	return strings.Join([]string{
		"gcloud", "iam", "service-accounts", "enable",
		shellquote.Quote(email),
		shellquote.FormatFlag("--project", project),
	}, " ")
}
