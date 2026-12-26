package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ResolvePath resolves the active config.yaml path using the precedence:
// 1. Explicit --config flag (~ expanded)
// 2. $XDG_CONFIG_HOME/gcpg/config.yaml if XDG_CONFIG_HOME is set
// 3. ~/.config/gcpg/config.yaml otherwise.
func ResolvePath(explicitFlag string) (string, error) {
	return resolvePath(explicitFlag, os.Getenv, os.UserHomeDir)
}

func resolvePath(explicitFlag string, getenv func(string) string, userHome func() (string, error)) (string, error) {
	if explicitFlag != "" {
		return expandHome(explicitFlag, userHome)
	}
	if xdg := getenv("XDG_CONFIG_HOME"); xdg != "" {
		base, err := expandHome(xdg, userHome)
		if err != nil {
			return "", err
		}
		if filepath.IsAbs(base) {
			return filepath.Join(base, "gcpg", "config.yaml"), nil
		}
	}
	home, err := userHome()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".config", "gcpg", "config.yaml"), nil
}

// ExpandHome expands a leading "~" or "~/" to the user's home directory.
func ExpandHome(path string) (string, error) {
	return expandHome(path, os.UserHomeDir)
}

func expandHome(path string, userHome func() (string, error)) (string, error) {
	if path == "~" {
		return userHome()
	}
	if strings.HasPrefix(path, "~/") {
		home, err := userHome()
		if err != nil {
			return "", fmt.Errorf("expand home directory in %q: %w", path, err)
		}
		return filepath.Join(home, path[2:]), nil
	}
	return path, nil
}
