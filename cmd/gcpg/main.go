package main

import (
	"context"
	"os"

	"github.com/ryboe/gcpg/internal/cli"
	"github.com/ryboe/gcpg/internal/relay"
)

var (
	version = "dev"
	commit  = ""
	// relayImage optionally overrides relay.DefaultPinnedImage via -ldflags.
	relayImage = ""
)

func main() {
	if relayImage != "" {
		relay.DefaultPinnedImage = relayImage
	}
	app := cli.DefaultApp(version, commit)
	os.Exit(app.Run(context.Background(), os.Args[1:]))
}
