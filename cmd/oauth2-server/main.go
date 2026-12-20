// Command oauth2-server runs the Go OAuth2 authorization server.
//
// It serves the OAuth 2.1 / OpenID Connect endpoints and supports operational
// subcommands: migrate (apply or inspect storage migrations), version /
// --version (print build metadata) and healthcheck (probe a /health endpoint),
// alongside rotate-key. Without a subcommand it validates configuration, opens
// storage and serves the HTTP API.
//
// Configuration is read from the environment; see internal/config.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/ianlintner/go-oauth2-server/internal/app"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "rotate-key":
			os.Exit(runRotateKey(os.Args[2:], os.Stdout, os.Stderr))
		case "migrate":
			os.Exit(runMigrate(os.Args[2:], os.Stdout, os.Stderr))
		case "version":
			os.Exit(runVersion(os.Args[2:], os.Stdout, os.Stderr))
		case "--version":
			os.Exit(runVersion(nil, os.Stdout, os.Stderr))
		case "healthcheck":
			os.Exit(runHealthcheck(os.Args[2:], os.Stdout, os.Stderr))
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := app.Main(ctx)
	stop()
	os.Exit(code)
}
