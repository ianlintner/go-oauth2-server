// Package buildinfo exposes the version, commit and build date injected by the
// linker at build time (see the -ldflags documented below), falling back to
// "dev"/"unknown" so development builds remain identifiable.
package buildinfo

import "runtime"

// Version, Commit and Date are overridden at build time via:
//
//	-ldflags "-s -w \
//	  -X github.com/ianlintner/go-oauth2-server/internal/buildinfo.Version=${VERSION} \
//	  -X github.com/ianlintner/go-oauth2-server/internal/buildinfo.Commit=${COMMIT} \
//	  -X github.com/ianlintner/go-oauth2-server/internal/buildinfo.Date=${DATE}"
var (
	Version = "dev"
	Commit  = "unknown"
	Date    = "unknown"
)

// String renders the build metadata on one line, including the Go runtime
// version the binary was built with.
func String() string {
	return "version=" + Version + " commit=" + Commit + " date=" + Date + " go=" + runtime.Version()
}
