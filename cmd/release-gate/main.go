// Command release-gate emits a single JSON release readiness report.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/ianlintner/go-oauth2-server/internal/releasegate"
)

func main() {
	var o releasegate.Options
	flag.StringVar(&o.Mode, "mode", "", "required: rehearsal or tag")
	flag.StringVar(&o.Version, "version", "", "required: vMAJOR.MINOR.PATCH[-rc.N]")
	flag.StringVar(&o.Repo, "repo", ".", "repository directory")
	flag.StringVar(&o.SHA, "sha", "", "full commit SHA (default: HEAD)")
	flag.StringVar(&o.MainRef, "main-ref", "origin/main", "ancestry ref (falls back to local main)")
	flag.Bool("json", true, "emit the report as JSON (always enabled)")
	flag.Parse()
	if flag.NArg() != 0 || o.Version == "" || (o.Mode != "tag" && o.Mode != "rehearsal") {
		flag.Usage()
		os.Exit(2)
	}

	report := releasegate.Check(o)
	if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if !report.OK {
		os.Exit(1)
	}
}
