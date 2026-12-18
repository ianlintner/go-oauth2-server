package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/jwt"
)

// runRotateKey implements `oauth2-server rotate-key`. Exit codes: 0 success,
// 2 usage/bounds errors, 1 file/crypto errors.
func runRotateKey(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rotate-key", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyFile := fs.String("key-file", "", "path to the signing key or v1 JSON keyring")
	grace := fs.Duration("grace", 24*time.Hour, "retirement grace period (0s revokes immediately)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "rotate-key: unexpected arguments: %v\n", fs.Args())
		return 2
	}
	if *keyFile == "" {
		*keyFile = os.Getenv("OAUTH2_SIGNING_KEY_FILE")
	}
	if *keyFile == "" {
		fmt.Fprintln(stderr, "rotate-key: --key-file or OAUTH2_SIGNING_KEY_FILE is required")
		return 2
	}
	if *grace < 0 || *grace > jwt.MaxRotationGrace {
		fmt.Fprintf(stderr, "rotate-key: --grace must be between 0s and %v\n", jwt.MaxRotationGrace)
		return 2
	}
	res, err := jwt.RotateKeyFile(*keyFile, "RS256", *grace)
	if err != nil {
		fmt.Fprintf(stderr, "rotate-key: %v\n", err)
		return 1
	}
	out := struct {
		NewKID      string     `json:"new_kid"`
		PreviousKID string     `json:"previous_kid"`
		RetireAt    *time.Time `json:"retire_at"`
	}{res.NewKID, res.PreviousKID, res.RetireAt}
	raw, err := json.Marshal(out)
	if err != nil {
		fmt.Fprintf(stderr, "rotate-key: encode result: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, string(raw))
	return 0
}
