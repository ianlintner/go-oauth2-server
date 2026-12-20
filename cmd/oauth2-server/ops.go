package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/buildinfo"
)

// runVersion implements `oauth2-server version` and `oauth2-server --version`.
func runVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "version: unexpected arguments: %v\n", fs.Args())
		return 2
	}
	fmt.Fprintln(stdout, buildinfo.String())
	return 0
}

// runHealthcheck implements `oauth2-server healthcheck [--url URL] [--timeout 3s]`.
// Exit codes: 0 strictly on HTTP 200, 1 on non-200 / redirect / network /
// timeout, 2 on usage/flag/URL errors.
func runHealthcheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	urlFlag := fs.String("url", "", "health endpoint URL (http/https, used verbatim)")
	timeoutFlag := fs.Duration("timeout", 3*time.Second, "request timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "healthcheck: unexpected arguments: %v\n", fs.Args())
		return 2
	}
	if *timeoutFlag <= 0 {
		fmt.Fprintln(stderr, "healthcheck: --timeout must be greater than zero")
		return 2
	}

	targetURL := strings.TrimSpace(*urlFlag)
	if targetURL == "" {
		addr := strings.TrimSpace(os.Getenv("OAUTH2_ADDR"))
		if addr == "" {
			addr = "127.0.0.1:8080"
		}
		if strings.Contains(addr, "://") {
			fmt.Fprintln(stderr, "healthcheck: OAUTH2_ADDR must be host:port, not a URL")
			return 2
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			fmt.Fprintf(stderr, "healthcheck: OAUTH2_ADDR %q is not a valid host:port\n", addr)
			return 2
		}
		switch host {
		case "", "0.0.0.0", "::", "[::]":
			host = "127.0.0.1"
		}
		targetURL = "http://" + net.JoinHostPort(host, port) + "/health"
	} else {
		u, err := url.Parse(targetURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			fmt.Fprintf(stderr, "healthcheck: --url must be an absolute http/https URL with a host\n")
			return 2
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeoutFlag)
	defer cancel()
	// #nosec G107 G704 -- targetURL is an operator-supplied CLI flag or a
	// validated OAUTH2_ADDR host:port, constrained to the http/https scheme.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		fmt.Fprintf(stderr, "healthcheck: %v\n", err)
		return 1
	}
	client := &http.Client{
		Timeout:       *timeoutFlag,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	// #nosec G704 -- targetURL is operator-supplied and scheme-validated.
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(stderr, "healthcheck: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode == http.StatusOK {
		return 0
	}
	fmt.Fprintf(stderr, "healthcheck: unexpected status %d (want 200)\n", resp.StatusCode)
	return 1
}
