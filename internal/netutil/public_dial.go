// Package netutil holds network safety helpers shared by every subsystem that
// contacts a URL derived from configuration or client registration.
package netutil

import (
	"context"
	"fmt"
	"net"
	"strings"
)

// PublicDialContext returns a dialer that resolves the host, refuses any
// non-public address, and pins the connection to the validated IP so a DNS
// rebinding race cannot redirect it to an internal service. Every resolved
// address must be public: a name answering with both a public and a private
// address is refused as a whole.
//
// Loopback is allowed only when allowLoopback is true (tests and local trusted
// fixtures); production callers must pass false.
func PublicDialContext(allowLoopback bool) func(context.Context, string, string) (net.Conn, error) {
	var d net.Dialer
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, strings.TrimSuffix(host, "."))
		if err != nil {
			return nil, fmt.Errorf("host resolution failed")
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("host has no addresses")
		}
		for _, ip := range ips {
			if !IPAllowed(ip.IP, allowLoopback) {
				return nil, fmt.Errorf("host resolves to a non-public address")
			}
		}
		return d.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
	}
}

// IPAllowed reports whether ip may be dialled. It rejects private ranges,
// loopback (unless explicitly allowed), link-local/multicast (including the
// cloud metadata endpoint 169.254.169.254) and unspecified addresses.
func IPAllowed(ip net.IP, allowLoopback bool) bool {
	if allowLoopback && ip.IsLoopback() {
		return true
	}
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() &&
		!ip.IsLinkLocalMulticast() && !ip.IsMulticast() && !ip.IsUnspecified()
}
