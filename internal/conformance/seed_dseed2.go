package conformance

import (
	"log/slog"
	"strings"

	"gopkg.in/yaml.v3"
)

// This file implements contract sut-interface.md section 2e (D-SEED-2): a SUT
// MUST ignore unknown top-level seed sections, logging one warning naming them,
// and MUST NOT fail startup for an unknown top-level key. Only the top level is
// relaxed — every recognised section (clients, users, mtls, ...) stays strictly
// fail-closed through KnownFields(true), so an unknown key nested inside a
// recognised section still aborts the load.

// seedTopLevelKeys are the top-level seed sections this SUT recognises; any
// other top-level key is ignored with a warning so a future v2 field or
// capability overlay never aborts startup.
var seedTopLevelKeys = map[string]bool{
	"issuer": true, "signingKeys": true, "clients": true, "users": true,
	"mtls": true, "seed_version": true, "protected_resources": true,
}

// seedWarn reports a seed compatibility warning (D-SEED-2). It is a var so
// tests can capture it; production resolves to the JSON logger set up in
// cmd/oauth2-server.
var seedWarn = func(msg string, args ...any) { slog.Warn(msg, args...) }

// WarnFunc returns the current seed warning sink; SetWarnFunc swaps it and
// returns the previous one (a test seam).
func WarnFunc() func(string, ...any) { return seedWarn }
func SetWarnFunc(f func(string, ...any)) func(string, ...any) {
	prev := seedWarn
	seedWarn = f
	return prev
}

// dropUnknownTopLevel removes unknown top-level mapping keys from doc in place,
// warning once and naming them. doc is the freshly decoded DocumentNode
// (wrapping a MappingNode); non-mapping documents are left for the caller's
// strict decoding to reject.
func dropUnknownTopLevel(doc *yaml.Node) {
	root := doc
	if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 {
		root = doc.Content[0]
	}
	if root.Kind != yaml.MappingNode {
		return
	}
	kept := make([]*yaml.Node, 0, len(root.Content))
	var ignored []string
	for i := 0; i+1 < len(root.Content); i += 2 {
		key, val := root.Content[i], root.Content[i+1]
		// Only scalar string keys are matchable top-level sections. A non-string
		// key (e.g. a YAML merge key `<<` or an alias) is preserved verbatim for
		// the strict decoder to resolve or reject, so merge/anchor semantics are
		// never silently dropped from a seed.
		if key.Kind != yaml.ScalarNode || key.Tag != "!!str" {
			kept = append(kept, key, val)
			continue
		}
		if seedTopLevelKeys[key.Value] {
			kept = append(kept, key, val)
		} else {
			ignored = append(ignored, key.Value)
		}
	}
	if len(ignored) > 0 {
		seedWarn("conformance seed: ignoring unknown top-level section(s)",
			"section", strings.Join(ignored, ", "), "count", len(ignored))
	}
	root.Content = kept
}
