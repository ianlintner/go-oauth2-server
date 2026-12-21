// Package releasegate checks a release candidate without modifying the repository.
package releasegate

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
)

type Options struct {
	Repo, Mode, Version, SHA, MainRef string
}

type Report struct {
	OK      bool     `json:"ok"`
	Mode    string   `json:"mode"`
	Version string   `json:"version"`
	SHA     string   `json:"sha"`
	Errors  []string `json:"errors"`
}

var version = regexp.MustCompile(`^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-rc\.[1-9]\d*)?$`)

var fullSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)
var dateSuffix = regexp.MustCompile(` - \d{4}-\d{2}-\d{2}$`)

func Check(o Options) Report {
	r := Report{Mode: o.Mode, Version: o.Version, SHA: o.SHA, Errors: []string{}}
	if !version.MatchString(o.Version) {
		r.Errors = append(r.Errors, "invalid release version")
	}
	if o.Mode != "rehearsal" && o.Mode != "tag" {
		r.Errors = append(r.Errors, "invalid release mode")
	}
	if o.SHA == "" {
		head, err := repoGit(o.Repo, "rev-parse", "HEAD").Output()
		if err != nil {
			r.Errors = append(r.Errors, "cannot resolve git HEAD")
		}
		r.SHA = strings.TrimSpace(string(head))
	}
	if !fullSHA.MatchString(r.SHA) {
		r.Errors = append(r.Errors, "invalid commit SHA")
	} else if o.Mode == "tag" {
		r.checkAncestry(o.Repo, o.MainRef)
	}
	root, err := os.OpenRoot(o.Repo)
	if err != nil {
		r.Errors = append(r.Errors, err.Error())
		return r
	}
	defer root.Close()
	r.checkFiles(root)
	r.OK = len(r.Errors) == 0
	return r
}

// Explicit .git accepts linked worktrees but never searches parent directories.
// Drop hook and caller overrides so all three queries use the same repository.
func repoGit(repo string, args ...string) *exec.Cmd {
	cmd := exec.Command("git", "--git-dir=.git", "--no-replace-objects")
	cmd.Dir = repo
	cmd.Args = append(cmd.Args, args...)
	cmd.Env = slices.DeleteFunc(cmd.Environ(), func(entry string) bool {
		return strings.HasPrefix(entry, "GIT_")
	})
	return cmd
}

func (r *Report) checkAncestry(repo, ref string) {
	if ref == "" || ref == "origin/main" {
		const remote = "refs/remotes/origin/main"
		ref = remote
		probe := repoGit(repo, "show-ref", "--verify", "--quiet", remote)
		if err := probe.Run(); err != nil && probe.ProcessState != nil && probe.ProcessState.ExitCode() == 1 {
			ref = "refs/heads/main"
		}
	}
	// Keep both revisions after the option terminator, even for a caller-supplied ref.
	cmd := repoGit(repo, "merge-base", "--is-ancestor", "--", r.SHA, ref)
	if err := cmd.Run(); err != nil {
		r.Errors = append(r.Errors, "cannot verify commit is an ancestor of "+ref)
	}
}

func (r *Report) checkFiles(root *os.Root) {
	read := func(name string) string {
		data, err := root.ReadFile(name)
		if err != nil {
			r.Errors = append(r.Errors, err.Error())
		}
		return string(data)
	}
	heading := "## [Unreleased]"
	if r.Mode == "tag" {
		heading = "## [" + strings.TrimPrefix(r.Version, "v") + "]"
	}
	if !hasNotes(read("CHANGELOG.md"), heading, r.Mode == "tag") {
		r.Errors = append(r.Errors, "CHANGELOG.md: missing or empty "+heading)
	}
	if !validModule(read("go.mod")) {
		r.Errors = append(r.Errors, "go.mod: incorrect module or replace directive present")
	}
	pin := func(name, key string) string {
		value, err := extractYAMLTopLevelScalar(read(name), key)
		if err != nil || !fullSHA.MatchString(value) {
			r.Errors = append(r.Errors, name+": missing or invalid "+key)
		}
		return value
	}
	if pin("conformance-contract.yaml", "commit") != pin("conformance.yaml", "contract") {
		r.Errors = append(r.Errors, "conformance.yaml and conformance-contract.yaml pins differ")
	}
	for _, name := range []string{"LICENSE", "SECURITY.md"} {
		info, err := root.Lstat(name)
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			r.Errors = append(r.Errors, name+": expected non-empty regular file")
		}
	}
}

func hasNotes(content, heading string, allowDate bool) bool {
	found := false
	for line := range strings.SplitSeq(content, "\n") {
		line = strings.TrimRight(line, " 	\r")
		if strings.HasPrefix(line, "## [") {
			if found {
				return false
			}
			if allowDate {
				line = dateSuffix.ReplaceAllString(line, "")
			}
			found = line == heading
		} else if found && strings.TrimSpace(line) != "" {
			return true
		}
	}
	return false
}

func validModule(content string) bool {
	found := false
	for line := range strings.SplitSeq(content, "\n") {
		line, _, _ = strings.Cut(line, "//")
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "replace" || strings.HasPrefix(fields[0], "replace(") {
			return false
		}
		if fields[0] == "module" {
			if found || len(fields) != 2 || fields[1] != "github.com/ianlintner/go-oauth2-server" {
				return false
			}
			found = true
		}
	}
	return found
}

func extractYAMLTopLevelScalar(content, key string) (string, error) {
	for line := range strings.SplitSeq(content, "\n") {
		value, ok := strings.CutPrefix(line, key+":")
		if !ok {
			continue
		}
		value, _, _ = strings.Cut(value, "#")
		value = strings.TrimSpace(value)
		if len(value) >= 2 && (value[0] == '\'' || value[0] == '"') && value[0] == value[len(value)-1] {
			value = value[1 : len(value)-1]
		}
		if strings.TrimSpace(value) == "" {
			break
		}
		return value, nil
	}
	return "", fmt.Errorf("missing or empty top-level %s", key)
}
