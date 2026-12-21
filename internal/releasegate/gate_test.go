package releasegate

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	pin = "abcdef0123456789abcdef0123456789abcdef01"
	mod = "module github.com/ianlintner/go-oauth2-server\n"
)

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func fixture(t *testing.T) Options {
	t.Helper()
	dir := t.TempDir()
	write(t, dir, "LICENSE", "MIT")
	write(t, dir, "SECURITY.md", "Reporting")
	write(t, dir, "go.mod", mod+"// replace is forbidden\n")
	write(t, dir, "CHANGELOG.md", "## [Unreleased]\n- New\n## [1.0.0] - 2026-12-01\n- Initial\n")
	write(t, dir, "conformance-contract.yaml", "# commit: old\n\ncommit: '"+pin+"' # pin\n")
	write(t, dir, "conformance.yaml", "nested:\n  contract: old\ncontract: \""+pin+"\"\n")
	return Options{Repo: dir, Mode: "rehearsal", Version: "v1.0.0", SHA: pin}
}

func reject(t *testing.T, opts Options, reason string) {
	t.Helper()
	r := Check(opts)
	if r.OK || !strings.Contains(strings.Join(r.Errors, ";"), reason) {
		t.Fatalf("expected failure mentioning %q, got %+v", reason, r)
	}
}

func TestVersionsAndReport(t *testing.T) {
	o := fixture(t)
	for _, v := range []string{"v1.0.0", "v1.0.0-rc.1", "v1.2.3-rc.12", "v0.0.0"} {
		o.Version = v
		data, err := json.Marshal(Check(o))
		want := `{"ok":true,"mode":"rehearsal","version":"` + v + `","sha":"` + pin + `","errors":[]}`
		if err != nil || string(data) != want {
			t.Fatalf("got %s (%v), want %s", data, err, want)
		}
	}
	for _, v := range []string{"1.0.0-rc.0", "v1.0.0-rc.0", "1.0.0", "v01.0.0", "v1.0.0-beta.1",
		"v1.0.0-rc.01", "v1.02.0", "v1.0.03", "v1.0.0+build", "v1.0.0\n"} {
		o.Version = v
		reject(t, o, "version")
	}
}

func TestInvalidFiles(t *testing.T) {
	for _, tc := range []struct{ name, path, body string }{
		{"missing section", "CHANGELOG.md", "## [1.0.0]\n- Old"},
		{"empty section", "CHANGELOG.md", "## [Unreleased]\n 	\n## [1.0.0]\n- Old"},
		{"empty at EOF", "CHANGELOG.md", "## [Unreleased]\n"},
		{"module", "go.mod", mod[:len(mod)-1] + "-fork\n"},
		{"single", "go.mod", mod + "replace a => ../a\n"},
		{"block", "go.mod", mod + "replace (\n a => ../a\n)\n"},
		{"compact block", "go.mod", mod + "replace(\n a => ../a\n)\n"},
		{"missing key", "conformance-contract.yaml", "# commit: " + pin + "\n  commit: " + pin},
		{"empty key", "conformance.yaml", "contract: '' # none\ncontract: " + pin},
		{"short", "conformance.yaml", "contract: abc"},
		{"uppercase", "conformance-contract.yaml", "commit: " + strings.ToUpper(pin)},
		{"mismatch", "conformance.yaml", "contract: " + strings.Repeat("a", 40)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := fixture(t)
			write(t, o.Repo, tc.path, tc.body)
			reject(t, o, tc.path)
		})
	}
}

func TestBothPinsMustBeFullLowercaseHex(t *testing.T) {
	for _, bad := range []string{"abc", strings.Repeat("x", 40), strings.ToUpper(pin)} {
		o := fixture(t)
		write(t, o.Repo, "conformance-contract.yaml", "commit: "+bad)
		write(t, o.Repo, "conformance.yaml", "contract: "+bad)
		reject(t, o, "conformance-contract.yaml")
		reject(t, o, "conformance.yaml")
	}
}

func TestGovernance(t *testing.T) {
	for _, name := range []string{"LICENSE", "SECURITY.md"} {
		o := fixture(t)
		path := filepath.Join(o.Repo, name)
		write(t, o.Repo, name, "")
		reject(t, o, name)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		reject(t, o, name)
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		reject(t, o, name)
	}
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func tagFixture(t *testing.T) Options {
	t.Helper()
	o := fixture(t)
	o.Mode, o.SHA = "tag", ""
	git(t, o.Repo, "init", "-b", "main")
	git(t, o.Repo, "config", "user.name", "Test")
	git(t, o.Repo, "config", "user.email", "test@example.invalid")
	git(t, o.Repo, "commit", "--allow-empty", "-m", "base")
	return o
}

func TestTagNotes(t *testing.T) {
	o := tagFixture(t)
	for _, body := range []string{
		"## [Unreleased]\n- New\n## [1.0.0-rc.1]\n- Candidate",
		"## [1.0.0]\n \n## [0.9.0]\n- Old",
		"## [1.0.0] - someday\n- New",
		"## [1.0.0] - 2026-12-01\n",
	} {
		write(t, o.Repo, "CHANGELOG.md", body)
		reject(t, o, "CHANGELOG.md")
	}
	o.Version = "v1.0.0-rc.1"
	write(t, o.Repo, "CHANGELOG.md", "## [1.0.0-rc.1]\n- Candidate")
	if r := Check(o); !r.OK {
		t.Fatal(r)
	}
}

func TestMainAncestry(t *testing.T) {
	o := tagFixture(t)
	base := git(t, o.Repo, "rev-parse", "HEAD")
	if r := Check(o); !r.OK || r.SHA != base {
		t.Fatalf("local main: %+v", r)
	}
	git(t, o.Repo, "checkout", "-b", "feature")
	git(t, o.Repo, "commit", "--allow-empty", "-m", "unmerged")
	reject(t, o, "ancestor")
	o.MainRef = "feature"
	if r := Check(o); !r.OK {
		t.Fatal(r)
	}
	o.MainRef = ""
	git(t, o.Repo, "update-ref", "refs/remotes/origin/main", base)
	git(t, o.Repo, "branch", "-f", "main", "HEAD")
	reject(t, o, "ancestor")
	o.SHA = base
	if r := Check(o); !r.OK || r.SHA != base {
		t.Fatal(r)
	}
	o.Mode = "unknown"
	reject(t, o, "mode")
}

func TestMissingHEAD(t *testing.T) {
	o := fixture(t)
	o.SHA = ""
	reject(t, o, "HEAD")
}

func TestNoParentDiscovery(t *testing.T) {
	o := fixture(t)
	parent := filepath.Dir(o.Repo)
	git(t, parent, "init", "-b", "main")
	git(t, parent, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "--allow-empty", "-m", "parent")
	o.Mode, o.SHA = "tag", ""
	reject(t, o, "HEAD")
	o.SHA = git(t, parent, "rev-parse", "HEAD")
	reject(t, o, "ancestor")
}

func TestIgnoreAmbientGitDir(t *testing.T) {
	o, other := tagFixture(t), tagFixture(t)
	git(t, o.Repo, "update-ref", "refs/remotes/origin/main", "HEAD")
	git(t, o.Repo, "commit", "--allow-empty", "-m", "local only")
	local := git(t, o.Repo, "rev-parse", "HEAD")
	t.Setenv("GIT_DIR", filepath.Join(other.Repo, ".git"))
	reject(t, o, "ancestor")
	t.Setenv("GIT_COMMON_DIR", filepath.Join(other.Repo, ".git"))
	reject(t, o, "ancestor")
	o.MainRef = "main"
	if r := Check(o); !r.OK || r.SHA != local {
		t.Fatalf("expected local main %s: %+v", local, r)
	}
}

func TestCLI(t *testing.T) {
	o := tagFixture(t)
	bin := filepath.Join(t.TempDir(), "release-gate")
	if out, err := exec.Command("go", "build", "-o", bin, "../../cmd/release-gate").CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v: %s", err, out)
	}
	for _, tc := range []struct {
		args string
		code int
	}{
		{"--mode rehearsal --version v1.0.0-rc.1 --json", 0},
		{"--mode tag --version v1.0.0 --main-ref main", 0},
		{"--mode tag --version v1.0.0 --main-ref nowhere", 1},
		{"--mode rehearsal --version v1.0.0-rc.0", 1},
		{"--mode invalid --version v1.0.0", 2},
		{"--version v1.0.0", 2},
		{"--mode tag", 2},
		{"--mode tag --version v1.0.0 extra", 2},
		{"--invalid", 2},
	} {
		cmd := exec.Command(bin, append([]string{"--repo", o.Repo}, strings.Fields(tc.args)...)...)
		out, err := cmd.Output()
		if cmd.ProcessState.ExitCode() != tc.code {
			t.Fatalf("%s: expected exit %d, got %v: %s", tc.args, tc.code, err, out)
		}
		var r Report
		if tc.code != 2 && (json.Unmarshal(out, &r) != nil || r.OK != (tc.code == 0) || r.Errors == nil) {
			t.Fatalf("%s: unexpected report %s", tc.args, out)
		}
	}
}
