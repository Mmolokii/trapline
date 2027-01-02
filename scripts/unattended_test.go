package scripts_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// night is a throwaway repository with a pull request, number 7, that only
// changes README.md and may be merged. Tests change one thing about it.
type night struct {
	*repo
	gh     string // what the stand-in for gh answers with, and its log
	pr     map[string]any
	list   []map[string]any
	issue  map[string]any
	checks []map[string]any
}

const generator = `package bait

func GenerateX() File {
	return File{
		Path:    "x/wallet",
		Content: "1",
	}
}
`

func newNight(t *testing.T) *night {
	t.Helper()
	n := &night{repo: newRepo(t, "true"), gh: t.TempDir()}
	stub := `#!/bin/sh
cd '` + n.gh + `' || exit 9
echo "$*" >>log
case "$1 $2" in
  "pr view") cat pr ;;
  "pr list") cat list ;;
  "pr merge") ;;
  "issue view") cat issue ;;
  "api repos"*) cat checks ;;
  *) echo "unexpected: gh $*" >&2; exit 9 ;;
esac
`
	if err := os.WriteFile(filepath.Join(n.bin, "gh"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{
		"README.md", "PROGRESS.md", "DESIGN.md", "docs/configuration.md", "docs/performance.md", "docs/troubleshooting.md",
		"SECURITY.md", "CLAUDE.md", "AGENTS.md", "CONTRIBUTING.md", "go.mod", "Makefile", "docs/threat-model.md",
		"docs/branch-protection.md", "docs/BUILD_PROMPT.md", "docs/adr/0007-x.md", "docs/process/project-management.md",
		".claude/skills/unattended/SKILL.md", ".github/workflows/e2e.yml", "internal/bait/catalog.go", "internal/bait/plan.go",
		"internal/bait/bait_test.go", "internal/policy/policy.go", "internal/policy/gen_x.go", "internal/bait/gen_x/y.go",
		"docs/README.md",
	} {
		n.edit(f, "one\n")
	}
	n.edit("internal/bait/gen_x.go", generator)
	n.edit("internal/bait/gen_x_test.go", "one\ntwo\n")
	n.commit()
	n.git("push", "-q", "origin", "HEAD:refs/heads/main")
	n.edit("README.md", "two\n")
	now := time.Now().Add(time.Minute).UTC().Format(time.RFC3339)
	n.pr = map[string]any{
		"state": "OPEN", "isDraft": false, "baseRefName": "main", "isCrossRepository": false, "headRefName": branch,
		"mergeStateStatus": "CLEAN", "labels": []any{}, "closingIssuesReferences": []any{map[string]any{"number": 5}},
	}
	n.list = []map[string]any{{"number": 7, "createdAt": now, "mergedAt": nil, "author": map[string]any{"is_bot": false}}}
	n.issue = map[string]any{"state": "OPEN", "labels": []any{label("ready")}}
	n.checks = []map[string]any{
		{"name": "test", "status": "completed", "conclusion": "success"},
		{"name": "skipped", "status": "completed", "conclusion": "skipped"},
	}
	return n
}

func label(name string) map[string]any { return map[string]any{"name": name} }

func (n *night) edit(name, content string) {
	n.t.Helper()
	p := filepath.Join(n.dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		n.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		n.t.Fatal(err)
	}
}

// ready commits and pushes the change, and returns to main, where the script
// is run from.
func (n *night) ready() (sha string) {
	n.t.Helper()
	n.commit()
	n.push()
	out, _ := n.run("", "git", "rev-parse", "HEAD")
	sha = strings.TrimSpace(out)
	if n.pr["headRefOid"] == nil {
		n.pr["headRefOid"] = sha
	}
	n.git("fetch", "-q", "origin")
	n.git("checkout", "-q", "--detach", "origin/main")
	return sha
}

func (n *night) un(args ...string) (string, bool) {
	n.t.Helper()
	for name, v := range map[string]any{"pr": n.pr, "list": n.list, "issue": n.issue, "checks": map[string]any{"check_runs": n.checks}} {
		b, err := json.Marshal(v)
		if err != nil {
			n.t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(n.gh, name), b, 0o644); err != nil {
			n.t.Fatal(err)
		}
	}
	return n.run("", "scripts/unattended.sh", args...)
}

func (n *night) must(args ...string) string {
	n.t.Helper()
	out, ok := n.un(args...)
	if !ok {
		n.t.Fatalf("unattended %v failed:\n%s", args, out)
	}
	return out
}

// merged returns the merge commands that reached gh.
func (n *night) merged() []string {
	b, _ := os.ReadFile(filepath.Join(n.gh, "log"))
	var m []string
	for l := range strings.Lines(string(b)) {
		if strings.HasPrefix(l, "pr merge") {
			m = append(m, strings.TrimSpace(l))
		}
	}
	return m
}

func (n *night) refusesMerge(why, sha string) {
	n.t.Helper()
	out, ok := n.un("merge", "7", sha)
	if ok || len(n.merged()) > 0 {
		n.t.Errorf("merged:\n%s", out)
	}
	if !strings.Contains(out, why) {
		n.t.Errorf("want %q in:\n%s", why, out)
	}
}

func TestMergesAtTheCheckedCommit(t *testing.T) {
	n := newNight(t)
	sha := n.ready()
	n.must("start", "--merge")
	n.refusesMerge("its commit on GitHub is "+sha, strings.Repeat("a", 40))
	out := n.must("merge", "7", sha)
	want := "pr merge 7 --squash --match-head-commit " + sha
	if got := n.merged(); len(got) != 1 || got[0] != want {
		t.Errorf("got %q, want %q\n%s", got, want, out)
	}
}

// Which changes may be merged without the author.
func TestPolicy(t *testing.T) {
	const gen, genTest = "internal/bait/gen_x.go", "internal/bait/gen_x_test.go"
	edit := func(name, content string) func(*night) { return func(n *night) { n.edit(name, content) } }
	type change struct {
		name   string
		change func(*night)
		why    string // empty: may be merged
	}
	cases := []change{
		{"a decoy's content", edit(gen, strings.Replace(generator, `"1"`, `"2"`, 1)), ""},
		{"a test added at the end", edit(genTest, "one\ntwo\nthree\n"), ""},
		{"a test line changed", edit(genTest, "one\n2\n"), "test"},
		{"a test line removed", edit(genTest, "one\n"), "test"},
		{"a test that is skipped", edit(genTest, "one\nt.Skip()\ntwo\n"), "test"},
		{"tests in a comment", edit(genTest, "one\n/*\ntwo\n*/\n"), "test"},
		{"a line in the middle and a test at the end", edit(genTest, "one\nreturn\ntwo\nthree\n"), "test"},
		{"TestMain", edit(genTest, "one\ntwo\nfunc TestMain(m *testing.M) {}\n"), "test"},
		{"a test file git calls binary", edit(genTest, "one\ntwo\n\x00\n"), "test"},
		{"a test that isn't built", edit(genTest, "//go:build x\none\ntwo\n"), "test"},
		{"a new generator", edit("internal/bait/gen_y.go", "x\n"), "gen_y.go"},
		{"a new doc", edit("docs/new.md", "x\n"), "docs/new.md"},
		{"a deleted doc", func(n *night) { n.git("rm", "-q", "PROGRESS.md") }, "PROGRESS.md"},
		{"a renamed doc", func(n *night) { n.git("mv", "PROGRESS.md", "docs/PROGRESS.md") }, "PROGRESS.md"},
		{"a doc made executable", func(n *night) {
			if err := os.Chmod(filepath.Join(n.dir, "PROGRESS.md"), 0o755); err != nil {
				n.t.Fatal(err)
			}
		}, "PROGRESS.md"},
		{"a doc turned into a link", func(n *night) {
			p := filepath.Join(n.dir, "PROGRESS.md")
			if err := os.Remove(p); err != nil {
				n.t.Fatal(err)
			}
			if err := os.Symlink("/etc/hosts", p); err != nil {
				n.t.Fatal(err)
			}
		}, "PROGRESS.md"},
		{"a name with a line break", edit("x\nREADME.md", "x\n"), "nREADME.md"},
		{"nothing", func(n *night) { n.git("checkout", "-q", "README.md") }, "changes nothing"},
	}
	for _, f := range []string{"PROGRESS.md", "DESIGN.md", "docs/configuration.md", "docs/performance.md", "docs/troubleshooting.md"} {
		cases = append(cases, change{f, edit(f, "two\n"), ""})
	}
	for _, f := range []string{
		"SECURITY.md", "CLAUDE.md", "AGENTS.md", "CONTRIBUTING.md", "go.mod", "Makefile", "docs/threat-model.md",
		"docs/branch-protection.md", "docs/BUILD_PROMPT.md", "docs/adr/0007-x.md", "docs/process/project-management.md",
		".claude/skills/unattended/SKILL.md", ".github/workflows/e2e.yml", "internal/bait/catalog.go", "internal/bait/plan.go",
		"internal/bait/bait_test.go", "internal/policy/policy.go", "internal/policy/gen_x.go", "internal/bait/gen_x/y.go",
		"docs/README.md", "scripts/open-pr.sh",
	} {
		cases = append(cases, change{f, edit(f, "two\n"), f})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			n := newNight(t)
			tc.change(n)
			n.ready()
			n.must("start")
			out, ok := n.un("decide", "7")
			if ok != (tc.why == "") {
				t.Errorf("may merge: %v\n%s", ok, out)
			}
			if !strings.Contains(out, tc.why) {
				t.Errorf("want %q in:\n%s", tc.why, out)
			}
			if len(n.merged()) > 0 {
				t.Error("decide merged")
			}
		})
	}
}

func TestRefusesMerge(t *testing.T) {
	old := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	now := time.Now().Add(time.Minute).UTC().Format(time.RFC3339)
	for _, tc := range []struct {
		name  string
		setup func(*night)
		why   string
	}{
		{"held PR", func(n *night) { n.pr["labels"] = []any{label("hold")} }, "hold"},
		{"held issue", func(n *night) { n.issue["labels"] = []any{label("ready"), label("hold")} }, "hold"},
		{"closed issue", func(n *night) { n.issue["state"] = "CLOSED" }, "issue 5 is CLOSED"},
		{"issue isn't ready", func(n *night) { n.issue["labels"] = []any{label("already")} }, "ready"},
		{"no issue", func(n *night) { n.pr["closingIssuesReferences"] = []any{} }, "no issue"},
		{"checks running", func(n *night) { n.pr["mergeStateStatus"] = "BLOCKED" }, "BLOCKED"},
		{"closed", func(n *night) { n.pr["state"] = "CLOSED" }, "CLOSED"},
		{"draft", func(n *night) { n.pr["isDraft"] = true }, "draft"},
		{"into another branch", func(n *night) { n.pr["baseRefName"] = "x" }, "main"},
		{"from a fork", func(n *night) { n.pr["isCrossRepository"] = true }, "fork"},
		{"a later commit on GitHub", func(n *night) { n.pr["headRefOid"] = strings.Repeat("a", 40) }, "commit"},
		{"from before the run", func(n *night) { n.list[0]["createdAt"] = old }, "this run"},
		{"not in the list", func(n *night) { n.list[0]["number"] = 8 }, "this run"},
		{"main failed", func(n *night) { n.checks[1]["conclusion"] = "failure" }, "main isn't green"},
		{"main still running", func(n *night) { n.checks[1]["status"], n.checks[1]["conclusion"] = "queued", nil }, "main isn't green"},
		{"main has no checks", func(n *night) { n.checks = []map[string]any{} }, "main isn't green"},
		{"two merges", func(n *night) {
			for i := range 2 {
				n.list = append(n.list, map[string]any{"number": 20 + i, "createdAt": old, "mergedAt": now, "author": map[string]any{"is_bot": false}})
			}
		}, "2 merges"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			n := newNight(t)
			tc.setup(n)
			sha := n.ready()
			n.must("start", "--merge")
			n.refusesMerge(tc.why, sha)
			// What decide says is what the author reads when merging is off.
			if out, ok := n.un("decide", "7"); ok || !strings.Contains(out, tc.why) {
				t.Errorf("decide: ok=%v, want %q in:\n%s", ok, tc.why, out)
			}
		})
	}
}

func TestRefusesMergeWithoutARunThatAllowsIt(t *testing.T) {
	n := newNight(t)
	sha := n.ready()
	n.refusesMerge("no unattended run", sha)
	n.must("start")
	n.refusesMerge("merging is off", sha)
	if out := n.must("decide", "7"); !strings.Contains(out, "may be merged") {
		t.Errorf("decide with merging off:\n%s", out)
	}
	n.must("stop")
	n.refusesMerge("no unattended run", sha)
	n.must("start", "--merge")
	n.age(8 * time.Hour)
	n.refusesMerge("8 hours", sha)
	n.refusesMerge("usage", "")
	n.refusesMerge("usage", sha[:12])
}

// age makes the run look as if it started that long ago.
func (n *night) age(d time.Duration) {
	n.t.Helper()
	p := filepath.Join(n.dir, ".git/trapline-unattended")
	b, err := os.ReadFile(p)
	if err != nil {
		n.t.Fatal(err)
	}
	_, mode, _ := strings.Cut(string(b), " ")
	if err := os.WriteFile(p, fmt.Appendf(nil, "%d %s", time.Now().Add(-d).Unix(), mode), 0o644); err != nil {
		n.t.Fatal(err)
	}
}

// A branch must not be able to bring its own policy.
func TestOnlyThePolicyOnMainCounts(t *testing.T) {
	n := newNight(t)
	sha := n.ready()
	n.must("start", "--merge")
	b, err := os.ReadFile(filepath.Join(n.dir, "scripts/unattended.sh"))
	if err != nil {
		t.Fatal(err)
	}
	n.write("scripts/unattended.sh", string(b)+"# changed\n")
	n.refusesMerge("isn't the one on main", sha)
	if out, ok := n.un("decide", "7"); ok {
		t.Errorf("decide used another policy:\n%s", out)
	}
}

func TestLimits(t *testing.T) {
	n := newNight(t)
	n.ready()
	if out, ok := n.un("check"); ok || !strings.Contains(out, "no unattended run") {
		t.Errorf("without a run: ok=%v\n%s", ok, out)
	}
	n.must("start")
	if out, ok := n.un("start", "--merge"); ok {
		t.Errorf("a second run started over the first:\n%s", out)
	}
	if out := n.must("check"); !strings.Contains(out, "1 of 3 PRs") || !strings.Contains(out, "merging off") {
		t.Errorf("check:\n%s", out)
	}
	stops := func(why string) {
		t.Helper()
		if out, ok := n.un("check"); ok || !strings.Contains(out, why) {
			t.Errorf("want a stop for %q: ok=%v\n%s", why, ok, out)
		}
	}
	now := time.Now().Add(time.Minute).UTC().Format(time.RFC3339)
	old := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	pr := func(created string, merged any, bot bool) {
		n.list = append(n.list, map[string]any{"number": 20, "createdAt": created, "mergedAt": merged, "author": map[string]any{"is_bot": bot}})
	}
	pr(now, nil, true) // a bot's
	pr(old, old, false)
	pr(old, old, false)
	pr(now, nil, false)
	n.must("check")
	pr(now, nil, false)
	stops("3 PRs")
	n.list = n.list[:1]
	pr(old, now, false)
	n.must("check")
	pr(old, now, false)
	stops("2 merges")
	n.list = n.list[:0]
	n.age(8*time.Hour - time.Minute)
	n.must("check")
	n.age(8 * time.Hour)
	stops("8 hours")
	n.must("start") // the last run is over
}
