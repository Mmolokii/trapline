// Package scripts_test runs the local pull request gate (ci-local.sh,
// ci-record.sh, open-pr.sh and pr-hook.sh) in throwaway repositories, with a
// stand-in for gh.
package scripts_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const branch = "feat/1-x"

// repo is a throwaway repository with the scripts, a one-step ci.yml and a
// remote that has its branch.
type repo struct {
	t   *testing.T
	dir string
	bin string // first in PATH; its gh prints its arguments
}

func newRepo(t *testing.T, step string) *repo {
	t.Helper()
	r := &repo{t: t, dir: t.TempDir(), bin: t.TempDir()}
	for _, name := range []string{"ci-local.sh", "ci-record.sh", "open-pr.sh", "pr-hook.sh", "unattended.sh"} {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		r.write(filepath.Join("scripts", name), string(b))
	}
	r.write(".github/workflows/ci.yml", "steps:\n  - name: x\n    run: "+step+"\n")
	r.write(".gitignore", "/ignored\n")
	if err := os.WriteFile(filepath.Join(r.bin, "gh"), []byte("#!/bin/sh\necho \"GH $*\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	r.git("init", "-q", "-b", branch)
	r.commit()
	remote := t.TempDir()
	r.git("init", "-q", "--bare", remote)
	r.git("remote", "add", "origin", remote)
	r.push()
	return r
}

func (r *repo) write(name, content string) {
	r.t.Helper()
	p := filepath.Join(r.dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
		r.t.Fatal(err)
	}
}

func (r *repo) commit() {
	r.t.Helper()
	r.git("add", "-A")
	r.git("commit", "-q", "--allow-empty", "-m", "x")
}

func (r *repo) push() {
	r.t.Helper()
	r.git("push", "-q", "origin", "HEAD:refs/heads/"+branch)
}

// run returns the combined output and whether the command succeeded.
func (r *repo) run(stdin, name string, args ...string) (string, bool) {
	r.t.Helper()
	c := exec.CommandContext(r.t.Context(), name, args...)
	c.Dir = r.dir
	c.Stdin = strings.NewReader(stdin)
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "GIT_") && !strings.HasPrefix(e, "PATH=") {
			c.Env = append(c.Env, e)
		}
	}
	c.Env = append(c.Env, "PATH="+r.bin+":"+os.Getenv("PATH"), "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
	out, err := c.CombinedOutput()
	return string(out), err == nil
}

func (r *repo) git(args ...string) {
	r.t.Helper()
	if out, ok := r.run("", "git", args...); !ok {
		r.t.Fatalf("git %v failed:\n%s", args, out)
	}
}

func (r *repo) ci() (string, bool) { r.t.Helper(); return r.run("", "scripts/ci-local.sh") }

func (r *repo) open(args ...string) (string, bool) {
	r.t.Helper()
	return r.run("", "scripts/open-pr.sh", args...)
}

func (r *repo) refuses(why string, args ...string) {
	r.t.Helper()
	out, ok := r.open(args...)
	if ok || strings.Contains(out, "GH ") {
		r.t.Errorf("open-pr %v went through:\n%s", args, out)
	}
	if !strings.Contains(out, why) {
		r.t.Errorf("open-pr %v: want %q in:\n%s", args, why, out)
	}
}

func TestPassOpensThePR(t *testing.T) {
	r := newRepo(t, "true")
	r.refuses("make ci hasn't passed", branch)
	out, ok := r.ci()
	if !ok || !strings.Contains(out, "recorded") || !strings.HasSuffix(strings.TrimSpace(out), "(1 run, 0 ci-only)") {
		t.Fatalf("ci-local: ok=%v\n%s", ok, out)
	}
	out, ok = r.open(branch, "--title", "feat: x")
	if want := "GH pr create --base main --head " + branch + " --title feat: x\n"; !ok || !strings.HasSuffix(out, want) {
		t.Errorf("open-pr: ok=%v, want %q in:\n%s", ok, want, out)
	}
}

func TestNoRecord(t *testing.T) {
	for _, tc := range []struct {
		name, step string
		before     func(*repo)
		pass       bool
	}{
		{"a step fails", "false", func(*repo) {}, false},
		{"a changed file", "true", func(r *repo) { r.write(".gitignore", "") }, true},
		{"a staged file", "true", func(r *repo) { r.write("new", ""); r.git("add", "new") }, true},
		{"an untracked file", "true", func(r *repo) { r.write("new", "") }, true},
		{"an untracked file that git is told not to show", "true", func(r *repo) {
			r.git("config", "status.showUntrackedFiles", "no")
			r.write("new", "")
		}, true},
		{"a step removes the untracked file it ran with", "rm new", func(r *repo) { r.write("new", "") }, true},
		{"a step leaves a file", "touch new", func(*repo) {}, true},
		{"the commit changes during the run", "git commit -q --allow-empty -m y", func(*repo) {}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRepo(t, tc.step)
			tc.before(r)
			out, ok := r.ci()
			if ok != tc.pass {
				t.Fatalf("ci-local: ok=%v, want %v\n%s", ok, tc.pass, out)
			}
			if tc.pass && !strings.Contains(out, "not recorded") {
				t.Errorf("ci-local doesn't say that nothing was recorded:\n%s", out)
			}
			if records, _ := filepath.Glob(filepath.Join(r.dir, ".git/trapline-ci/*")); len(records) > 0 {
				t.Errorf("there is a record: %v", records)
			}
		})
	}
}

// A commit made while the checks ran must not leave a record for either one.
func TestCommitDuringTheRunRecordsNeither(t *testing.T) {
	r := newRepo(t, "git commit -q --allow-empty -m y")
	r.ci()
	r.git("reset", "-q", "--hard", "HEAD~1")
	if out, ok := r.run("", "scripts/ci-record.sh", "check"); ok {
		t.Errorf("the first commit has a record:\n%s", out)
	}
}

func TestIgnoredFileDoesNotMatter(t *testing.T) {
	r := newRepo(t, "touch ignored")
	r.ci()
	if out, ok := r.open(branch); !ok {
		t.Errorf("open-pr refused:\n%s", out)
	}
}

func TestLaterFailureRemovesTheRecord(t *testing.T) {
	r := newRepo(t, "test ! -e ignored")
	r.ci()
	r.write("ignored", "")
	if out, ok := r.ci(); ok {
		t.Fatalf("ci-local passed:\n%s", out)
	}
	r.refuses("make ci hasn't passed", branch)
}

func TestRecordIsForOneCommit(t *testing.T) {
	r := newRepo(t, "true")
	r.ci()
	r.commit()
	r.push()
	r.refuses("make ci hasn't passed", branch)
}

func TestRecordCountsInOtherWorktrees(t *testing.T) {
	r := newRepo(t, "true")
	r.ci()
	wt := filepath.Join(t.TempDir(), "wt")
	r.git("worktree", "add", "-q", "--detach", wt)
	r.dir = wt
	if out, ok := r.open(branch); !ok {
		t.Errorf("open-pr refused:\n%s", out)
	}
}

func TestOpenPRRefuses(t *testing.T) {
	r := newRepo(t, "true")
	r.ci()
	r.refuses("usage")
	r.refuses("usage", "--title", "x")
	r.refuses("can't be main", "main")
	r.refuses("isn't on GitHub", "feat/2-other")
	for _, a := range []string{"-H", "--head", "--head=other", "-R", "--repo", "--repo=x/y", "-B", "--base=other"} {
		r.refuses("is set by this script", branch, "--title", "x", a, "other")
	}
	for _, a := range []string{"-Hother", "-dHother", "-Rx/y"} {
		r.refuses("in full", branch, a)
	}
	// From elsewhere, gh would look at other files or another repository.
	top := r.dir
	r.dir = filepath.Join(top, "scripts")
	if out, ok := r.run("", "./open-pr.sh", branch); ok || !strings.Contains(out, "top of the worktree") {
		t.Errorf("open-pr from a subfolder: ok=%v\n%s", ok, out)
	}
	r.dir = top
	r.write("new", "")
	r.refuses("uncommitted", branch)
}

func TestOpenPRNeedsTheSameCommitOnGitHub(t *testing.T) {
	r := newRepo(t, "true")
	r.commit()
	r.ci()
	r.refuses("has another commit", branch)
	r.push()
	if out, ok := r.open(branch); !ok {
		t.Errorf("open-pr refused:\n%s", out)
	}
}

func TestHook(t *testing.T) {
	r := newRepo(t, "true")
	input := func(command string) string {
		b, err := json.Marshal(map[string]any{"tool_name": "Bash", "tool_input": map[string]string{"command": command, "description": "like gh pr create"}})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for command, allowed := range map[string]bool{
		"gh pr create --fill":                       false,
		"gh pr new":                                 false,
		"cd /x && gh  pr  create":                   false,
		"git push\ngh pr create --title x":          false,
		"gh -R a/b pr create":                       false,
		"gh pr -R a/b create":                       false,
		"/opt/homebrew/bin/gh pr create":            false,
		"gh pr \\\n  create":                        false,
		"scripts/open-pr.sh feat/1-x --title 'a b'": true,
		"gh pr view 3; gh issue create --title x":   true,
		"git commit -m 'refuse gh pr create'":       false, // known: see pr-hook.sh
		"gh pr list":                                true,
		"gh pr merge 3 --squash":                    true,
		"gh pr create \\":                           false,
		"url=$(gh pr create)":                       false,
		"GH_PAGER= gh pr create":                    false,
		"gh --repo=a/b pr create":                   false,
		"gh pr edit 5 --add-label new":              true,
		"gh pr comment 5 --body-file create":        true,
		"gh pr checkout new":                        true,
		"gh pr view 5 && ls new":                    true,
		"make ci":                                   true,
	} {
		out, ok := r.run(input(command), "scripts/pr-hook.sh")
		if ok != allowed {
			t.Errorf("%q: allowed=%v, want %v\n%s", command, ok, allowed, out)
		}
		if !ok && !strings.Contains(out, "scripts/open-pr.sh") {
			t.Errorf("%q: the refusal doesn't say what to do: %s", command, out)
		}
	}
	if _, ok := r.run("not json: gh pr create", "scripts/pr-hook.sh"); ok {
		t.Error("input that can't be read was let through")
	}
	if out, ok := r.run("not json", "scripts/pr-hook.sh"); !ok {
		t.Errorf("an unrelated command was blocked: %s", out)
	}
}

// Claude Code blocks a call only on exit code 2. Any other code lets it
// through.
func TestHookIsWiredUp(t *testing.T) {
	b, err := os.ReadFile("../.claude/settings.json")
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Hooks struct {
			PreToolUse []struct {
				Matcher string
				Hooks   []struct{ Type, Command string }
			}
		}
	}
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	if len(s.Hooks.PreToolUse) != 1 || s.Hooks.PreToolUse[0].Matcher != "Bash" || len(s.Hooks.PreToolUse[0].Hooks) != 1 {
		t.Fatalf("want one hook for Bash, got %+v", s)
	}
	r := newRepo(t, "true")
	c := exec.CommandContext(t.Context(), "sh", "-c", s.Hooks.PreToolUse[0].Hooks[0].Command)
	c.Env = append(os.Environ(), "CLAUDE_PROJECT_DIR="+r.dir)
	c.Stdin = strings.NewReader(`{"tool_input":{"command":"gh pr create"}}`)
	out, _ := c.CombinedOutput()
	if code := c.ProcessState.ExitCode(); code != 2 {
		t.Errorf("exit code %d, want 2\n%s", code, out)
	}
}
