package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/bait"
	"github.com/Mmolokii/trapline/internal/config"
)

var baitsNow = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

// fakeBaitsDeps plants into a temp home as the current user, pretending to
// be root.
func fakeBaitsDeps(t *testing.T) (baitsDeps, string, string) {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	for _, d := range []string{home, filepath.Join(home, "Developer"), filepath.Join(root, "Applications")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(home, 0o750); err != nil {
		t.Fatal(err)
	}
	mpath := filepath.Join(root, "state", "manifest.json")
	seed := byte(0)
	return baitsDeps{
		euid:          func() int { return 0 },
		target:        func(int) (targetUser, error) { return targetUser{Home: home, UID: os.Getuid(), GID: os.Getgid()}, nil },
		loadConfig:    func() (config.Config, error) { return config.Default(), nil },
		manifestPath:  mpath,
		manifestOwner: os.Getuid(),
		lookup:        func(string) ([]string, error) { return nil, nil },
		systemApps:    filepath.Join(root, "Applications"),
		now:           func() time.Time { return baitsNow },
		rand: func() *rand.Rand {
			seed++
			return bait.NewSeededRand([32]byte{seed})
		},
	}, home, mpath
}

func tree(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	_ = filepath.WalkDir(root, func(p string, _ fs.DirEntry, err error) error {
		if err == nil && p != root {
			rel, _ := filepath.Rel(root, p)
			out = append(out, rel)
		}
		return nil
	})
	sort.Strings(out)
	return out
}

func TestBaitsPlantListRemove(t *testing.T) {
	deps, home, _ := fakeBaitsDeps(t)
	before := tree(t, home)

	var out bytes.Buffer
	if err := runBaitsPlant(&out, deps, false); err != nil {
		t.Fatalf("plant: %v\n%s", err, out.String())
	}
	text := out.String()
	for _, want := range []string{"Planting for " + home, "planted", "aws-credentials", "ssh-key", "dotenv", "~/.ssh/id_ed25519_", "~/Developer/", "exodus.wallet/seed.seco", "~/.electrum/wallets/default_wallet", "skipped", "Default/Login Data", ".default-release/logins.json", "not chosen: one decoy per category", "Self-check: 11 decoy(s)", "all intact."} {
		if !strings.Contains(text, want) {
			t.Errorf("plant output missing %q:\n%s", want, text)
		}
	}

	// Idempotent: a second plant plants nothing and changes nothing.
	planted := tree(t, home)
	out.Reset()
	if err := runBaitsPlant(&out, deps, false); err != nil {
		t.Fatalf("second plant: %v\n%s", err, out.String())
	}
	if strings.Contains(out.String(), "\nplanted") || !strings.Contains(out.String(), "already planted") {
		t.Errorf("second plant output:\n%s", out.String())
	}
	if again := tree(t, home); strings.Join(again, "|") != strings.Join(planted, "|") {
		t.Errorf("second plant changed the home directory")
	}

	// list shows every planted path, files and directories.
	out.Reset()
	if err := runBaitsList(&out, deps); err != nil {
		t.Fatalf("list: %v\n%s", err, out.String())
	}
	for _, p := range planted {
		if p == "Developer" {
			continue
		}
		rel := filepath.ToSlash(p)
		if !strings.Contains(out.String(), "~/"+rel) {
			t.Errorf("list missing ~/%s:\n%s", rel, out.String())
		}
	}
	if !strings.Contains(out.String(), "intact") {
		t.Errorf("list output:\n%s", out.String())
	}

	// remove leaves the home as it was, and the residue check says so.
	out.Reset()
	if err := runBaitsRemove(&out, deps); err != nil {
		t.Fatalf("remove: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "nothing Trapline created is left") || !strings.Contains(out.String(), "removed") {
		t.Errorf("remove output:\n%s", out.String())
	}
	if after := tree(t, home); strings.Join(after, "|") != strings.Join(before, "|") {
		t.Errorf("residue:\nbefore %v\nafter  %v", before, after)
	}
	out.Reset()
	if err := runBaitsList(&out, deps); err != nil || !strings.Contains(out.String(), "No baits planted") {
		t.Errorf("list after remove: %v %s", err, out.String())
	}
	out.Reset()
	if err := runBaitsRemove(&out, deps); err != nil || !strings.Contains(out.String(), "nothing to remove") {
		t.Errorf("second remove: %v %s", err, out.String())
	}
}

func TestBaitsDryRunWritesNothing(t *testing.T) {
	deps, home, mpath := fakeBaitsDeps(t)
	deps.euid = os.Getuid // not root
	before := tree(t, home)
	var out bytes.Buffer
	if err := runBaitsPlant(&out, deps, true); err != nil {
		t.Fatalf("dry run: %v\n%s", err, out.String())
	}
	for _, want := range []string{"Dry run", "Nothing is written", "would plant", "aws-credentials", "skipped", "not chosen: one decoy per category"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("dry run missing %q:\n%s", want, out.String())
		}
	}
	if after := tree(t, home); strings.Join(after, "|") != strings.Join(before, "|") {
		t.Error("dry run wrote to the home directory")
	}
	if _, err := os.Stat(mpath); !errors.Is(err, fs.ErrNotExist) {
		t.Error("dry run wrote the manifest")
	}
}

func TestBaitsDryRunShowsAlreadyPlanted(t *testing.T) {
	deps, _, _ := fakeBaitsDeps(t)
	if err := runBaitsPlant(&bytes.Buffer{}, deps, false); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runBaitsPlant(&out, deps, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "already planted") || strings.Contains(out.String(), "would plant") {
		t.Errorf("dry run after plant:\n%s", out.String())
	}
}

func TestBaitsDryRunWithUnreadableManifest(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads everything")
	}
	deps, _, mpath := fakeBaitsDeps(t)
	deps.euid = os.Getuid
	if err := (bait.Manifest{}).Save(mpath); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(mpath, 0o000); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runBaitsPlant(&out, deps, true); err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if !strings.Contains(out.String(), "needs root to read") {
		t.Errorf("output:\n%s", out.String())
	}
}

func TestBaitsNeedRoot(t *testing.T) {
	deps, _, _ := fakeBaitsDeps(t)
	deps.euid = func() int { return 501 }
	for name, run := range map[string]func() error{
		"plant":  func() error { return runBaitsPlant(&bytes.Buffer{}, deps, false) },
		"list":   func() error { return runBaitsList(&bytes.Buffer{}, deps) },
		"remove": func() error { return runBaitsRemove(&bytes.Buffer{}, deps) },
	} {
		if err := run(); !errors.Is(err, errNeedsRoot) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestBaitsErrorsPropagate(t *testing.T) {
	deps, _, _ := fakeBaitsDeps(t)
	deps.target = func(int) (targetUser, error) { return targetUser{}, errors.New("no sudo user") }
	if err := runBaitsPlant(&bytes.Buffer{}, deps, false); err == nil || !strings.Contains(err.Error(), "no sudo user") {
		t.Errorf("target error: %v", err)
	}
	deps, _, _ = fakeBaitsDeps(t)
	deps.loadConfig = func() (config.Config, error) { return config.Config{}, errors.New("bad config") }
	if err := runBaitsList(&bytes.Buffer{}, deps); err == nil || !strings.Contains(err.Error(), "bad config") {
		t.Errorf("config error: %v", err)
	}
	deps, _, mpath := fakeBaitsDeps(t)
	if err := os.MkdirAll(filepath.Dir(mpath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mpath, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runBaitsRemove(&bytes.Buffer{}, deps); err == nil {
		t.Error("corrupt manifest accepted")
	}
}

func TestBaitsListReportsTampering(t *testing.T) {
	deps, home, _ := fakeBaitsDeps(t)
	if err := runBaitsPlant(&bytes.Buffer{}, deps, false); err != nil {
		t.Fatal(err)
	}
	keys, _ := filepath.Glob(filepath.Join(home, ".ssh", "id_ed25519_*.pub"))
	if len(keys) != 1 {
		t.Fatalf("keys = %v", keys)
	}
	if err := os.Remove(keys[0]); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runBaitsList(&out, deps); err == nil || !strings.Contains(out.String(), "missing") {
		t.Errorf("list after deleting a bait: %v\n%s", err, out.String())
	}
	// plant's self-check reports it too.
	out.Reset()
	if err := runBaitsPlant(&out, deps, false); err == nil || !strings.Contains(out.String(), "not intact") {
		t.Errorf("self-check: %v\n%s", err, out.String())
	}
}

func TestBaitsRemoveReportsResidue(t *testing.T) {
	deps, home, _ := fakeBaitsDeps(t)
	if err := runBaitsPlant(&bytes.Buffer{}, deps, false); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "mine"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := runBaitsRemove(&out, deps)
	if err == nil || !strings.Contains(out.String(), "not empty") || !strings.Contains(out.String(), "~/.ssh (intact)") {
		t.Errorf("remove with residue: %v\n%s", err, out.String())
	}
}

func TestBaitsPlantFailureIsReported(t *testing.T) {
	deps, home, _ := fakeBaitsDeps(t)
	// A world-writable ~/Developer: the writer refuses to write there.
	if err := os.Chmod(filepath.Join(home, "Developer"), 0o777); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := runBaitsPlant(&out, deps, false)
	if err == nil || !strings.Contains(out.String(), "failed") || !strings.Contains(out.String(), "nothing of it was left") {
		t.Errorf("plant into unsafe dir: %v\n%s", err, out.String())
	}
}

func TestSudoTarget(t *testing.T) {
	t.Setenv("SUDO_UID", "")
	if _, err := sudoTarget(0); err == nil {
		t.Error("root without SUDO_UID accepted")
	}
	t.Setenv("SUDO_UID", "0")
	if _, err := sudoTarget(0); err == nil {
		t.Error("sudo from root accepted")
	}
	t.Setenv("SUDO_UID", "not-a-uid-999999999")
	if _, err := sudoTarget(0); err == nil {
		t.Error("bad SUDO_UID accepted")
	}
	t.Setenv("SUDO_UID", "")
	u, err := sudoTarget(os.Getuid())
	if want, _ := os.UserHomeDir(); err != nil || u.Home != want || u.UID != os.Getuid() {
		t.Errorf("current user: %+v %v", u, err)
	}
	t.Setenv("SUDO_UID", strconv.Itoa(os.Getuid()))
	if u, err := sudoTarget(0); err != nil || u.UID != os.Getuid() {
		t.Errorf("SUDO_UID lookup: %+v %v", u, err)
	}
}

func TestBaitsCommandWiring(t *testing.T) {
	out, _, err := run(t, "baits", "plant", "--help")
	if err != nil || !strings.Contains(out, "--dry-run") {
		t.Errorf("help: %v\n%s", err, out)
	}
	deps, _, _ := fakeBaitsDeps(t)
	for _, args := range [][]string{{"plant", "--dry-run"}, {"list"}, {"remove"}} {
		cmd := newBaitsCommand(deps)
		var o bytes.Buffer
		cmd.SetOut(&o)
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil {
			t.Errorf("%v: %v\n%s", args, err, o.String())
		}
	}
	if d := liveBaitsDeps(); d.euid == nil || d.target == nil || d.loadConfig == nil || d.manifestPath != bait.DefaultManifestPath || d.manifestOwner != 0 || d.lookup == nil || d.now == nil || d.rand == nil {
		t.Errorf("live deps = %+v", d)
	}
	if _, err := liveBaitsDeps().loadConfig(); err != nil {
		t.Logf("live config load: %v (fine on a machine without a config)", err)
	}
}

func TestFailureDetailNeverClaimsACleanDiskWithLeftovers(t *testing.T) {
	clean := failureDetail(bait.Failure{Err: errors.New("creating ~/x: operation not permitted")})
	if !strings.Contains(clean, "nothing of it was left on disk") {
		t.Errorf("clean failure: %q", clean)
	}
	rb := &bait.RollbackError{Err: errors.New("creating ~/x/y: operation not permitted"), Left: []bait.Entry{{Path: "x", Dir: true}}}
	left := failureDetail(bait.Failure{Err: rb, Left: rb.Left})
	if strings.Contains(left, "nothing of it was left") {
		t.Errorf("claims a clean disk with a leftover: %q", left)
	}
	for _, want := range []string{"~/x/", "operation not permitted", "trapline baits remove"} {
		if !strings.Contains(left, want) {
			t.Errorf("%q should mention %q", left, want)
		}
	}
}

// TestFailureDetailExplainsAppDataProtection is #80: on macOS 27, creating
// an app's Application Support folder fails with EPERM unless the process
// planting has Full Disk Access. Say so instead of a bare EPERM.
func TestFailureDetailExplainsAppDataProtection(t *testing.T) {
	err := fmt.Errorf("creating ~/Library/Application Support/Exodus: %w", syscall.EPERM)
	d := failureDetail(bait.Failure{Err: err})
	for _, want := range []string{"Full Disk Access", "nothing of it was left on disk"} {
		if !strings.Contains(d, want) {
			t.Errorf("%q should mention %q", d, want)
		}
	}
	if d := failureDetail(bait.Failure{Err: errors.New("disk full")}); strings.Contains(d, "Full Disk Access") {
		t.Errorf("unrelated failure mentions Full Disk Access: %q", d)
	}
}
