package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/bait"
	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/daemon"
	"github.com/Mmolokii/trapline/internal/install"
	"github.com/Mmolokii/trapline/internal/source"
)

type stubLaunchd struct {
	loaded bool
	err    error
}

func (l *stubLaunchd) Loaded(string) (bool, error) { return l.loaded, nil }
func (l *stubLaunchd) Load(string, string) error   { l.loaded = l.err == nil; return l.err }
func (l *stubLaunchd) Unload(string) error         { l.loaded = false; return nil }

func installRig(t *testing.T) (installDeps, *stubLaunchd, string) {
	t.Helper()
	root := t.TempDir()
	program := filepath.Join(root, "downloaded")
	if err := os.WriteFile(program, []byte("program"), 0o600); err != nil {
		t.Fatal(err)
	}
	support, manifest := filepath.Join(root, "Trapline"), filepath.Join(root, "Trapline", "manifest.json")
	l := &stubLaunchd{}
	return installDeps{
		euid:    func() int { return 0 },
		program: func() (string, error) { return program, nil },
		installer: install.Installer{
			Paths: install.Paths{
				Support: support, Program: filepath.Join(support, "bin", "trapline"), Plist: filepath.Join(root, "x.plist"), AgentPlist: filepath.Join(root, "a.plist"),
				Logs: filepath.Join(root, "Logs"), State: []string{manifest}, LogFiles: []string{install.DaemonLog},
			},
			Launchd: l, Owner: os.Getuid(), Group: os.Getgid(),
		},
		manifest: manifest,
		baits:    baitsDeps{euid: func() int { return 0 }, manifestPath: manifest, manifestOwner: os.Getuid()},
		status:   func(context.Context) (daemon.Status, error) { return daemon.Status{}, errors.New("not set") },
		wait:     300 * time.Millisecond,
	}, l, root
}

func TestInstallSaysWhatIsMissing(t *testing.T) {
	health := func(s source.State, r source.Reason) source.Health { return source.Health{State: s, Reason: r} }
	for name, tc := range map[string]struct {
		status    daemon.Status
		want, not []string
	}{
		"all is well": {
			daemon.Status{Protected: true, Baits: 7, Source: health(source.StateHealthy, "")},
			[]string{"The daemon is running", "Watching 7 decoy files"},
			[]string{"NOT PROTECTED", "baits plant"},
		},
		"no decoys": {
			daemon.Status{Source: health(source.StateHealthy, "")},
			[]string{"sudo trapline baits plant"},
			[]string{"NOT PROTECTED", "Watching"},
		},
		"no Full Disk Access": {
			daemon.Status{Baits: 7, Source: health(source.StateFailed, source.ReasonFDAMissing)},
			[]string{"NOT PROTECTED", "Full Disk Access", "/bin/trapline"},
			[]string{"baits plant", "Watching"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			deps, l, _ := installRig(t)
			calls := 0
			deps.status = func(context.Context) (daemon.Status, error) {
				switch calls++; calls {
				case 1:
					return daemon.Status{}, errors.New("not up yet")
				case 2:
					return daemon.Status{Source: health(source.StateStarting, "")}, nil
				}
				return tc.status, nil
			}
			var out bytes.Buffer
			if err := runInstall(t.Context(), &out, deps); err != nil || !l.loaded {
				t.Fatal(err)
			}
			for _, s := range tc.want {
				if !strings.Contains(out.String(), s) {
					t.Errorf("no %q in:\n%s", s, out.String())
				}
			}
			for _, s := range tc.not {
				if strings.Contains(out.String(), s) {
					t.Errorf("%q in:\n%s", s, out.String())
				}
			}
			if b, _ := os.ReadFile(deps.installer.Program); string(b) != "program" {
				t.Errorf("installed %q", b)
			}
		})
	}
}

// TestInstallWithoutTheAgent: the Mac is protected all the same.
func TestInstallWithoutTheAgent(t *testing.T) {
	deps, _, _ := installRig(t)
	deps.installer.Session = &stubLaunchd{err: errors.New("no session")}
	deps.status = func(context.Context) (daemon.Status, error) {
		return daemon.Status{Protected: true, Source: source.Health{State: source.StateHealthy}}, nil
	}
	var out bytes.Buffer
	if err := runInstall(t.Context(), &out, deps); err != nil || !strings.Contains(out.String(), "daemon is running") ||
		!strings.Contains(out.String(), "until you log out and in again: the agent didn't start: no session") {
		t.Errorf("%v\n%s", err, out.String())
	}
}

func TestInstallFails(t *testing.T) {
	broken := errors.New("broken")
	for name, tc := range map[string]struct {
		change func(*installDeps, *stubLaunchd)
		want   string
	}{
		"not root":      {func(d *installDeps, _ *stubLaunchd) { d.euid = func() int { return 501 } }, "needs root"},
		"no program":    {func(d *installDeps, _ *stubLaunchd) { d.program = func() (string, error) { return "", broken } }, "broken"},
		"unreadable":    {func(d *installDeps, _ *stubLaunchd) { d.program = func() (string, error) { return "/no/such", nil } }, "no such file"},
		"launchd":       {func(_ *installDeps, l *stubLaunchd) { l.err = broken }, "start the daemon"},
		"never answers": {func(*installDeps, *stubLaunchd) {}, "daemon.log"},
	} {
		t.Run(name, func(t *testing.T) {
			deps, l, _ := installRig(t)
			tc.change(&deps, l)
			var out bytes.Buffer
			if err := runInstall(t.Context(), &out, deps); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("runInstall() = %v, want %q", err, tc.want)
			}
			if strings.Contains(out.String(), "running") {
				t.Errorf("claims to run:\n%s", out.String())
			}
		})
	}
}

// installedWithBaits installs, and plants one decoy in a home folder.
func installedWithBaits(t *testing.T) (installDeps, string) {
	t.Helper()
	deps, _, root := installRig(t)
	deps.status = func(context.Context) (daemon.Status, error) {
		return daemon.Status{Source: source.Health{State: source.StateHealthy}}, nil
	}
	if err := runInstall(t.Context(), &bytes.Buffer{}, deps); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(root, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	m := bait.Manifest{V: 1, Home: home, UID: os.Getuid()}
	w := bait.Writer{Home: home, UID: os.Getuid(), GID: os.Getgid()}
	p := bait.Planner{
		Home: home, Categories: config.Default().Baits.Categories, Rand: bait.NewRand(), Now: time.Now(),
		Detector: bait.AppDetector{Home: home, SystemAppsDir: filepath.Join(root, "none"), LookupBundleID: func(string) ([]string, error) { return nil, nil }},
	}
	if _, err := bait.Plant(p, w, &m, func(m bait.Manifest) error { return m.Save(deps.manifest) }); err != nil {
		t.Fatal(err)
	}
	if len(m.Baits) == 0 {
		t.Fatal("nothing was planted")
	}
	return deps, home
}

func TestUninstallRemovesEverything(t *testing.T) {
	deps, home := installedWithBaits(t)
	var out bytes.Buffer
	if err := runUninstall(&out, deps, true); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if left, _ := os.ReadDir(home); len(left) != 0 {
		t.Errorf("left in the home folder: %v", left)
	}
	for _, p := range []string{deps.installer.Support, deps.installer.Plist, deps.installer.Logs} {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s is still there", p)
		}
	}
	if s := out.String(); !strings.Contains(s, "Trapline is uninstalled.") || strings.Contains(s, "logs are still") {
		t.Errorf("output:\n%s", s)
	}
}

func TestUninstallKeepsTheLogs(t *testing.T) {
	deps, _ := installedWithBaits(t)
	var out bytes.Buffer
	if err := runUninstall(&out, deps, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(deps.installer.Logs); err != nil || !strings.Contains(out.String(), "--purge") {
		t.Errorf("%v\n%s", err, out.String())
	}
}

func TestUninstallProblems(t *testing.T) {
	deps, _ := installedWithBaits(t)
	notRoot := deps
	notRoot.euid = func() int { return 501 }
	if err := runUninstall(&bytes.Buffer{}, notRoot, true); !errors.Is(err, errNeedsRoot) {
		t.Errorf("not root: %v", err)
	}

	if err := os.WriteFile(filepath.Join(deps.installer.Support, "notes"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(deps.manifest, 0o644); err != nil { // not trusted any more
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runUninstall(&out, deps, true); err == nil || !strings.Contains(err.Error(), "the list of them stays in") {
		t.Errorf("bad manifest: %v", err)
	}
	if err := os.Chmod(deps.manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := runUninstall(&out, deps, true); err == nil || !strings.Contains(err.Error(), "1 path(s)") || !strings.Contains(out.String(), "still there") {
		t.Errorf("someone else's file: %v\n%s", err, out.String())
	}
}

func TestLiveInstallDeps(t *testing.T) {
	d := liveInstallDeps()
	if len(d.installer.State) != 6 || !slices.Contains(d.installer.State, bait.DefaultCopiesPath) || len(d.installer.LogFiles) != 12 || d.installer.Owner != 0 || d.installer.Group != 0 {
		t.Errorf("%+v", d.installer)
	}
	if job := daemonLog().Path; job != filepath.Join(d.installer.Logs, install.DaemonLog) || !slices.Contains(d.installer.LogFiles, "daemon.log.5") {
		t.Errorf("%s, %q", job, d.installer.LogFiles)
	}
}
