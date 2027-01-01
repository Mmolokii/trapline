//go:build unix

package install

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

type fakeLaunchd struct {
	loaded                      bool
	calls                       []string
	loadedErr, loadErr, stopErr error
	atLoad                      func()
}

func (f *fakeLaunchd) Loaded(string) (bool, error) { return f.loaded, f.loadedErr }

func (f *fakeLaunchd) Load(label, plist string) error {
	f.calls = append(f.calls, "load "+label+" "+filepath.Base(plist))
	if f.atLoad != nil {
		f.atLoad()
	}
	f.loaded = f.loadErr == nil
	return f.loadErr
}

func (f *fakeLaunchd) Unload(string) error {
	f.calls = append(f.calls, "unload")
	if f.stopErr == nil {
		f.loaded = false
	}
	return f.stopErr
}

// setup returns an installer for a Mac in a temporary folder.
func setup(t *testing.T) (Installer, *fakeLaunchd, string) {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"AS", "LD", "LA", "Logs"} {
		if err := os.Mkdir(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	l := &fakeLaunchd{}
	support := filepath.Join(root, "AS", "Trapline")
	return Installer{
		Paths: Paths{
			Support: support, Program: filepath.Join(support, "bin", "trapline"),
			Plist: filepath.Join(root, "LD", "x.plist"), AgentPlist: filepath.Join(root, "LA", "a.plist"), Logs: filepath.Join(root, "Logs", "Trapline"),
			State:    []string{filepath.Join(support, "config.yaml"), filepath.Join(support, "manifest.json")},
			LogFiles: []string{DaemonLog, "audit.jsonl"},
		},
		Launchd: l, Owner: os.Getuid(), Group: os.Getgid(),
	}, l, root
}

func mustWrite(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func files(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(root, p)
			out = append(out, rel)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestInstallAndUpdate(t *testing.T) {
	in, l, root := setup(t)
	l.atLoad = func() {
		for _, p := range []string{in.Program, in.Plist} {
			if _, err := os.Stat(p); err != nil {
				t.Errorf("started before everything was in place: %v", err)
			}
		}
	}
	for _, version := range []string{"one", "two"} {
		if err := in.Install(strings.NewReader(version)); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(in.Program); string(b) != version {
			t.Errorf("the program is %q", b)
		}
	}
	if want := []string{"load " + Label + " x.plist", "unload", "load " + Label + " x.plist"}; !slices.Equal(l.calls, want) {
		t.Errorf("launchd: %v", l.calls)
	}
	for p, mode := range map[string]fs.FileMode{in.Program: 0o755, in.Plist: 0o644, in.Support: 0o755 | fs.ModeDir, in.Logs: 0o755 | fs.ModeDir} {
		if fi, err := os.Lstat(p); err != nil || fi.Mode() != mode {
			t.Errorf("%s: %v, %v; want %v", p, fi.Mode(), err, mode)
		}
	}
	if got := files(t, root); len(got) != 3 {
		t.Errorf("files left behind: %v", got)
	}
}

// TestAgent: it starts after the daemon for the user at the screen, and a
// problem with it doesn't stop anything else.
func TestAgent(t *testing.T) {
	in, l, root := setup(t)
	session := &fakeLaunchd{atLoad: func() {
		if !l.loaded {
			t.Error("the agent started before the daemon")
		}
	}}
	in.Session = session
	for range 2 {
		if err := in.Install(strings.NewReader("x")); err != nil {
			t.Fatal(err)
		}
	}
	load := "load " + AgentLabel + " a.plist"
	if !slices.Equal(session.calls, []string{load, "unload", load}) {
		t.Errorf("the user's launchd: %v", session.calls)
	}
	if fi, err := os.Lstat(in.AgentPlist); err != nil || fi.Mode() != 0o644 {
		t.Errorf("the job: %v, %v", fi, err)
	}

	broken := errors.New("broken")
	session.atLoad, session.loadErr = nil, broken
	if err := in.Install(strings.NewReader("x")); !errors.Is(err, ErrAgent) || !errors.Is(err, broken) || !l.loaded {
		t.Errorf("Install() = %v, daemon running: %v", err, l.loaded)
	}
	session.loaded, session.stopErr = true, broken
	got, err := in.Uninstall(true, func() error { return nil }, "")
	if err != nil || got[0].Err == nil || len(files(t, root)) != 0 {
		t.Errorf("uninstall: %v, %+v, left %v", err, got, files(t, root))
	}
}

func TestPlist(t *testing.T) {
	in, _, _ := setup(t)
	in.Program = "/x/a&b<c>/trapline"
	p := string(in.plist())
	for _, want := range []string{
		"<string>" + Label + "</string>", "<string>/x/a&amp;b&lt;c&gt;/trapline</string>\n\t\t<string>daemon</string>",
		"<string>Interactive</string>", in.Logs + "/daemon.log</string>", "<key>KeepAlive</key>\n\t<true/>", "<key>RunAtLoad</key>\n\t<true/>",
	} {
		if !strings.Contains(p, want) {
			t.Errorf("no %q in\n%s", want, p)
		}
	}
	ap := string(in.agentPlist())
	for _, want := range []string{
		"<string>" + AgentLabel + "</string>", "<string>/x/a&amp;b&lt;c&gt;/trapline</string>\n\t\t<string>agent</string>",
		"<string>Aqua</string>", "<key>KeepAlive</key>\n\t<true/>", "<key>RunAtLoad</key>\n\t<true/>",
	} {
		if !strings.Contains(ap, want) {
			t.Errorf("no %q in\n%s", want, ap)
		}
	}
	if runtime.GOOS != "darwin" {
		return
	}
	for _, content := range []string{p, ap} {
		file := filepath.Join(t.TempDir(), "x.plist")
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.CommandContext(t.Context(), "/usr/bin/plutil", "-lint", file).CombinedOutput(); err != nil {
			t.Errorf("plutil: %s", out)
		}
	}
}

// Anything that someone else could change must stop the installation before
// a file is written.
func TestInstallRefusesUnsafeFolders(t *testing.T) {
	for name, spoil := range map[string]func(in *Installer, root string) error{
		"others can write": func(in *Installer, _ string) error {
			return errors.Join(os.Mkdir(in.Support, 0o755), os.Chmod(in.Support, 0o777))
		},
		"the group can write": func(in *Installer, _ string) error {
			return errors.Join(os.Mkdir(in.Support, 0o755), os.Chmod(in.Support, 0o775))
		},
		"a link":             func(in *Installer, root string) error { return os.Symlink(root, in.Support) },
		"a file":             func(in *Installer, _ string) error { return os.WriteFile(in.Support, nil, 0o600) },
		"the folder above":   func(_ *Installer, root string) error { return os.Chmod(filepath.Join(root, "AS"), 0o777) },
		"the jobs folder":    func(_ *Installer, root string) error { return os.Chmod(filepath.Join(root, "LD"), 0o777) },
		"the agents folder":  func(_ *Installer, root string) error { return os.Chmod(filepath.Join(root, "LA"), 0o777) },
		"the logs folder":    func(in *Installer, root string) error { return os.Symlink(root, in.Logs) },
		"belongs to someone": func(in *Installer, _ string) error { in.Owner += 12345; return nil },
	} {
		t.Run(name, func(t *testing.T) {
			in, l, _ := setup(t)
			if err := spoil(&in, filepath.Dir(filepath.Dir(in.Plist))); err != nil {
				t.Fatal(err)
			}
			if err := in.Install(strings.NewReader("x")); !errors.Is(err, ErrInsecure) {
				t.Errorf("Install() = %v", err)
			}
			_, err := os.Lstat(in.Program)
			if len(l.calls) != 0 || err == nil {
				t.Errorf("something was installed: %v", l.calls)
			}
		})
	}
}

// A link put in the program's place is replaced, not written through.
func TestInstallReplacesALink(t *testing.T) {
	in, _, root := setup(t)
	if err := os.MkdirAll(filepath.Dir(in.Program), 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "target")
	mustWrite(t, target)
	if err := os.Symlink(target, in.Program); err != nil {
		t.Fatal(err)
	}
	if err := in.Install(strings.NewReader("new")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "x" {
		t.Errorf("the link's target is now %q", b)
	}
	if fi, err := os.Lstat(in.Program); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("the program: %v, %v", fi, err)
	}
}

type badReader struct{}

func (badReader) Read([]byte) (int, error) { return 0, errors.New("disk error") }

func TestInstallFailures(t *testing.T) {
	broken := errors.New("broken")
	in, l, root := setup(t)
	if err := in.Install(badReader{}); err == nil || len(l.calls) != 0 || len(files(t, root)) != 0 {
		t.Errorf("a copy that failed: %v, %v, %v", err, l.calls, files(t, root))
	}
	l.loadErr = broken
	if err := in.Install(strings.NewReader("x")); !errors.Is(err, broken) {
		t.Errorf("load: %v", err)
	}
	l.loadErr, l.loaded, l.stopErr = nil, true, broken
	if err := in.Install(strings.NewReader("y")); !errors.Is(err, broken) {
		t.Errorf("unload: %v", err)
	}
	if b, _ := os.ReadFile(in.Program); string(b) != "x" {
		t.Error("the program was replaced under a running daemon")
	}
	l.loadedErr = broken
	if err := in.Install(strings.NewReader("y")); !errors.Is(err, broken) {
		t.Errorf("loaded: %v", err)
	}
	if r, err := in.Uninstall(true, func() error { t.Error("baits removed"); return nil }, ""); !errors.Is(err, broken) || r != nil {
		t.Errorf("uninstall while it can't be stopped: %v, %v", r, err)
	}
}

func installed(t *testing.T) (Installer, *fakeLaunchd, string) {
	t.Helper()
	in, l, root := setup(t)
	if err := in.Install(strings.NewReader("x")); err != nil {
		t.Fatal(err)
	}
	for _, p := range append(slices.Clone(in.State), filepath.Join(in.Logs, DaemonLog), filepath.Join(in.Logs, "audit.jsonl")) {
		mustWrite(t, p)
	}
	return in, l, root
}

func TestUninstall(t *testing.T) {
	in, l, root := installed(t)
	got, err := in.Uninstall(false, func() error {
		if l.loaded {
			t.Error("the daemon runs while the baits are removed")
		}
		return nil
	}, in.State[1])
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range got {
		if r.Err != nil || !r.Found {
			t.Errorf("%+v", r)
		}
	}
	if left := files(t, root); !slices.Equal(left, []string{"Logs/Trapline/audit.jsonl", "Logs/Trapline/daemon.log"}) {
		t.Errorf("left: %v", left)
	}
	if _, err := os.Lstat(in.Support); !errors.Is(err, fs.ErrNotExist) {
		t.Error("the folder is still there")
	}

	// Again, with the logs. What has gone already is no problem.
	got, err = in.Uninstall(true, func() error { return nil }, in.State[1])
	if err != nil || len(files(t, root)) != 0 {
		t.Errorf("purge: %v, left %v", err, files(t, root))
	}
	for _, r := range got {
		if r.Err != nil || r.Found != strings.HasPrefix(r.Path, in.Logs) {
			t.Errorf("%+v", r)
		}
	}
	if _, err := os.Lstat(in.Logs); !errors.Is(err, fs.ErrNotExist) {
		t.Error("the log folder is still there")
	}
}

func TestUninstallKeepsTheListOfBaitsItCouldNotRemove(t *testing.T) {
	in, _, _ := installed(t)
	broken := errors.New("broken")
	got, err := in.Uninstall(true, func() error { return broken }, in.State[1])
	if !errors.Is(err, broken) {
		t.Fatal(err)
	}
	for _, r := range got {
		if r.Err != nil {
			t.Errorf("%+v", r)
		}
	}
	if _, err := os.Stat(in.State[1]); err != nil {
		t.Error("the list of baits has gone")
	}
	if _, err := os.Stat(in.Program); err == nil {
		t.Error("the program is still there")
	}
}

func TestUninstallLeavesOtherFilesAlone(t *testing.T) {
	in, _, _ := installed(t)
	theirs := filepath.Join(in.Support, "notes.txt")
	mustWrite(t, theirs)
	got, err := in.Uninstall(false, func() error { return nil }, "")
	if err != nil {
		t.Fatal(err)
	}
	if last := got[len(got)-1]; last.Path != in.Support || last.Err == nil {
		t.Errorf("the folder isn't reported: %+v", last)
	}
	if _, err := os.Stat(theirs); err != nil {
		t.Error("someone else's file was removed")
	}
}

func TestDefault(t *testing.T) {
	p := Default()
	if p.Program != "/Library/Application Support/Trapline/bin/trapline" || !strings.HasPrefix(p.Plist, "/Library/LaunchDaemons/") {
		t.Errorf("%+v", p)
	}
}

// A step that fails stops the rest, and says which one it was.
func TestInstallStopsAtAFailingStep(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root may write anywhere")
	}
	for name, tc := range map[string]struct {
		spoil func(in *Installer) error
		want  string
	}{
		"no folder for the logs": {func(in *Installer) error { return os.Remove(filepath.Dir(in.Logs)) }, "lstat"},
		"can't make a folder":    {func(in *Installer) error { return os.Chmod(filepath.Dir(in.Support), 0o555) }, "permission denied"},
		"can't write the job":    {func(in *Installer) error { return os.Chmod(filepath.Dir(in.Plist), 0o555) }, "write the launchd job"},
		"can't give it away":     {func(in *Installer) error { in.Group = 54321; return nil }, "operation not permitted"},
	} {
		t.Run(name, func(t *testing.T) {
			in, l, _ := setup(t)
			if err := tc.spoil(&in); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { // so that the folder can be removed
				_ = os.Chmod(filepath.Dir(in.Support), 0o755)
				_ = os.Chmod(filepath.Dir(in.Plist), 0o755)
			})
			if err := in.Install(strings.NewReader("x")); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Install() = %v, want %q", err, tc.want)
			}
			if len(l.calls) != 0 {
				t.Errorf("launchd: %v", l.calls)
			}
		})
	}
}

func TestCheck(t *testing.T) {
	in, _, _ := installed(t)
	if got := in.Check(); len(got) != 0 {
		t.Errorf("just installed: %+v", got)
	}
	for name, tc := range map[string]struct {
		spoil  func(in *Installer) error
		path   func(in Installer) string
		want   error
		folder bool
	}{
		"program missing":  {func(in *Installer) error { return os.Remove(in.Program) }, func(in Installer) string { return in.Program }, fs.ErrNotExist, false},
		"program writable": {func(in *Installer) error { return os.Chmod(in.Program, 0o775) }, func(in Installer) string { return in.Program }, ErrInsecure, false},
		"job writable":     {func(in *Installer) error { return os.Chmod(in.Plist, 0o666) }, func(in Installer) string { return in.Plist }, ErrInsecure, false},
		"job is a link": {func(in *Installer) error {
			return errors.Join(os.Rename(in.Plist, in.Plist+"2"), os.Symlink(in.Plist+"2", in.Plist))
		}, func(in Installer) string { return in.Plist }, ErrInsecure, false},
		"job differs": {func(in *Installer) error { return os.WriteFile(in.Plist, []byte("x"), 0o600) }, func(in Installer) string { return in.Plist }, ErrDiffers, false},
		"folder":      {func(in *Installer) error { return os.Chmod(in.Support, 0o777) }, func(in Installer) string { return in.Support }, ErrInsecure, true},
		"folder above": {
			func(in *Installer) error { return os.Chmod(filepath.Dir(in.Support), 0o777) },
			func(in Installer) string { return filepath.Dir(in.Support) }, ErrInsecure, true,
		},
		"jobs folder": {
			func(in *Installer) error { return os.Chmod(filepath.Dir(in.Plist), 0o777) },
			func(in Installer) string { return filepath.Dir(in.Plist) }, ErrInsecure, true,
		},
		"logs": {func(in *Installer) error { return os.Chmod(in.Logs, 0o777) }, func(in Installer) string { return in.Logs }, ErrInsecure, true},
	} {
		t.Run(name, func(t *testing.T) {
			in, _, _ := installed(t)
			if err := tc.spoil(&in); err != nil {
				t.Fatal(err)
			}
			got := in.Check()
			if len(got) != 1 || got[0].Path != tc.path(in) || !errors.Is(got[0].Err, tc.want) || got[0].Folder != tc.folder {
				t.Errorf("Check() = %+v", got)
			}
		})
	}
}
