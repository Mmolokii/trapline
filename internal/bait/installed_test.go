package bait

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeLookup is a Launch Services stand-in: bundle ID → app paths.
type fakeLookup map[string][]string

func (f fakeLookup) lookup(id string) ([]string, error) {
	if id == "broken" {
		return nil, errors.New("lsd not responding")
	}
	return f[id], nil
}

type detectorEnv struct {
	home, apps string
	d          AppDetector
}

func newDetectorEnv(t *testing.T, lk fakeLookup) detectorEnv {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	apps := filepath.Join(root, "Applications")
	for _, d := range []string{home, apps, filepath.Join(home, "Applications")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return detectorEnv{home, apps, AppDetector{
		Home:           home,
		SystemAppsDir:  apps,
		LookupBundleID: lk.lookup,
	}}
}

func mkdir(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
}

var vivaldi = Decoy{
	Name:  "vivaldi",
	App:   &App{Name: "Vivaldi", Bundles: []string{"Vivaldi.app"}, BundleIDs: []string{"com.vivaldi.Vivaldi"}},
	Roots: []string{"Library/Application Support/Vivaldi"},
}

func signals(ev []Evidence) []Signal {
	var out []Signal
	for _, e := range ev {
		out = append(out, e.Signal)
	}
	return out
}

func TestNotInstalled(t *testing.T) {
	env := newDetectorEnv(t, fakeLookup{})
	ev, err := env.d.Detect(vivaldi)
	if err != nil || len(ev) != 0 {
		t.Fatalf("Detect = %v, %v; want no evidence", ev, err)
	}
	if Installed(ev) {
		t.Error("Installed(nil) = true")
	}
}

// Each signal on its own is enough to count the app as installed, and each is
// reported with what was found, for `baits plant --explain`.
func TestEachSignalAloneMeansInstalled(t *testing.T) {
	cases := map[Signal]func(env detectorEnv) string{
		SignalSystemApps: func(env detectorEnv) string {
			p := filepath.Join(env.apps, "Vivaldi.app")
			mkdir(t, p)
			return p
		},
		SignalSystemAppsSubfolder: func(env detectorEnv) string {
			p := filepath.Join(env.apps, "Setapp", "Vivaldi.app")
			mkdir(t, p)
			return p
		},
		SignalUserApps: func(env detectorEnv) string {
			p := filepath.Join(env.home, "Applications", "Vivaldi.app")
			mkdir(t, p)
			return p
		},
		SignalDataDir: func(env detectorEnv) string {
			p := filepath.Join(env.home, "Library", "Application Support", "Vivaldi")
			mkdir(t, p)
			return p
		},
	}
	for sig, setup := range cases {
		t.Run(string(sig), func(t *testing.T) {
			env := newDetectorEnv(t, fakeLookup{})
			want := setup(env)
			ev, err := env.d.Detect(vivaldi)
			if err != nil {
				t.Fatal(err)
			}
			if len(ev) != 1 || ev[0].Signal != sig || ev[0].Detail != want || !Installed(ev) {
				t.Errorf("evidence = %+v, want one %s at %s", ev, sig, want)
			}
		})
	}
	t.Run(string(SignalLaunchServices), func(t *testing.T) {
		env := newDetectorEnv(t, fakeLookup{"com.vivaldi.Vivaldi": {"/Volumes/Apps/Vivaldi.app"}})
		ev, err := env.d.Detect(vivaldi)
		if err != nil || len(ev) != 1 || ev[0].Signal != SignalLaunchServices || ev[0].Detail != "/Volumes/Apps/Vivaldi.app" {
			t.Errorf("evidence = %+v, %v", ev, err)
		}
	})
}

func TestAllSignalsReported(t *testing.T) {
	env := newDetectorEnv(t, fakeLookup{"com.vivaldi.Vivaldi": {"/Applications/Vivaldi.app"}})
	mkdir(t, filepath.Join(env.apps, "Vivaldi.app"))
	mkdir(t, filepath.Join(env.home, "Applications", "Vivaldi.app"))
	mkdir(t, filepath.Join(env.home, "Library", "Application Support", "Vivaldi"))
	ev, err := env.d.Detect(vivaldi)
	if err != nil {
		t.Fatal(err)
	}
	if got := signals(ev); len(got) != 4 {
		t.Errorf("signals = %v, want all four", got)
	}
}

// A data directory that's a symlink, a file, or anything else still counts:
// the planner must never write there (ADR 0007 rule 3).
func TestDataDirAsSymlinkOrFileCounts(t *testing.T) {
	env := newDetectorEnv(t, fakeLookup{})
	parent := filepath.Join(env.home, "Library", "Application Support")
	mkdir(t, parent)
	if err := os.Symlink("/nonexistent/target", filepath.Join(parent, "Vivaldi")); err != nil {
		t.Fatal(err)
	}
	ev, err := env.d.Detect(vivaldi)
	if err != nil || !Installed(ev) || ev[0].Signal != SignalDataDir {
		t.Errorf("dangling symlink data dir: %+v, %v", ev, err)
	}
}

// When a check fails for any reason other than "doesn't exist", Detect
// reports an error: the planner then treats the app as installed and skips
// it, because guessing "not installed" could put a decoy over real data.
func TestUncertainChecksAreErrors(t *testing.T) {
	env := newDetectorEnv(t, fakeLookup{})
	d := vivaldi
	d.App = &App{Name: "Vivaldi", Bundles: []string{"Vivaldi.app"}, BundleIDs: []string{"broken"}}
	if _, err := env.d.Detect(d); err == nil || !strings.Contains(err.Error(), "lsd not responding") {
		t.Errorf("lookup failure: err = %v", err)
	}

	env = newDetectorEnv(t, fakeLookup{})
	env.d.lstat = func(string) (fs.FileInfo, error) { return nil, fs.ErrPermission }
	if _, err := env.d.Detect(vivaldi); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("stat failure: err = %v", err)
	}
}

func TestUnreadableAppsDirIsAnError(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can read a 0000 directory")
	}
	env := newDetectorEnv(t, fakeLookup{})
	if err := os.Chmod(env.apps, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(env.apps, 0o755) })
	if _, err := env.d.Detect(vivaldi); err == nil {
		t.Error("unreadable /Applications accepted as 'not installed'")
	}
}

func TestMissingAppsDirsAreFine(t *testing.T) {
	env := newDetectorEnv(t, fakeLookup{})
	env.d.SystemAppsDir = filepath.Join(env.home, "no-such-dir")
	if err := os.Remove(filepath.Join(env.home, "Applications")); err != nil {
		t.Fatal(err)
	}
	if ev, err := env.d.Detect(vivaldi); err != nil || len(ev) != 0 {
		t.Errorf("missing app folders: %+v, %v", ev, err)
	}
}

func TestDetectRequiresAppAndHome(t *testing.T) {
	env := newDetectorEnv(t, fakeLookup{})
	if _, err := env.d.Detect(Decoy{Name: "ssh-key", Roots: []string{".ssh"}}); err == nil {
		t.Error("decoy without an App accepted")
	}
	env.d.Home = "relative/home"
	if _, err := env.d.Detect(vivaldi); err == nil {
		t.Error("relative home accepted")
	}
	env.d.Home = env.home
	env.d.LookupBundleID = nil
	if _, err := env.d.Detect(vivaldi); err == nil {
		t.Error("missing Launch Services lookup accepted")
	}
}

func TestBundleNamesAreNotGlobs(t *testing.T) {
	env := newDetectorEnv(t, fakeLookup{})
	mkdir(t, filepath.Join(env.apps, "Viv?ldi.app")) // not the same app
	mkdir(t, filepath.Join(env.apps, "Setapp", "Other.app"))
	d := vivaldi
	d.App = &App{Name: "Vivaldi", Bundles: []string{"Viv*.app"}}
	if ev, err := env.d.Detect(d); err != nil || len(ev) != 0 {
		t.Errorf("a bundle name was treated as a pattern: %+v, %v", ev, err)
	}
}

func TestEvidenceString(t *testing.T) {
	e := Evidence{Signal: SignalLaunchServices, Detail: "/Applications/X.app"}
	if got := e.String(); got != "launch-services: /Applications/X.app" {
		t.Errorf("String() = %q", got)
	}
}
