//go:build unix

package doctor

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/bait"
	"github.com/Mmolokii/trapline/internal/daemon"
	"github.com/Mmolokii/trapline/internal/install"
	"github.com/Mmolokii/trapline/internal/ipc"
	"github.com/Mmolokii/trapline/internal/source"
)

type launchd struct {
	loaded bool
	err    error
}

func (l *launchd) Loaded(string) (bool, error) { return l.loaded, l.err }
func (l *launchd) Load(string, string) error   { l.loaded = true; return nil }
func (l *launchd) Unload(string) error         { l.loaded = false; return nil }

// rig is a Mac on which everything is in order, until a test changes it.
type rig struct {
	Options
	launchd   *launchd
	st        daemon.Status
	statusErr error
	configErr error
	baits     []bait.CheckResult
	baitsErr  error
	looked    bool // at the decoys
}

func healthy(t *testing.T) *rig {
	t.Helper()
	root, err := os.MkdirTemp("/tmp", "tl") // a socket's path can't be long
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	for _, d := range []string{"AS", "LD", "LA", "Logs"} {
		if err := os.Mkdir(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	r := &rig{launchd: &launchd{}}
	support := filepath.Join(root, "AS", "Trapline")
	in := install.Installer{
		Paths: install.Paths{
			Support: support, Program: filepath.Join(support, "bin", "trapline"),
			Plist: filepath.Join(root, "LD", "x.plist"), AgentPlist: filepath.Join(root, "LA", "a.plist"), Logs: filepath.Join(root, "Logs", "Trapline"),
		},
		Launchd: r.launchd, Owner: os.Getuid(), Group: os.Getgid(),
	}
	if err := in.Install(strings.NewReader("x")); err != nil {
		t.Fatal(err)
	}
	socket := ipc.Socket{Path: filepath.Join(root, "s"), Owner: os.Getuid()}
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket.Path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	if err := os.Chmod(socket.Path, 0o666); err != nil {
		t.Fatal(err)
	}
	r.st = daemon.Status{Version: "v1", Build: "aa", Protected: true, Baits: 1, Agent: true, Started: time.Now(), Source: source.Health{State: source.StateHealthy}}
	r.baits = []bait.CheckResult{{Entry: bait.Entry{Path: "w", Dir: true}}, {Entry: bait.Entry{Path: "w/seed"}}}
	r.Options = Options{
		Installer: in, Socket: socket, Version: "v1", Build: "aa",
		Status:     func(context.Context) (daemon.Status, error) { return r.st, r.statusErr },
		LoadConfig: func() error { return r.configErr },
		Baits:      func() ([]bait.CheckResult, error) { r.looked = true; return r.baits, r.baitsErr },
	}
	return r
}

func TestAllIsWell(t *testing.T) {
	r := healthy(t)
	got := Run(t.Context(), r.Options)
	for _, c := range got {
		if c.State != OK || c.Fix != "" || c.Detail == "" {
			t.Errorf("%+v", c)
		}
	}
	if len(got) != 10 {
		t.Errorf("%d checks", len(got))
	}
}

func TestProblems(t *testing.T) {
	type want struct {
		name  string
		state State
		text  string // in the detail or the fix
	}
	src := func(s source.State, reason source.Reason) func(*rig) {
		return func(r *rig) { r.st.Source = source.Health{State: s, Reason: reason, Detail: "why"} }
	}
	problem := func(c daemon.ProblemCode) func(*rig) {
		return func(r *rig) { r.st.Problems = []daemon.Problem{{Code: c, Detail: "it broke"}} }
	}
	for name, tc := range map[string]struct {
		change func(r *rig)
		want   []want // every check that isn't ok
	}{
		"no agent": {
			func(r *rig) {
				r.st.Agent, r.st.Problems = false, []daemon.Problem{{Code: daemon.ProblemAgent, Detail: "x"}}
			},
			[]want{{"alerts", Warn, "trapline install"}},
		},
		"agent's job changed": {
			func(r *rig) { _ = os.WriteFile(r.Installer.AgentPlist, []byte("<plist/>"), 0o600) },
			[]want{{"installed files", Warn, "trapline install"}},
		},
		"program missing": {func(r *rig) { _ = os.Remove(r.Installer.Program) }, []want{{"installed files", Fail, "trapline install"}}},
		"program writable": {
			func(r *rig) { _ = os.Chmod(r.Installer.Program, 0o777) },
			[]want{{"installed files", Fail, "from a copy you trust"}},
		},
		"folder writable": {
			func(r *rig) { _ = os.Chmod(r.Installer.Support, 0o777) },
			[]want{{"installed files", Fail, "sudo chmod 755 '"}},
		},
		"another job": {
			func(r *rig) { _ = os.WriteFile(r.Installer.Plist, []byte("<plist/>"), 0o600) },
			[]want{{"installed files", Warn, "trapline install"}},
		},
		"not loaded": {
			func(r *rig) { r.launchd.loaded, r.statusErr = false, ipc.ErrNotRunning },
			[]want{{"launchd job", Fail, "install"}, {"daemon", Fail, "sudo trapline install"}},
		},
		"launchctl broken": {func(r *rig) { r.launchd.err = errors.New("oops") }, []want{{"launchd job", Fail, "oops"}}},
		"daemon crashes":   {func(r *rig) { r.statusErr = ipc.ErrNotRunning }, []want{{"daemon", Fail, "daemon.log"}}},
		"an impostor":      {func(r *rig) { r.statusErr = fmt.Errorf("x: %w", ipc.ErrNotDaemon) }, []want{{"daemon", Fail, "lsof"}}},
		"another user": {
			func(r *rig) { r.statusErr = ipc.Errorf(ipc.CodeForbidden, "no") },
			[]want{{"daemon", Fail, "with sudo"}},
		},
		"private config": {func(r *rig) { r.configErr = fmt.Errorf("open: %w", fs.ErrPermission) }, []want{{"configuration", Skipped, "sudo trapline doctor"}}},
		"bad config":     {func(r *rig) { r.configErr = errors.New("line 3") }, []want{{"configuration", Fail, "line 3"}}},
		"socket mode":    {func(r *rig) { _ = os.Chmod(r.Socket.Path, 0o600) }, []want{{"socket", Fail, "kickstart"}}},
		"no socket":      {func(r *rig) { r.Socket.Path += "2" }, []want{{"socket", Fail, "no such file"}}},
		"old daemon":     {func(r *rig) { r.st.Version = "v0" }, []want{{"version", Warn, "v0"}}},
		"no access":      {src(source.StateFailed, source.ReasonFDAMissing), []want{{"Full Disk Access", Fail, "Click +"}, {"file events", Fail, "as above"}}},
		"stale access": {
			func(r *rig) {
				src(source.StateFailed, source.ReasonFDAMissing)(r)
				r.st.GrantedToOlderBuild = true
			},
			[]want{{"Full Disk Access", Fail, "older build"}, {"file events", Fail, "as above"}},
		},
		"starting":     {src(source.StateStarting, ""), []want{{"Full Disk Access", Skipped, "not known"}, {"file events", Fail, "few seconds"}}},
		"not root":     {src(source.StateFailed, source.ReasonNotRoot), []want{{"Full Disk Access", Skipped, ""}, {"file events", Fail, "as root"}}},
		"new macOS":    {src(source.StateDegraded, source.ReasonDecodeError), []want{{"file events", Warn, "why"}}},
		"no such type": {src(source.StateFailed, source.ReasonUnknownEvent), []want{{"Full Disk Access", Skipped, ""}, {"file events", Fail, "newer one"}}},
		"lost events":  {src(source.StateDegraded, source.ReasonDropped), []want{{"file events", Warn, "uses the disk"}}},
		"manifest":     {problem(daemon.ProblemManifest), []want{{"list of decoys", Fail, "daemon.log"}}},
		"audit log":    {problem(daemon.ProblemAudit), []want{{"audit log", Fail, "df -h"}}},
		"backlog":      {problem(daemon.ProblemBacklog), []want{{"incidents", Warn, "trapline logs"}}},
		"panic":        {problem(daemon.ProblemPanic), []want{{"daemon errors", Warn, "report"}}},
		"a new kind":   {problem("flux"), []want{{"flux", Warn, "it broke"}}},
		"checked twice": {func(r *rig) {
			r.st.Problems = []daemon.Problem{{Code: daemon.ProblemSource}, {Code: daemon.ProblemNoBaits}}
		}, nil},
		"no decoys":       {func(r *rig) { r.baits = nil }, []want{{"decoys", Fail, "baits plant"}}},
		"decoy gone":      {func(r *rig) { r.baits[1].State = bait.Absent }, []want{{"decoys", Warn, "~/w/seed: missing"}}},
		"not all watched": {func(r *rig) { r.st.Baits = 0 }, []want{{"decoys", Fail, "watches 0"}}},
		"needs root":      {func(r *rig) { r.baitsErr = fs.ErrPermission }, []want{{"decoys", Skipped, "sudo trapline doctor"}}},
		"bad list":        {func(r *rig) { r.baitsErr = bait.ErrUntrustedManifest }, []want{{"decoys", Fail, "ls -le"}}},
	} {
		t.Run(name, func(t *testing.T) {
			r := healthy(t)
			tc.change(r)
			var bad []Check
			for _, c := range Run(t.Context(), r.Options) {
				if c.State != OK {
					bad = append(bad, c)
				}
				if (c.State == OK) != (c.Fix == "") {
					t.Errorf("a fix is for what isn't ok, and only for that: %+v", c)
				}
				if c.FullDiskAccess != (c.Name == "Full Disk Access" && c.State == Fail) {
					t.Errorf("System Settings: %+v", c)
				}
			}
			if len(bad) != len(tc.want) {
				t.Fatalf("got %+v", bad)
			}
			for i, w := range tc.want {
				if c := bad[i]; c.Name != w.name || c.State != w.state || !strings.Contains(c.Detail+c.Fix, w.text) {
					t.Errorf("got %+v, want %+v", c, w)
				}
			}
		})
	}
}

// Another build that opens the decoys would be frozen by the daemon.
func TestAnotherBuildDoesNotTouchTheDecoys(t *testing.T) {
	for _, builds := range [][2]string{{"aa", "bb"}, {"", ""}} {
		r := healthy(t)
		r.Build, r.st.Build = builds[0], builds[1]
		got := Run(t.Context(), r.Options)
		if c := got[len(got)-1]; r.looked || c.State != Skipped || !strings.Contains(c.Fix, r.Installer.Program) {
			t.Errorf("%v: looked %v, %+v", builds, r.looked, c)
		}
	}
	r := healthy(t)
	r.Build, r.statusErr = "bb", ipc.ErrNotRunning
	if Run(t.Context(), r.Options); !r.looked {
		t.Error("nobody watches, so the decoys can be checked")
	}
}

func TestLostEventsAreMentioned(t *testing.T) {
	r := healthy(t)
	r.st.Source.Dropped = 3
	for _, c := range Run(t.Context(), r.Options) {
		if c.Name == "file events" && (c.State != OK || !strings.Contains(c.Detail, "3 event(s) lost")) {
			t.Errorf("%+v", c)
		}
	}
}
