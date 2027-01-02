package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/audit"
	"github.com/Mmolokii/trapline/internal/bait"
	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/daemon"
	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/ipc"
	"github.com/Mmolokii/trapline/internal/respond"
	"github.com/Mmolokii/trapline/internal/source"
	"github.com/Mmolokii/trapline/internal/source/eslogger"
	"github.com/Mmolokii/trapline/internal/source/sourcetest"
)

// stubPlatform knows this process and one offender.
type stubPlatform struct {
	mu       sync.Mutex
	offender respond.Live
}

func (p *stubPlatform) Inspect(pid int) (respond.Live, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch pid {
	case os.Getpid():
		return respond.Live{Process: event.Process{PID: pid, PIDVersion: 7, CDHash: "1111111111111111111111111111111111111111"}}, nil
	case p.offender.Process.PID:
		return p.offender, nil
	}
	return respond.Live{}, detect.ErrNoProcess
}

func (p *stubPlatform) Suspend(int) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.offender.Suspended = true
	return nil
}

func (p *stubPlatform) Unsuspend(int) error { return errors.New("not expected") }

func (p *stubPlatform) Signal(int, uint32, respond.Signal) error { return errors.New("not expected") }

type nobody struct{}

func (nobody) Lookup(int) (detect.ProcInfo, error) { return detect.ProcInfo{}, detect.ErrNoProcess }

// daemonRig is a daemon's surroundings in a temporary directory.
func daemonRig(t *testing.T) (daemonDeps, chan func(event.Event) bool) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "tl") // a socket's path can't be long
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	handles := make(chan func(event.Event) bool, 1)
	cfg := config.Default()
	cfg.Mode = config.ModeEnforcing
	return daemonDeps{
		euid:         func() int { return 0 },
		loadConfig:   func() (config.Config, config.Source, error) { return cfg, config.SourceDefaults, nil },
		manifestPath: filepath.Join(dir, "manifest.json"),
		copiesPath:   filepath.Join(dir, "copies.json"),
		owner:        os.Getuid(),
		audit:        audit.Files{Path: filepath.Join(dir, "log", "audit.jsonl"), MaxSize: 1 << 20, Keep: 1, Owner: os.Getuid()},
		socket:       ipc.Socket{Path: filepath.Join(dir, "s"), Owner: os.Getuid()},
		start: func(ctx context.Context, cfg eslogger.Config) (source.Source, error) {
			handles <- cfg.Handle
			return sourcetest.New(ctx, 8), nil
		},
		platform: &stubPlatform{offender: respond.Live{Process: event.Process{PID: 4242, PIDVersion: 3, SigningID: "a.out", SignatureValid: true, CDHash: "2222222222222222222222222222222222222222"}}},
		lookup:   nobody{},
		access:   func(int) (ipc.Access, error) { return ipc.Read, nil },
	}, handles
}

// A copy of a decoy is still watched by the next daemon, also if it was moved
// in between.
func TestDaemonKeepsWatchingCopies(t *testing.T) {
	deps, handles := daemonRig(t)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := bait.Manifest{V: 1, Home: "/Users/user", UID: os.Getuid(), Baits: []bait.Planted{{
		Decoy: "exodus", Category: "wallet", Severity: bait.SeverityFreeze, Entries: []bait.Entry{{Path: "w/seed.seco"}},
	}}}
	if err := m.Save(deps.manifestPath); err != nil {
		t.Fatal(err)
	}
	here, moved := filepath.Join(dir, "copy"), filepath.Join(dir, "moved")
	if err := os.WriteFile(here, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(e event.Event) {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- runDaemon(ctx, io.Discard, deps) }()
		handle := <-handles
		e.Time = time.Now()
		e.Process = event.Process{PID: 4242, PIDVersion: 3, SigningID: "a.out", SignatureValid: true, CDHash: "2222222222222222222222222222222222222222"}
		handle(e)
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	run(event.Event{Op: event.OpClone, File: event.File{Path: "/Users/user/w/seed.seco"}, DestPath: here})
	if err := os.Rename(here, moved); err != nil {
		t.Fatal(err)
	}
	run(event.Event{Op: event.OpOpen, File: event.File{Path: moved}})
	var got []string
	if _, err := deps.audit.Read(func(r audit.Record, _ []byte) error {
		if r.Kind == audit.KindDetection {
			got = append(got, r.Detection.Kind+" "+filepath.Base(r.Bait))
		}
		return nil
	}); err != nil || strings.Join(got, ", ") != "copy seed.seco, read moved" {
		t.Errorf("%v, %v", got, err)
	}
}

// A decoy's folder was moved while the daemon wasn't running (#178).
func TestDaemonFindsAMovedDecoy(t *testing.T) {
	deps, handles := daemonRig(t)
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	entries, err := bait.Writer{Home: home, UID: os.Getuid(), GID: os.Getgid()}.Write(bait.Item{
		Category: "wallet", Decoy: "exodus", Severity: bait.SeverityFreeze, Root: "w", DirMode: 0o700,
		Files: []bait.File{{Path: "seed.seco", Mode: 0o600, Content: []byte("fake"), ModTime: time.Now().Add(-time.Hour)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	m := bait.Manifest{V: 1, Home: home, UID: os.Getuid(), Baits: []bait.Planted{{Decoy: "exodus", Category: "wallet", Severity: bait.SeverityFreeze, Entries: entries}}}
	if err := m.Save(deps.manifestPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(home, "w"), filepath.Join(home, "moved")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- runDaemon(ctx, io.Discard, deps) }()
	handle := <-handles
	handle(event.Event{
		Time: time.Now(), Op: event.OpOpen, File: event.File{Path: filepath.Join(home, "moved", "seed.seco")},
		Process: event.Process{PID: 4242, PIDVersion: 3, SigningID: "a.out", SignatureValid: true, CDHash: "2222222222222222222222222222222222222222"},
	})
	cancel() // what was found is still recorded
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	found := 0
	if _, err := deps.audit.Read(func(r audit.Record, _ []byte) error {
		if r.Kind != audit.KindAction {
			found++
		}
		return nil
	}); err != nil || found != 1 {
		t.Errorf("%d detections, %v; want 1", found, err)
	}
}

func TestDaemonFreezesRecordsAndAnswers(t *testing.T) {
	deps, handles := daemonRig(t)
	m := bait.Manifest{V: 1, Home: "/Users/user", UID: os.Getuid(), Baits: []bait.Planted{{
		Decoy: "exodus", Category: "wallet", Severity: bait.SeverityFreeze, Entries: []bait.Entry{{Path: "w/seed.seco"}},
	}}}
	if err := m.Save(deps.manifestPath); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var log bytes.Buffer // read only after the daemon has returned
	done := make(chan error, 1)
	go func() { done <- runDaemon(ctx, &log, deps) }()
	handle := <-handles

	c, err := deps.socket.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	open := func(p event.Process) {
		handle(event.Event{Time: time.Now(), Op: event.OpOpen, File: event.File{Path: "/Users/user/w/seed.seco"}, Process: p})
	}
	open(event.Process{PID: 999, PIDVersion: 1, SignatureValid: true, Hardened: true, CDHash: "1111111111111111111111111111111111111111"}) // another command of this build
	open(event.Process{PID: 4242, PIDVersion: 3, SigningID: "a.out", SignatureValid: true, CDHash: "2222222222222222222222222222222222222222"})
	var st daemon.Status
	for end := time.Now().Add(5 * time.Second); st.Incidents == 0 && time.Now().Before(end); time.Sleep(time.Millisecond) {
		if err := c.Call(ctx, daemon.MethodStatus, nil, &st); err != nil {
			t.Fatal(err)
		}
	}
	if !st.Protected || st.Baits != 1 || st.Incidents != 1 || st.Mode != config.ModeEnforcing {
		t.Errorf("status: %+v", st)
	}

	if err := runDaemon(ctx, &bytes.Buffer{}, deps); !errors.Is(err, ipc.ErrRunning) {
		t.Errorf("a second daemon: %v", err)
	}

	cancel() // as SIGTERM does
	if err := <-done; err != nil {
		t.Fatalf("shutdown: %v\n%s", err, log.String())
	}
	var kinds []audit.Kind
	if _, err := deps.audit.Read(func(r audit.Record, _ []byte) error { kinds = append(kinds, r.Kind); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(kinds) != 2 || kinds[1] != audit.KindAction {
		t.Errorf("audit log: %v", kinds)
	}
	if s := log.String(); !strings.Contains(s, `"stopped"`) || strings.Contains(s, "/Users/user") {
		t.Errorf("log: %s", s)
	}
	if _, err := os.Lstat(deps.socket.Path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the socket is still there: %v", err)
	}

	// Started again, it knows what is still frozen.
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	var second bytes.Buffer
	go func() { done <- runDaemon(ctx, &second, deps) }()
	<-handles
	cancel()
	if err := <-done; err != nil || !strings.Contains(second.String(), "still frozen since before the restart") {
		t.Errorf("after a restart: %v\n%s", err, second.String())
	}
}

func TestDaemonDoesNotStart(t *testing.T) {
	broken := errors.New("broken")
	for name, tc := range map[string]struct {
		change func(*daemonDeps)
		want   string
	}{
		"not root": {func(d *daemonDeps) { d.euid = func() int { return 501 } }, "needs root"},
		"bad config": {func(d *daemonDeps) {
			d.loadConfig = func() (config.Config, config.Source, error) { return config.Config{}, "", broken }
		}, "broken"},
		"unknown self": {func(d *daemonDeps) { d.platform = noPlatform{} }, "look up this process"},
		"audit log":    {func(d *daemonDeps) { d.audit.Path = "/dev/null/audit.jsonl" }, "open the audit log"},
		"source": {func(d *daemonDeps) {
			d.start = func(context.Context, eslogger.Config) (source.Source, error) { return nil, broken }
		}, "broken"},
	} {
		t.Run(name, func(t *testing.T) {
			deps, _ := daemonRig(t)
			tc.change(&deps)
			if err := runDaemon(t.Context(), &bytes.Buffer{}, deps); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("runDaemon() = %v, want %q", err, tc.want)
			}
			l, err := deps.socket.Listen() // nothing is left holding it
			if err != nil {
				t.Fatal(err)
			}
			_ = l.Close()
		})
	}
}

func TestDaemonsOwnLog(t *testing.T) {
	for name, tc := range map[string]struct {
		err      error
		own, std []string
	}{
		"taken over": {nil, []string{"configuration loaded"}, nil},
		"can't":      {errors.New("not the log"), nil, []string{"configuration loaded", "nothing limits the size of this log", "not the log"}},
	} {
		t.Run(name, func(t *testing.T) {
			deps, _ := daemonRig(t)
			deps.platform = noPlatform{} // it logs, then stops
			var own, std bytes.Buffer
			deps.ownLog = func() (io.Writer, error) { return &own, tc.err }
			if err := runDaemon(t.Context(), &std, deps); err == nil {
				t.Fatal("it started")
			}
			for _, l := range []struct {
				name string
				got  string
				want []string
			}{{"own log", own.String(), tc.own}, {"standard error", std.String(), tc.std}} {
				if len(l.want) == 0 && l.got != "" {
					t.Errorf("%s: %q", l.name, l.got)
				}
				for _, w := range l.want {
					if !strings.Contains(l.got, w) {
						t.Errorf("%s has no %q: %q", l.name, w, l.got)
					}
				}
			}
		})
	}
}

type noPlatform struct{ respond.Platform }

func (noPlatform) Inspect(int) (respond.Live, error) { return respond.Live{}, detect.ErrNoProcess }

func TestUserNames(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	names, dir := userNames(uint32(os.Getuid())) //nolint:gosec // G115: a uid fits
	if len(names) != 2 || names[0] == "" || dir != home {
		t.Errorf("%d names, home found: %v", len(names), dir == home)
	}
	if names, dir := userNames(4_000_000_000); names != nil || dir != "" {
		t.Errorf("a user that doesn't exist: %v, %q", names, dir)
	}
}

func TestLiveDaemonDeps(t *testing.T) {
	d := liveDaemonDeps()
	if os.Getppid() != 1 && d.ownLog != nil {
		t.Error("a daemon started by hand would take over its terminal")
	}
	if d.manifestPath != bait.DefaultManifestPath || d.owner != 0 || d.socket != ipc.Default() || d.audit != audit.Default() {
		t.Errorf("%+v", d)
	}
	self, _, err := ownIdentity(d.platform, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	me, err := d.platform.Inspect(os.Getpid())
	if err != nil || !self.Is(me.Process) {
		t.Errorf("the daemon doesn't know itself: %v", err)
	}
	other := me.Process
	other.PID, other.PIDVersion = 5, 5
	if self.Is(other) { // a test binary isn't hardened
		t.Error("a process that others can load code into is taken for Trapline")
	}
	other.Hardened = true
	if !self.Is(other) {
		t.Error("another process of this build isn't recognised")
	}
	if self.Is(event.Process{PID: 5, SigningID: me.Process.SigningID, SignatureValid: true, Hardened: true, CDHash: "00"}) {
		t.Error("a process that only claims the name is taken for Trapline")
	}
}

// An unsigned build has no identity, so only its own process is known.
func TestAnUnsignedDaemonKnowsItsOwnProcess(t *testing.T) {
	me := event.Process{PID: os.Getpid(), PIDVersion: 7}
	self, _, err := ownIdentity(unsigned{me: me}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	other := me
	other.PIDVersion++
	if !self.Is(me) || self.Is(other) {
		t.Errorf("itself: %v, another process with its PID: %v", self.Is(me), self.Is(other))
	}
}

type unsigned struct {
	respond.Platform
	me event.Process
}

func (u unsigned) Inspect(int) (respond.Live, error) { return respond.Live{Process: u.me}, nil }
