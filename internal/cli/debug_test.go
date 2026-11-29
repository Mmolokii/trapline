package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/source"
	"github.com/Mmolokii/trapline/internal/source/eslogger"
	"github.com/Mmolokii/trapline/internal/source/sourcetest"
)

// fakeDeps runs `debug events` against a sourcetest.Fake as root.
type fakeDeps struct {
	mu    sync.Mutex
	fake  *sourcetest.Fake
	cfg   eslogger.Config
	ready chan struct{}
}

func newFakeDeps() *fakeDeps { return &fakeDeps{ready: make(chan struct{})} }

func (f *fakeDeps) deps(euid int) debugDeps {
	return debugDeps{
		euid: func() int { return euid },
		start: func(ctx context.Context, cfg eslogger.Config) (source.Source, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.cfg = cfg
			f.fake = sourcetest.New(ctx, 16)
			close(f.ready)
			return f.fake, nil
		},
		healthEvery: 5 * time.Millisecond,
		terminalApp: func() string { return "Ghostty.app" },
	}
}

func (f *fakeDeps) source(t *testing.T) *sourcetest.Fake {
	t.Helper()
	select {
	case <-f.ready:
	case <-time.After(2 * time.Second):
		t.Fatal("source never started")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fake
}

type syncWriter struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *syncWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

var t0 = time.Date(2026, 11, 29, 14, 52, 1, 234_000_000, time.UTC)

func openEvent(p string) event.Event {
	return event.Event{
		Time: t0, Op: event.OpOpen, Access: event.AccessRead,
		File:    event.File{Path: p, Inode: 7},
		Process: event.Process{PID: 4242, PIDVersion: 1, Executable: "/bin/cat", SigningID: "com.apple.cat", PlatformBinary: true},
	}
}

type runResult struct {
	out, errOut *syncWriter
	done        chan error
	cancel      context.CancelFunc
}

func startDebug(t *testing.T, d debugDeps, paths []string, asJSON bool) runResult {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	r := runResult{out: &syncWriter{}, errOut: &syncWriter{}, done: make(chan error, 1), cancel: cancel}
	go func() { r.done <- runDebugEvents(ctx, r.out, r.errOut, d, debugOptions{paths: paths, json: asJSON}) }()
	t.Cleanup(cancel)
	return r
}

func (r runResult) wait(t *testing.T) error {
	t.Helper()
	select {
	case err := <-r.done:
		return err
	case <-time.After(3 * time.Second):
		t.Fatal("debug events didn't return")
		return nil
	}
}

func TestDebugEventsPrintsMatchingEvents(t *testing.T) {
	dir := t.TempDir()
	watched := filepath.Join(dir, "wallet.dat")
	f := newFakeDeps()
	r := startDebug(t, f.deps(0), []string{watched}, false)
	src := f.source(t)

	canon := event.CanonicalPath(watched)
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		canon = event.CanonicalPath(filepath.Join(real, "wallet.dat"))
	}
	waitFor(t, "announcement", func() bool { return strings.Contains(r.errOut.String(), "Watching") })

	src.Emit(openEvent(canon))
	src.Emit(openEvent("/private/tmp/other.txt")) // not watched: suppressed
	copyEvt := openEvent("/private/tmp/stolen/wallet.dat")
	copyEvt.Op, copyEvt.Access = event.OpClone, 0
	copyEvt.File.Path, copyEvt.DestPath = canon, "/private/tmp/stolen/x.bin"
	src.Emit(copyEvt)
	sig := event.Event{Time: t0, Op: event.OpSignal, Signal: 19, Process: openEvent("").Process, Target: &event.Process{PID: 9}}
	src.Emit(sig) // process events pass the prefilter but aren't printed

	waitFor(t, "two lines", func() bool { return strings.Count(r.out.String(), "\n") >= 2 })
	r.cancel()
	if err := r.wait(t); err != nil {
		t.Fatalf("debug events returned %v after cancel", err)
	}
	lines := strings.Split(strings.TrimSpace(r.out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("printed %d lines:\n%s", len(lines), r.out.String())
	}
	at := t0.In(time.Local).Format("15:04:05.000")
	want := at + " open(r)         pid=4242   signing=com.apple.cat team=- " + canon
	if lines[0] != want {
		t.Errorf("line 1 = %q\n   want %q", lines[0], want)
	}
	if !strings.HasPrefix(lines[1], at+" clone ") || !strings.HasSuffix(lines[1], canon+" -> /private/tmp/stolen/x.bin") {
		t.Errorf("line 2 = %q", lines[1])
	}

	// The source was given a case-folding prefilter on the watched names.
	f.mu.Lock()
	keep := f.cfg.Keep
	f.mu.Unlock()
	if keep == nil {
		t.Fatal("no prefilter passed to the source")
	}
	line := []byte(`{"event_type":10,"event":{"open":{"file":{"path":"\/x\/WALLET.DAT"}}}}`)
	if !keep(line) {
		t.Error("prefilter doesn't fold case or doesn't watch wallet.dat")
	}
}

func TestDebugEventsJSON(t *testing.T) {
	watched := filepath.Join(t.TempDir(), "keys.env")
	f := newFakeDeps()
	r := startDebug(t, f.deps(0), []string{watched}, true)
	src := f.source(t)
	canon := event.CanonicalPath(watched)
	if real, err := filepath.EvalSymlinks(filepath.Dir(watched)); err == nil {
		canon = event.CanonicalPath(filepath.Join(real, "keys.env"))
	}
	src.Emit(openEvent(canon))
	waitFor(t, "a JSON line", func() bool { return strings.Contains(r.out.String(), "\n") })
	r.cancel()
	_ = r.wait(t)
	var e event.Event
	if err := json.Unmarshal([]byte(strings.TrimSpace(r.out.String())), &e); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, r.out.String())
	}
	if e.Op != event.OpOpen || e.File.Path != canon || e.Process.SigningID != "com.apple.cat" || e.Seq != 1 {
		t.Errorf("decoded %+v", e)
	}
}

func TestDebugEventsNeedsRoot(t *testing.T) {
	f := newFakeDeps()
	err := runDebugEvents(context.Background(), &syncWriter{}, &syncWriter{}, f.deps(501), debugOptions{paths: []string{"/x/My Wallet.dat"}})
	if err == nil || !strings.Contains(err.Error(), "sudo trapline debug events --path '/x/My Wallet.dat'") {
		t.Fatalf("err = %v", err)
	}
	select {
	case <-f.ready:
		t.Fatal("source started without root")
	default:
	}
}

func TestDebugEventsExplainsMissingFDA(t *testing.T) {
	f := newFakeDeps()
	r := startDebug(t, f.deps(0), []string{"/x/w.dat"}, false)
	src := f.source(t)
	src.SetHealth(source.StateFailed, source.ReasonFDAMissing,
		"Failed to create ES client: Not permitted ... (ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED) (exit status 1)")
	err := r.wait(t)
	if !errors.Is(err, errWatchFailed) {
		t.Fatalf("err = %v", err)
	}
	msg := r.errOut.String()
	for _, want := range []string{"ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED", "Full Disk Access", `probably "Ghostty.app"`, "not sudo or root", "quit and reopen"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message missing %q:\n%s", want, msg)
		}
	}
}

func TestDebugEventsOtherFailures(t *testing.T) {
	for reason, want := range map[source.Reason]string{
		source.ReasonNotRoot:      "Run it with sudo",
		source.ReasonUnknownEvent: "please report it",
		source.ReasonExited:       "eslogger can't run: boom",
	} {
		t.Run(string(reason), func(t *testing.T) {
			f := newFakeDeps()
			d := f.deps(0)
			d.terminalApp = func() string { return "" }
			r := startDebug(t, d, []string{"/x/w.dat"}, false)
			f.source(t).SetHealth(source.StateFailed, reason, "boom")
			if err := r.wait(t); !errors.Is(err, errWatchFailed) {
				t.Fatalf("err = %v", err)
			}
			if !strings.Contains(r.errOut.String(), want) {
				t.Errorf("message missing %q:\n%s", want, r.errOut.String())
			}
		})
	}
}

func TestDebugEventsFDAHintWithoutTermProgram(t *testing.T) {
	var w syncWriter
	_ = reportFailure(&w, source.Health{Reason: source.ReasonFDAMissing, Detail: "x"}, func() string { return "" })
	if !strings.Contains(w.String(), "Access to your terminal app:") || strings.Contains(w.String(), "probably") {
		t.Errorf("hint without TERM_PROGRAM:\n%s", w.String())
	}
}

func TestDebugEventsSourceEndsCleanlyOrWithFailure(t *testing.T) {
	f := newFakeDeps()
	r := startDebug(t, f.deps(0), []string{"/x/w.dat"}, false)
	src := f.source(t)
	_ = src.Close() // stopped, not failed
	if err := r.wait(t); err != nil {
		t.Errorf("clean stop returned %v", err)
	}

	var w syncWriter
	if err := reportStopped(&w, source.Health{State: source.StateFailed, Reason: source.ReasonNotRoot, Detail: "d"}, func() string { return "" }); !errors.Is(err, errWatchFailed) {
		t.Errorf("stop after failure = %v", err)
	}
}

func TestDebugEventsStartError(t *testing.T) {
	d := newFakeDeps().deps(0)
	d.start = func(context.Context, eslogger.Config) (source.Source, error) { return nil, os.ErrPermission }
	if err := runDebugEvents(context.Background(), &syncWriter{}, &syncWriter{}, d, debugOptions{paths: []string{"/x/w"}}); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("err = %v", err)
	}
}

func TestDebugEventsCommandWiring(t *testing.T) {
	_, _, err := run(t, "debug", "events")
	if err == nil || !strings.Contains(err.Error(), "at least one --path") {
		t.Errorf("no --path: err = %v", err)
	}
	out, _, err := run(t, "debug", "events", "--help")
	if err != nil || !strings.Contains(out, "Full Disk Access") || !strings.Contains(out, "--json") {
		t.Errorf("help: %v\n%s", err, out)
	}
	if _, _, err := run(t, "debug", "events", "--path", "/x", "extra"); err == nil {
		t.Error("positional args accepted")
	}
}

func TestDebugEventsCommandUsesInjectedDeps(t *testing.T) {
	f := newFakeDeps()
	cmd := newDebugCommand(f.deps(501))
	var out, errOut bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs([]string{"events", "--path", "/x/w.dat"})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "needs root") {
		t.Errorf("err = %v", err)
	}
}

func TestCanonicalPaths(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.dat")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.dat")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	got, err := canonicalPaths([]string{link, link, "/tmp/../tmp/x"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(got, "\n")
	if !strings.Contains(joined, "real.dat") || !strings.Contains(joined, "link.dat") || !strings.Contains(joined, "/private/tmp/x") {
		t.Errorf("canonicalPaths = %v", got)
	}
	if strings.Count(joined, "link.dat") != 1 {
		t.Errorf("duplicate entries: %v", got)
	}
	if _, err := canonicalPaths([]string{" "}); err == nil {
		t.Error("blank path accepted")
	}
}

func TestShellQuote(t *testing.T) {
	for in, want := range map[string]string{
		"/x/wallet.dat":   "/x/wallet.dat",
		"~/My Wallet.dat": "'~/My Wallet.dat'",
		"it's":            `'it'\''s'`,
		"":                "''",
	} {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFormatEventVariants(t *testing.T) {
	e := openEvent("/x/a")
	e.Op, e.Modified = event.OpClose, true
	e.Process.TeamID = "ABCDE12345"
	if got := formatEvent(e, time.UTC); !strings.Contains(got, "close(modified) pid=") || !strings.Contains(got, "team=ABCDE12345") {
		t.Errorf("formatEvent = %q", got)
	}
	e.Process.SigningID = ""
	if got := formatEvent(e, time.UTC); !strings.Contains(got, "signing=-") {
		t.Errorf("empty signing ID: %q", got)
	}
}

func TestLiveDebugDepsAreWired(t *testing.T) {
	d := liveDebugDeps()
	if d.euid == nil || d.start == nil || d.healthEvery <= 0 || d.terminalApp == nil {
		t.Fatalf("live deps = %+v", d)
	}
	if d.euid() != os.Geteuid() {
		t.Error("euid isn't os.Geteuid")
	}
	// A relative path makes eslogger.Start fail before running anything.
	if _, err := d.start(context.Background(), eslogger.Config{Path: "relative"}); !errors.Is(err, eslogger.ErrRelativePath) {
		t.Errorf("start(relative) = %v", err)
	}
}

func TestAppAncestor(t *testing.T) {
	chain := map[int]struct {
		ppid int
		exe  string
	}{
		500: {400, "/bin/zsh"},
		400: {300, "/usr/bin/login"},
		300: {1, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"},
		// VS Code's terminal runs inside a nested helper app.
		600: {610, "/bin/zsh"},
		610: {1, "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)"},
		// An app that runs its shell from a separately bundled helper app (the
		// Claude desktop app's terminal panel); the helper is what Full Disk
		// Access lists, so it's the right answer.
		700: {710, "/bin/zsh"},
		710: {720, "/Users/user/Library/Application Support/Claude/claude-code/x/claude.app/Contents/MacOS/claude"},
		720: {1, "/Applications/Claude.app/Contents/MacOS/Claude"},
		800: {810, "/bin/zsh"},
		810: {1, "/usr/sbin/sshd"},
	}
	parent := func(pid int) (int, string, error) {
		p, ok := chain[pid]
		if !ok {
			return 0, "", os.ErrNotExist
		}
		return p.ppid, p.exe, nil
	}
	for pid, want := range map[int]string{
		500: "Terminal.app",
		600: "Visual Studio Code.app",
		700: "claude.app",
		800: "", // ssh: no app
		999: "", // unknown pid
		1:   "",
	} {
		if got := appAncestor(pid, parent); got != want {
			t.Errorf("appAncestor(%d) = %q, want %q", pid, got, want)
		}
	}
}

func TestPsParentOnThisProcess(t *testing.T) {
	ppid, exe, err := psParent(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if ppid != os.Getppid() || exe == "" {
		t.Errorf("psParent(self) = %d, %q; want ppid %d", ppid, exe, os.Getppid())
	}
	if _, _, err := psParent(-5); err == nil {
		t.Error("psParent(-5): want error")
	}
}

func TestVerboseShowsSourceLogs(t *testing.T) {
	for _, verbose := range []bool{false, true} {
		f := newFakeDeps()
		var logged bool
		d := f.deps(0)
		start := d.start
		d.start = func(ctx context.Context, cfg eslogger.Config) (source.Source, error) {
			cfg.Logger.Info("eslogger started", "pid", 1)
			return start(ctx, cfg)
		}
		errOut := &syncWriter{}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- runDebugEvents(ctx, &syncWriter{}, errOut, d, debugOptions{paths: []string{"/x/w"}, verbose: verbose})
		}()
		f.source(t)
		cancel()
		<-done
		logged = strings.Contains(errOut.String(), "eslogger started")
		if logged != verbose {
			t.Errorf("verbose=%v: source logs shown = %v\n%s", verbose, logged, errOut.String())
		}
	}
}

func TestFormatEventUsesTheGivenZone(t *testing.T) {
	sast := time.FixedZone("SAST", 2*60*60)
	if got := formatEvent(openEvent("/x/a"), sast); !strings.HasPrefix(got, "16:52:01.234 ") {
		t.Errorf("in SAST: %q", got)
	}
}
