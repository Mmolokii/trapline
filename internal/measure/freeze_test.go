//go:build unix

package measure

import (
	"context"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/respond"
	"github.com/Mmolokii/trapline/internal/source"
	"github.com/Mmolokii/trapline/internal/source/eslogger"
	"github.com/Mmolokii/trapline/internal/source/sourcetest"
)

const fakeDelay = 40 * time.Millisecond

// freezeRig runs Freeze with real child processes, a fake platform that only
// records what it's asked to do, and a source that reports an open when a
// child is released.
type freezeRig struct {
	t   *testing.T
	cfg FreezeConfig
	// event may change or suppress (by returning false) the open reported
	// for trial i, counted from 0.
	event func(i int, e *event.Event) bool
	// inspect and suspend may override the fake platform.
	inspect func(i int, l *respond.Live) error
	suspend func(i int) error
	// unread leaves the children waiting instead of reading the probe.
	unread bool

	src *sourcetest.Fake

	mu        sync.Mutex
	i         int
	pids      []int
	suspended map[int]bool
	resumed   []int
	acted     map[int]bool
}

func newFreezeRig(t *testing.T, trials int) *freezeRig {
	t.Helper()
	g := &freezeRig{t: t, suspended: map[int]bool{}, acted: map[int]bool{}}
	g.cfg = FreezeConfig{Trials: trials, Interval: time.Millisecond, Timeout: 5 * time.Second, Dir: t.TempDir(), Rand: rand.New(rand.NewPCG(1, 2))}
	old := releaseChild
	t.Cleanup(func() { releaseChild = old })
	releaseChild = func(c *child) error {
		g.mu.Lock()
		i := g.i
		g.i++
		g.mu.Unlock()
		if !g.unread {
			if err := old(c); err != nil {
				return err
			}
			// Wait for the child to say what it read, leaving it unread.
			if _, err := c.out.Peek(1); err != nil {
				return err
			}
		}
		e := event.Event{
			Time: time.Now().Add(-fakeDelay), Op: event.OpOpen, Access: event.AccessRead,
			File:    event.File{Path: c.cmd.Args[len(c.cmd.Args)-1]},
			Process: event.Process{PID: c.cmd.Process.Pid, PIDVersion: 7, SigningID: "com.apple.bash", PlatformBinary: true, SignatureValid: true, CDHash: "ab"},
		}
		if g.event == nil || g.event(i, &e) {
			g.src.Emit(e)
		}
		return nil
	}
	return g
}

func (g *freezeRig) start(ctx context.Context, _ eslogger.Config) (source.Source, error) {
	g.src = sourcetest.New(ctx, 64)
	return g.src, nil
}

func (g *freezeRig) run(ctx context.Context) (FreezeResult, error) {
	return Freeze(ctx, g.start, g, noParents{}, g.cfg)
}

// Inspect, Suspend, Unsuspend and Signal make the rig a respond.Platform.
func (g *freezeRig) Inspect(pid int) (respond.Live, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.pids) == 0 || g.pids[len(g.pids)-1] != pid {
		g.pids = append(g.pids, pid)
	}
	l := respond.Live{Process: event.Process{PID: pid, PIDVersion: 7}, Suspended: g.suspended[pid]}
	if g.inspect != nil {
		if err := g.inspect(len(g.pids)-1, &l); err != nil {
			return respond.Live{}, err
		}
	}
	return l, nil
}

func (g *freezeRig) Suspend(pid int) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.acted[pid] = true
	if g.suspend != nil {
		if err := g.suspend(len(g.pids) - 1); err != nil {
			return err
		}
	}
	g.suspended[pid] = true
	return nil
}

func (g *freezeRig) Unsuspend(pid int) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.resumed = append(g.resumed, pid)
	return nil
}

func (g *freezeRig) Signal(pid int, _ uint32, s respond.Signal) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.acted[pid] = true
	if s == respond.SignalStop {
		g.suspended[pid] = true
	}
	return nil
}

type noParents struct{}

func (noParents) Lookup(int) (detect.ProcInfo, error) { return detect.ProcInfo{}, detect.ErrNoProcess }

// checkClean fails if a child is still there or the temporary directory is.
func (g *freezeRig) checkClean() {
	g.t.Helper()
	if len(g.pids) == 0 {
		g.t.Error("no child was started")
	}
	for _, pid := range g.pids {
		// A zombie still answers signal 0, so this also proves the reaping.
		if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
			g.t.Errorf("child %d is still there: %v", pid, err)
		}
	}
	left, err := os.ReadDir(g.cfg.Dir)
	if err != nil || len(left) != 0 {
		g.t.Errorf("left in the temp dir: %v, %v", left, err)
	}
}

func TestFreezeMeasuresKernelToConfirmed(t *testing.T) {
	g := newFreezeRig(t, 20)
	var progress []int
	g.cfg.Progress = func(done int) { progress = append(progress, done) }
	r, err := g.run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if r.Trials != 20 || r.Frozen != 20 || r.Exited+r.Missed+r.Failed != 0 || r.Methods[respond.MethodSuspend] != 20 || r.ReadFirst != 20 {
		t.Errorf("counts = %+v", r)
	}
	if r.Min < fakeDelay || r.Max > 2*time.Second || r.Min > r.P50 || r.P50 > r.P95 || r.P95 > r.P99 || r.P99 > r.Max {
		t.Errorf("latencies = %+v, want at least %v", r.Percentiles, fakeDelay)
	}
	if r.Seconds <= 0 || r.Note != "" || r.Interval != time.Millisecond {
		t.Errorf("run = %+v", r)
	}
	if len(progress) != 20 || progress[19] != 20 {
		t.Errorf("progress = %v", progress)
	}
	// A frozen process may need resuming before the kill reaches it.
	if len(g.resumed) != 20 {
		t.Errorf("resumed %d children", len(g.resumed))
	}
	g.checkClean()
}

// An event that comes after its trial gave up was late, not lost.
// The order shows whether slow freezes came together.
func TestFreezeKeepsLatenciesInTrialOrder(t *testing.T) {
	g := newFreezeRig(t, 3)
	extra := []time.Duration{2 * time.Minute, 0, time.Minute}
	g.event = func(i int, e *event.Event) bool {
		e.Time = e.Time.Add(-extra[i])
		return true
	}
	r, err := g.run(t.Context())
	if err != nil || len(r.Latencies) != 3 {
		t.Fatalf("r = %+v, %v", r, err)
	}
	for i, d := range r.Latencies {
		if d < extra[i] || d > extra[i]+30*time.Second {
			t.Errorf("latency %d = %v, want about %v", i+1, d, extra[i])
		}
	}
	g.checkClean()
}

func TestFreezeTellsLateFromLost(t *testing.T) {
	g := newFreezeRig(t, 5)
	g.cfg.Timeout = 300 * time.Millisecond
	var held []event.Event
	g.event = func(i int, e *event.Event) bool {
		switch i {
		case 0, 1, 4: // 0 comes during trial 2, 4 after the last, 1 never
			held = append(held, *e)
			if i == 4 {
				time.AfterFunc(400*time.Millisecond, func() { g.src.Emit(held[2]) })
			}
			return false
		case 2:
			other := held[1] // the same PID, but another process
			other.Process.PIDVersion++
			g.src.Emit(other)
			g.src.Emit(held[0])
			g.src.Emit(held[0]) // counts once
		}
		return true
	}
	r, err := g.run(t.Context())
	if err != nil || r.Frozen != 2 || r.Missed != 3 || len(r.Late) != 2 || len(r.Latencies) != 2 {
		t.Fatalf("r = %+v, %v", r, err)
	}
	for _, d := range r.Late {
		if d < g.cfg.Timeout || d > 5*time.Second {
			t.Errorf("late by %v", d)
		}
	}
	g.checkClean()
}

// Every trial that doesn't end in a freeze is counted, with its reason.
func TestFreezeCountsWhatWentWrong(t *testing.T) {
	g := newFreezeRig(t, 8)
	g.cfg.Timeout = 700 * time.Millisecond
	g.event = func(i int, e *event.Event) bool {
		if i == 6 {
			e.Time = time.Now().Add(time.Hour)
		}
		return i != 1 // 1: the event never comes
	}
	seen := map[int]int{}
	g.inspect = func(i int, l *respond.Live) error {
		seen[i]++
		switch {
		case i == 2 && seen[i] > 1:
			return detect.ErrNoProcess
		case i == 4 && seen[i] == 1:
			return errors.New("no look")
		}
		return nil
	}
	g.suspend = func(i int) error {
		if i == 3 {
			return syscall.EPERM // SIGSTOP works instead
		}
		if i == 5 {
			return detect.ErrNoProcess
		}
		return nil
	}
	r, err := g.run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// Trial 4 fails before its child is released, so later events (6 above)
	// are one release behind: that's trial 8.
	if r.Trials != 8 || r.Frozen != 3 || r.Missed != 1 || r.Exited != 2 || r.Failed != 2 {
		t.Errorf("counts = %+v", r)
	}
	if r.Methods[respond.MethodSuspend] != 2 || r.Methods[respond.MethodSignal] != 1 {
		t.Errorf("methods = %v", r.Methods)
	}
	if len(r.Failures) != 2 || !strings.Contains(r.Failures[0], "trial 5: ") || !strings.Contains(r.Failures[0], "no look") ||
		!strings.Contains(r.Failures[1], "trial 8: ") || !strings.Contains(r.Failures[1], "clock") {
		t.Errorf("failures = %q", r.Failures)
	}
	if r.Max > 5*time.Second || r.Min < fakeDelay {
		t.Errorf("a trial without a freeze changed the latencies: %+v", r.Percentiles)
	}
	g.checkClean()
}

func TestFreezeReportsAFailedFreeze(t *testing.T) {
	g := newFreezeRig(t, 1)
	g.suspend = func(int) error { return syscall.EPERM }
	g.inspect = func(_ int, l *respond.Live) error { l.Suspended = false; return nil }
	r, err := g.run(t.Context())
	if err != nil || r.Failed != 1 || r.Frozen != 0 || len(r.Failures) != 1 || !strings.Contains(r.Failures[0], "SIGSTOP") {
		t.Errorf("r = %+v, %v", r, err)
	}
	g.checkClean()
}

func TestFreezeSaysWhenTheContentWasNotRead(t *testing.T) {
	g := newFreezeRig(t, 2)
	g.unread = true
	r, err := g.run(t.Context())
	if err != nil || r.Frozen != 2 || r.ReadFirst != 0 {
		t.Errorf("r = %+v, %v", r, err)
	}
	g.checkClean()
}

// Another process that opens the probe (Spotlight, say), or one that isn't
// the very child the tool started, is never acted on.
func TestFreezeActsOnlyOnItsChild(t *testing.T) {
	for name, change := range map[string]func(*event.Event){
		"other PID":        func(e *event.Event) { e.Process.PID = os.Getppid() },
		"other pidversion": func(e *event.Event) { e.Process.PIDVersion++ },
		"other file":       func(e *event.Event) { e.File.Path += ".other" },
	} {
		t.Run(name, func(t *testing.T) {
			g := newFreezeRig(t, 1)
			g.cfg.Timeout = 300 * time.Millisecond
			g.event = func(_ int, e *event.Event) bool { change(e); return true }
			r, err := g.run(t.Context())
			if err != nil || r.Missed != 1 || len(g.acted) != 0 {
				t.Errorf("r = %+v, %v; acted on %v", r, err, g.acted)
			}
			g.checkClean()
		})
	}
	t.Run("then the child", func(t *testing.T) {
		g := newFreezeRig(t, 1)
		g.event = func(_ int, e *event.Event) bool {
			other := *e
			other.Process.PID = os.Getppid()
			g.src.Emit(other)
			return true
		}
		r, err := g.run(t.Context())
		if err != nil || r.Frozen != 1 || g.acted[os.Getppid()] {
			t.Errorf("r = %+v, %v; acted on %v", r, err, g.acted)
		}
	})
}

// The last check before the system calls, whatever the code above decides.
func TestChildOnlyRefusesOtherProcesses(t *testing.T) {
	g := newFreezeRig(t, 1)
	p := childOnly{Platform: g, child: event.Process{PID: 100, PIDVersion: 7}}
	for name, err := range map[string]error{
		"suspend":          p.Suspend(101),
		"unsuspend":        p.Unsuspend(101),
		"signal":           p.Signal(101, 7, respond.SignalStop),
		"signal, reused":   p.Signal(100, 8, respond.SignalStop),
		"suspend, a group": p.Suspend(-100),
	} {
		if !errors.Is(err, errNotOurs) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(g.acted)+len(g.resumed) != 0 {
		t.Errorf("acted on %v, resumed %v", g.acted, g.resumed)
	}
	if p.Suspend(100) != nil || p.Unsuspend(100) != nil || p.Signal(100, 7, respond.SignalStop) != nil {
		t.Error("the child itself was refused")
	}
}

func TestFreezeCleansUpWhenCancelled(t *testing.T) {
	for name, during := range map[string]func(*freezeRig, context.CancelFunc){
		"waiting for the event": func(g *freezeRig, cancel context.CancelFunc) {
			g.event = func(int, *event.Event) bool { cancel(); return false }
		},
		"while freezing": func(g *freezeRig, cancel context.CancelFunc) {
			g.suspend = func(int) error { cancel(); return nil }
		},
		"during the pause": func(g *freezeRig, cancel context.CancelFunc) {
			g.cfg.Interval = time.Hour
			g.inspect = func(int, *respond.Live) error { cancel(); return nil }
		},
	} {
		t.Run(name, func(t *testing.T) {
			g := newFreezeRig(t, 1000)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			during(g, cancel)
			start := time.Now()
			if _, err := g.run(ctx); !errors.Is(err, context.Canceled) {
				t.Errorf("err = %v", err)
			}
			if len(g.pids) != 1 || time.Since(start) > 4*time.Second {
				t.Errorf("%d children in %v after the cancel", len(g.pids), time.Since(start))
			}
			g.checkClean()
		})
	}
}

func TestFreezeCleansUpAfterAPanic(t *testing.T) {
	g := newFreezeRig(t, 1)
	g.suspend = func(int) error { panic("bug") }
	func() {
		defer func() {
			if recover() == nil {
				t.Error("no panic")
			}
		}()
		_, _ = g.run(t.Context())
	}()
	g.checkClean()
}

func TestFreezeStopsWhenTheSourceDoes(t *testing.T) {
	for name, closeSource := range map[string]func(*freezeRig){
		"waiting for the event": func(g *freezeRig) {
			g.event = func(int, *event.Event) bool { _ = g.src.Close(); return false }
		},
		"during the pause": func(g *freezeRig) {
			g.cfg.Interval = time.Hour
			g.inspect = func(int, *respond.Live) error { _ = g.src.Close(); return nil }
		},
	} {
		t.Run(name, func(t *testing.T) {
			g := newFreezeRig(t, 10)
			closeSource(g)
			if _, err := g.run(t.Context()); !errors.Is(err, ErrNotProtecting) {
				t.Errorf("err = %v", err)
			}
			g.checkClean()
		})
	}
}

func TestFreezeNotesAnUnhealthySourceAndTheLineRate(t *testing.T) {
	g := newFreezeRig(t, 2)
	g.event = func(int, *event.Event) bool {
		g.src.SetHealth(source.StateDegraded, source.ReasonExited, "restarting")
		return true
	}
	var kept []bool
	start := func(ctx context.Context, cfg eslogger.Config) (source.Source, error) {
		probes, _ := filepath.Glob(filepath.Join(g.cfg.Dir, "*", "*"))
		if len(probes) != 1 {
			t.Fatalf("probe files = %v", probes)
		}
		for _, name := range []string{filepath.Base(probes[0]), "words"} {
			kept = append(kept, cfg.Keep([]byte(`{"event_type":10,"event":{"open":{"file":{"path":"\/x\/`+name+`"}}}}`)))
		}
		src, err := g.start(ctx, cfg)
		// These lines come after the source is up, so they count.
		g.inspect = func(int, *respond.Live) error { cfg.Keep([]byte(`{}`)); return nil }
		return src, err
	}
	r, err := Freeze(t.Context(), start, g, noParents{}, g.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.Note, "degraded exited") || r.LinesPerSec <= 0 {
		t.Errorf("r = %+v", r)
	}
	if len(kept) != 2 || !kept[0] || kept[1] {
		t.Errorf("the prefilter kept %v, want only the probe's line", kept)
	}
}

func TestFreezeErrors(t *testing.T) {
	g := newFreezeRig(t, 1)
	failing := func(context.Context, eslogger.Config) (source.Source, error) { return nil, os.ErrPermission }
	if _, err := Freeze(t.Context(), failing, g, noParents{}, g.cfg); !errors.Is(err, os.ErrPermission) {
		t.Errorf("start error = %v", err)
	}
	failed := func(ctx context.Context, _ eslogger.Config) (source.Source, error) {
		f := sourcetest.New(ctx, 1)
		f.SetHealth(source.StateFailed, source.ReasonFDAMissing, "no FDA")
		return f, nil
	}
	if _, err := Freeze(t.Context(), failed, g, noParents{}, g.cfg); !errors.Is(err, ErrNotProtecting) {
		t.Errorf("failed source = %v", err)
	}
	if left, _ := os.ReadDir(g.cfg.Dir); len(left) != 0 {
		t.Errorf("left in the temp dir: %v", left)
	}
	g.cfg.Dir = filepath.Join(g.cfg.Dir, "missing")
	if _, err := g.run(t.Context()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing dir = %v", err)
	}

	g = newFreezeRig(t, 1)
	releaseChild = func(*child) error { return syscall.EPIPE }
	if r, err := g.run(t.Context()); err != nil || r.Failed != 1 {
		t.Errorf("a child that can't be released: %+v, %v", r, err)
	}
	g.checkClean()

	old := childShell
	defer func() { childShell = old }()
	for _, shell := range []string{"/nonexistent/shell", "/usr/bin/true"} {
		childShell = shell
		if r, err := newFreezeRig(t, 1).run(t.Context()); err != nil || r.Failed != 1 {
			t.Errorf("shell %s: %+v, %v", shell, r, err)
		}
	}
}

// The timeout doesn't count the pause.
func TestFreezePauseLongerThanTimeout(t *testing.T) {
	g := newFreezeRig(t, 1)
	g.cfg.Interval, g.cfg.Timeout = 2*time.Second, time.Second
	g.cfg.Rand = rand.New(rand.NewPCG(1, 2))
	pause := jitter(g.cfg.Interval, rand.New(rand.NewPCG(1, 2)))
	start := time.Now()
	r, err := g.run(t.Context())
	if err != nil || r.Frozen != 1 {
		t.Errorf("r = %+v, %v", r, err)
	}
	if took := time.Since(start); pause <= g.cfg.Timeout || took < pause {
		t.Errorf("took %v with a pause of %v", took, pause)
	}
}

func TestSummarize(t *testing.T) {
	var d []time.Duration
	for i := 1000; i >= 1; i-- {
		d = append(d, time.Duration(i))
	}
	if got, want := summarize(d), (Percentiles{Min: 1, P50: 500, P90: 900, P95: 950, P99: 990, Max: 1000}); got != want {
		t.Errorf("summarize = %+v, want %+v", got, want)
	}
	if got := summarize(nil); got != (Percentiles{}) {
		t.Errorf("summarize(nil) = %+v", got)
	}
}

func TestJitter(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	lo, hi := time.Hour, time.Duration(0)
	for range 1000 {
		d := jitter(100*time.Millisecond, rng)
		lo, hi = min(lo, d), max(hi, d)
	}
	if lo < 50*time.Millisecond || lo > 55*time.Millisecond || hi > 150*time.Millisecond || hi < 145*time.Millisecond {
		t.Errorf("jitter of 100ms ranged from %v to %v", lo, hi)
	}
}
