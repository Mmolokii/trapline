package respond

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/policy"
)

var errDenied = errors.New("operation not permitted")

// proc is a fake process: suspended by pid_suspend, stopped by a signal, or
// both, as on macOS.
type proc struct {
	Live
	suspended, stopped bool
	killed             bool // SIGKILL is pending
}

// fakeOS is a process table that records every action.
type fakeOS struct {
	procs map[int]*proc
	calls []string
	looks int // calls of Inspect
	// failures and surprises
	suspendErr, signalErr, inspectErr error
	suspendLies                       bool        // returns success, does nothing
	killIgnored                       bool        // SIGKILL is accepted, nothing dies
	killWaits                         bool        // SIGKILL stays pending while suspended
	stopIgnored                       bool        // SIGSTOP is accepted, nothing stops
	onSuspend                         func(p int) // runs just before pid_suspend acts
}

func (f *fakeOS) Inspect(pid int) (Live, error) {
	f.looks++
	if f.inspectErr != nil {
		return Live{}, f.inspectErr
	}
	p := f.procs[pid]
	if p == nil {
		return Live{}, detect.ErrNoProcess
	}
	l := p.Live
	l.Suspended = p.suspended || p.stopped
	return l, nil
}

func (f *fakeOS) Suspend(pid int) error {
	if f.onSuspend != nil {
		f.onSuspend(pid)
	}
	f.calls = append(f.calls, fmt.Sprintf("suspend %d", pid))
	switch {
	case f.suspendErr != nil:
		return f.suspendErr
	case f.suspendLies:
		return nil
	case f.procs[pid] == nil:
		return detect.ErrNoProcess
	case f.procs[pid].suspended:
		return errors.New("already suspended")
	}
	f.procs[pid].suspended = true
	return nil
}

func (f *fakeOS) Unsuspend(pid int) error {
	f.calls = append(f.calls, fmt.Sprintf("unsuspend %d", pid))
	p := f.procs[pid]
	if p == nil {
		return detect.ErrNoProcess
	}
	if !p.suspended {
		return errors.New("not suspended")
	}
	p.suspended = false
	if p.killed {
		delete(f.procs, pid)
	}
	return nil
}

func (f *fakeOS) Signal(pid int, v uint32, s Signal) error {
	f.calls = append(f.calls, fmt.Sprintf("signal %d.%d %d", pid, v, s))
	p := f.procs[pid]
	if p == nil || p.Process.PIDVersion != v {
		return detect.ErrNoProcess
	}
	if f.signalErr != nil {
		return f.signalErr
	}
	switch s {
	case SignalStop:
		p.stopped = !f.stopIgnored
	case SignalContinue:
		p.stopped = false
	case SignalKill:
		switch {
		case f.killIgnored:
		case f.killWaits && p.suspended:
			p.killed = true
		default:
			delete(f.procs, pid)
		}
	}
	return nil
}

var t0 = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

func evil(pid int) event.Process {
	return event.Process{PID: pid, PIDVersion: uint32(pid) * 10, SigningID: "a.out", CDHash: "abcdef0123456789abcdef0123456789abcdef01", SignatureValid: true}
}

func platform(pid int, id string) event.Process {
	p := evil(pid)
	p.SigningID, p.PlatformBinary = id, true
	return p
}

func setup(ps ...event.Process) (*Responder, *fakeOS, *bytes.Buffer) {
	f := &fakeOS{procs: map[int]*proc{}}
	for _, p := range ps {
		f.procs[p.PID] = &proc{Live: Live{Process: p, Start: t0}}
	}
	var log bytes.Buffer
	return New(f, policy.NewSelf(policy.Identity{}), slog.New(slog.NewTextHandler(&log, nil))), f, &log
}

func want(t *testing.T, o Outcome, action string, s Status, m Method) {
	t.Helper()
	if o.Action != action || o.Status != s || o.Method != m {
		t.Errorf("got %s %s by %q (%s), want %s %s by %q", o.Action, o.Status, o.Method, o.Reason, action, s, m)
	}
	if o.At.IsZero() {
		t.Error("no time recorded")
	}
	if s != StatusDone && o.Reason == "" {
		t.Error("no reason recorded")
	}
}

func TestFreezeResumeKill(t *testing.T) {
	p := evil(42)
	r, f, _ := setup(p)
	want(t, r.Freeze(p), "freeze", StatusDone, MethodSuspend)
	if !f.procs[42].suspended || f.procs[42].stopped {
		t.Fatal("not suspended with pid_suspend alone")
	}
	want(t, r.Freeze(p), "freeze", StatusAlready, MethodSuspend)
	want(t, r.Resume(p), "resume", StatusDone, MethodSuspend)
	if f.procs[42].suspended {
		t.Fatal("still suspended")
	}
	want(t, r.Freeze(p), "freeze", StatusDone, MethodSuspend) // again, after a resume
	want(t, r.Kill(p), "kill", StatusDone, "")
	if f.procs[42] != nil {
		t.Fatal("still running")
	}
	want(t, r.Kill(p), "kill", StatusExited, "")
}

// TestTimesTheFreeze: Began comes after the wait for another action and
// before the freeze.
func TestTimesTheFreeze(t *testing.T) {
	p := evil(42)
	r, f, _ := setup(p)
	f.onSuspend = func(int) { time.Sleep(20 * time.Millisecond) }
	// Real time: synctest's clock stands still while a mutex is waited for.
	r.mu.Lock()
	var released time.Time
	go func() {
		time.Sleep(50 * time.Millisecond)
		released = time.Now()
		r.mu.Unlock()
	}()
	o := r.Freeze(p)
	if o.Began.Before(released) || o.At.Sub(o.Began) < 20*time.Millisecond {
		t.Errorf("released %v, began %v, done %v", released, o.Began, o.At)
	}
	if o := r.Resume(p); !o.Began.IsZero() {
		t.Errorf("resume began %v", o.Began)
	}
}

// TestNeverActsOnAnotherProcess: the PID was reused, or the process exited
// (ADR 0003). Nothing may be done, and it must be logged.
func TestNeverActsOnAnotherProcess(t *testing.T) {
	for name, act := range map[string]func(*Responder, event.Process) Outcome{
		"freeze": (*Responder).Freeze, "resume": (*Responder).Resume, "kill": (*Responder).Kill,
	} {
		p := evil(42)
		reused := p
		reused.PIDVersion++
		for state, live := range map[string][]event.Process{"reused": {reused}, "exited": nil} {
			r, f, log := setup(live...)
			want(t, act(r, p), name, StatusExited, "")
			if len(f.calls) != 0 {
				t.Errorf("%s, %s: did %v", name, state, f.calls)
			}
			if !strings.Contains(log.String(), "exited") || !strings.Contains(log.String(), "pid=42") {
				t.Errorf("%s, %s: log %q", name, state, log)
			}
		}
	}
}

func TestProtectedProcesses(t *testing.T) {
	registered := evil(50)
	own := evil(os.Getpid())
	invalid := platform(60, "com.apple.WindowServer")
	invalid.SignatureValid = false
	impostor := evil(61)
	impostor.SigningID = "com.apple.WindowServer"
	kernel := event.Process{PID: 0}
	cases := map[string]struct {
		p         event.Process
		protected bool
	}{
		"launchd":                       {evil(1), true},
		"kernel":                        {kernel, true},
		"negative PID (a group)":        {event.Process{PID: -5}, true},
		"Trapline":                      {own, true},
		"registered process":            {registered, true},
		"WindowServer":                  {platform(51, "com.apple.WindowServer"), true},
		"eslogger":                      {platform(52, "com.apple.eslogger"), true},
		"an ad-hoc fake of it":          {impostor, false},
		"WindowServer, tampered":        {invalid, false},
		"an ordinary platform binary":   {platform(53, "com.apple.osascript"), false},
		"Finder (stealers script it)":   {platform(54, "com.apple.finder"), false},
		"a critical name, not on a Mac": {platform(55, "WindowServer"), false},
	}
	for name, c := range cases {
		for action, act := range map[string]func(*Responder, event.Process) Outcome{
			"freeze": (*Responder).Freeze, "resume": (*Responder).Resume, "kill": (*Responder).Kill,
		} {
			r, f, log := setup(c.p)
			r.self.Add(registered.PID, registered.PIDVersion)
			o := act(r, c.p)
			if got := o.Status == StatusProtected; got != c.protected {
				t.Errorf("%s %s: %s (%s)", action, name, o.Status, o.Reason)
			}
			if c.protected && (len(f.calls) != 0 || !strings.Contains(log.String(), "protected")) {
				t.Errorf("%s %s: did %v, log %q", action, name, f.calls, log)
			}
		}
	}
}

// TestProtectionUsesTheLiveIdentity: an event with missing fields must not
// get a critical process frozen.
func TestProtectionUsesTheLiveIdentity(t *testing.T) {
	live := platform(51, "com.apple.WindowServer")
	r, f, _ := setup(live)
	want(t, r.Freeze(event.Process{PID: 51, PIDVersion: live.PIDVersion}), "freeze", StatusProtected, "")
	if len(f.calls) != 0 {
		t.Errorf("did %v", f.calls)
	}
}

func TestFreezeFallsBackToSIGSTOP(t *testing.T) {
	for name, brk := range map[string]func(*fakeOS){
		"pid_suspend fails":        func(f *fakeOS) { f.suspendErr = errDenied },
		"pid_suspend does nothing": func(f *fakeOS) { f.suspendLies = true },
	} {
		t.Run(name, func(t *testing.T) {
			p := evil(42)
			r, f, log := setup(p)
			brk(f)
			want(t, r.Freeze(p), "freeze", StatusDone, MethodSignal)
			if !f.procs[42].stopped {
				t.Error("not stopped")
			}
			if !strings.Contains(log.String(), "pid_suspend") {
				t.Errorf("the fallback isn't logged: %q", log)
			}
			want(t, r.Resume(p), "resume", StatusDone, MethodSignal)
			if f.procs[42].stopped {
				t.Error("still stopped")
			}
		})
	}
}

func TestFreezeThatCannotBeDoneFails(t *testing.T) {
	p := evil(42)
	r, f, log := setup(p)
	f.suspendErr, f.signalErr = errors.New("boom one"), errors.New("boom two")
	o := r.Freeze(p)
	want(t, o, "freeze", StatusFailed, "")
	if !strings.Contains(o.Reason, "boom one") || !strings.Contains(o.Reason, "boom two") {
		t.Errorf("reason %q doesn't give both errors", o.Reason)
	}
	if !strings.Contains(log.String(), "level=ERROR") {
		t.Errorf("log %q", log)
	}
	f.suspendErr, f.signalErr = nil, nil
	want(t, r.Freeze(p), "freeze", StatusDone, MethodSuspend) // a failure isn't remembered as frozen
}

func TestIgnoredSIGSTOPIsAFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := evil(42)
		r, f, _ := setup(p)
		f.suspendErr, f.stopIgnored = errDenied, true
		want(t, r.Freeze(p), "freeze", StatusFailed, "")
	})
}

func TestInspectErrorMeansNoAction(t *testing.T) {
	p := evil(42)
	r, f, _ := setup(p)
	f.inspectErr = errDenied
	want(t, r.Freeze(p), "freeze", StatusFailed, "")
	want(t, r.Kill(p), "kill", StatusFailed, "")
	if len(f.calls) != 0 {
		t.Errorf("did %v without knowing what the process is", f.calls)
	}
}

// TestPIDReusedDuringSuspend: pid_suspend takes only a PID, so between the
// check and the call the PID can change hands. The innocent process must be
// let go at once.
func TestPIDReusedDuringSuspend(t *testing.T) {
	p, innocent := evil(42), evil(42)
	innocent.PIDVersion = 999
	r, f, _ := setup(p)
	f.onSuspend = func(int) { f.procs[42] = &proc{Live: Live{Process: innocent, Start: t0}} }
	want(t, r.Freeze(p), "freeze", StatusExited, "")
	if f.procs[42].suspended || f.procs[42].stopped {
		t.Error("an innocent process was left frozen")
	}
	want(t, r.Freeze(innocent), "freeze", StatusDone, MethodSuspend)
}

func TestExitDuringSuspend(t *testing.T) {
	p := evil(42)
	r, f, _ := setup(p)
	f.onSuspend = func(int) { delete(f.procs, 42) }
	want(t, r.Freeze(p), "freeze", StatusExited, "")
}

// TestFrozenProcessThatWasReleasedIsFrozenAgain: someone undid the freeze.
func TestFrozenProcessThatWasReleasedIsFrozenAgain(t *testing.T) {
	p := evil(42)
	r, f, _ := setup(p)
	r.Freeze(p)
	f.procs[42].suspended = false
	want(t, r.Freeze(p), "freeze", StatusDone, MethodSuspend)
	if !f.procs[42].suspended {
		t.Error("left running")
	}
}

// TestStoppedProcessIsStillFrozen: a process that stopped itself (or that a
// sibling can wake with SIGCONT) gets pid_suspend as well.
func TestStoppedProcessIsStillFrozen(t *testing.T) {
	p := evil(42)
	r, f, _ := setup(p)
	f.procs[42].stopped = true
	want(t, r.Freeze(p), "freeze", StatusDone, MethodSuspend)
	if !f.procs[42].suspended {
		t.Error("a SIGCONT would wake it")
	}
}

// TestResumeAfterRestart: the daemon restarted, so it doesn't remember how
// the process was frozen.
func TestResumeAfterRestart(t *testing.T) {
	for m, freeze := range map[Method]func(*proc){
		MethodSuspend: func(p *proc) { p.suspended = true },
		MethodSignal:  func(p *proc) { p.stopped = true },
	} {
		p := evil(42)
		r, f, _ := setup(p)
		freeze(f.procs[42])
		want(t, r.Resume(p), "resume", StatusDone, m)
		if f.procs[42].suspended || f.procs[42].stopped {
			t.Errorf("%s: still frozen", m)
		}
	}
	p := evil(42)
	r, f, _ := setup(p)
	want(t, r.Resume(p), "resume", StatusFailed, "")
	if len(f.calls) != 0 {
		t.Errorf("resumed a running process: %v", f.calls)
	}
}

func TestResumeThatDoesNotWork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := evil(42)
		r, f, _ := setup(p)
		r.Freeze(p)
		f.procs[42].stopped = true // also stopped by someone else, and signals fail
		f.signalErr = errDenied
		want(t, r.Resume(p), "resume", StatusFailed, "")
	})
}

func TestKillFrozenProcess(t *testing.T) {
	p := evil(42)
	r, f, _ := setup(p)
	r.Freeze(p)
	f.calls = nil
	want(t, r.Kill(p), "kill", StatusDone, "")
	// SIGKILL first: resumed before it, the process would run more code.
	if len(f.calls) == 0 || f.calls[0] != "signal 42.420 3" {
		t.Errorf("calls %v", f.calls)
	}
}

// TestKillThatWaitsForResume: the signal may only be delivered once the
// process is resumed.
func TestKillThatWaitsForResume(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := evil(42)
		r, f, _ := setup(p)
		f.killWaits = true
		r.Freeze(p)
		want(t, r.Kill(p), "kill", StatusDone, "")
	})
}

func TestKillThatDoesNotWork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := evil(42)
		r, f, _ := setup(p)
		f.killIgnored = true
		start := time.Now()
		want(t, r.Kill(p), "kill", StatusFailed, "")
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("waited %v", took)
		}
		f.killIgnored, f.signalErr = false, errDenied
		o := r.Kill(p)
		want(t, o, "kill", StatusFailed, "")
		if !strings.Contains(o.Reason, "not permitted") {
			t.Errorf("reason %q", o.Reason)
		}
	})
}

// chain builds an incident: offender 42, then its ancestors upwards.
func chain(offender event.Process, up ...event.Process) (detect.Incident, []event.Process) {
	inc := detect.Incident{Process: offender}
	for _, a := range up {
		inc.Ancestry = append(inc.Ancestry, detect.Ancestor{PID: a.PID, Start: t0})
	}
	return inc, append([]event.Process{offender}, up...)
}

func frozenPIDs(f *fakeOS) []int {
	var out []int
	for pid, p := range f.procs {
		if p.suspended || p.stopped {
			out = append(out, pid)
		}
	}
	slices.Sort(out)
	return out
}

func signed(pid int, id string) event.Process {
	p := evil(pid)
	p.SigningID, p.TeamID = id, "ABCDE12345"
	return p
}

func TestRespondFreezeScope(t *testing.T) {
	allow, err := policy.NewAllowlist([]policy.Rule{{Name: "Backup", SigningID: "com.example.backup", TeamID: "ABCDE12345", Why: "w"}})
	if err != nil {
		t.Fatal(err)
	}
	zsh, launchd := platform(7, "com.apple.zsh"), platform(1, "com.apple.xpc.launchd")
	const all, one = config.FreezeUntrustedAncestors, config.FreezeProcess
	const learn, enforce = config.ModeLearning, config.ModeEnforcing
	cases := []struct {
		name     string
		mode     config.Mode
		scope    config.FreezeScope
		offender event.Process
		up       []event.Process
		want     []int
	}{
		{"stealer app runs osascript", enforce, all, platform(42, "com.apple.osascript"), []event.Process{evil(41), evil(40), launchd}, []int{40, 41, 42}},
		{"scope process", enforce, one, platform(42, "com.apple.osascript"), []event.Process{evil(41), launchd}, []int{42}},
		{"stops at the user's shell", enforce, all, evil(42), []event.Process{zsh, signed(6, "com.example.terminal"), launchd}, []int{42}},
		{"stops at an allowed program", enforce, all, evil(42), []event.Process{signed(9, "com.example.backup"), evil(8), launchd}, []int{42}},
		// Learning mode promises to freeze only untrusted code, parents
		// included, but looks past a signed one.
		{"learning, signed parent", learn, all, evil(42), []event.Process{signed(9, "com.example.editor"), evil(8), launchd}, []int{8, 42}},
		{"learning, untrusted parent", learn, all, evil(42), []event.Process{evil(41), zsh, evil(5), launchd}, []int{41, 42}},
		// Only an offender the policy freezes brings its ancestors along.
		{"learning, platform offender", learn, all, platform(42, "com.apple.cat"), []event.Process{evil(41), launchd}, nil},
		{"allowed offender", enforce, all, signed(42, "com.example.backup"), []event.Process{evil(41), launchd}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			inc, all := chain(c.offender, c.up...)
			r, f, _ := setup(all...)
			out := r.Respond(inc, c.scope, func(p event.Process) policy.Decision {
				return policy.Decide(policy.Subject{Process: p, Severity: policy.SeverityFreeze, Notarization: policy.Notarized}, c.mode, allow)
			})
			if got := frozenPIDs(f); !slices.Equal(got, c.want) {
				t.Errorf("frozen %v, want %v", got, c.want)
			}
			if len(out) != len(c.want) {
				t.Errorf("%d outcomes: %+v", len(out), out)
			}
			if len(out) > 0 && out[0].Process.PID != 42 {
				t.Error("the offender wasn't frozen first")
			}
		})
	}
}

// TestRespondAncestorsThatChanged: the walk was recorded at detection time;
// by now a parent may have exited and its PID been reused.
func TestRespondAncestorsThatChanged(t *testing.T) {
	freeze := func(event.Process) policy.Decision { return policy.Decision{Action: policy.ActionFreeze} }
	for name, change := range map[string]func(*detect.Incident, *fakeOS){
		"PID reused":         func(_ *detect.Incident, f *fakeOS) { f.procs[41].Start = t0.Add(time.Second) },
		"exited since":       func(_ *detect.Incident, f *fakeOS) { delete(f.procs, 41) },
		"exited at the time": func(inc *detect.Incident, _ *fakeOS) { inc.Ancestry[0].Exited = true },
		"start unknown":      func(inc *detect.Incident, _ *fakeOS) { inc.Ancestry[0].Start = time.Time{} },
	} {
		inc, all := chain(evil(42), evil(41), evil(40))
		r, f, _ := setup(all...)
		change(&inc, f)
		r.Respond(inc, config.FreezeUntrustedAncestors, freeze)
		if got := frozenPIDs(f); !slices.Equal(got, []int{42}) {
			t.Errorf("%s: frozen %v, want only the offender", name, got)
		}
	}
}

// TestRespondWhenTheOffenderIsGone still freezes the app that started it:
// stealers run short-lived helpers.
func TestRespondWhenTheOffenderIsGone(t *testing.T) {
	inc, all := chain(evil(42), evil(41))
	r, f, _ := setup(all...)
	delete(f.procs, 42)
	out := r.Respond(inc, config.FreezeUntrustedAncestors, func(event.Process) policy.Decision { return policy.Decision{Action: policy.ActionFreeze} })
	if got := frozenPIDs(f); !slices.Equal(got, []int{41}) || len(out) != 2 || out[0].Status != StatusExited {
		t.Errorf("frozen %v, outcomes %+v", got, out)
	}
}

func TestFrozen(t *testing.T) {
	a, b := evil(42), evil(41)
	r, _, _ := setup(a, b)
	if got := r.Frozen(); len(got) != 0 {
		t.Errorf("at first: %v", got)
	}
	r.freezeFor(a, "i1")
	time.Sleep(time.Millisecond)
	r.freezeFor(b, "i2")
	if got := r.Frozen(); !slices.Equal(got, []Frozen{{a, "i1"}, {b, "i2"}}) {
		t.Errorf("both: %+v", got)
	}
	r.Resume(a)
	if got := r.Frozen(); !slices.Equal(got, []Frozen{{b, "i2"}}) || r.Holds("i1") || !r.Holds("i2") {
		t.Errorf("one: %+v", got)
	}
}

func TestTidy(t *testing.T) {
	here, gone, reused, unknown := evil(41), evil(42), evil(43), evil(44)
	r, f, _ := setup(here, gone, reused, unknown)
	for _, p := range []event.Process{here, gone, reused, unknown} {
		r.Freeze(p)
	}
	delete(f.procs, 42)
	f.procs[43].Process.PIDVersion++
	r.Tidy()
	var pids []int
	for _, p := range r.Frozen() {
		pids = append(pids, p.Process.PID)
	}
	if slices.Sort(pids); !slices.Equal(pids, []int{41, 44}) {
		t.Errorf("remembers %v", pids)
	}
	f.inspectErr = errors.New("no answer")
	if r.Tidy(); len(r.Frozen()) != 2 {
		t.Error("forgot processes it couldn't look up")
	}
}

func TestRestore(t *testing.T) {
	p := evil(50)
	since := t0.Add(time.Hour)
	for name, tc := range map[string]struct {
		change func(*proc)
		want   error
	}{
		"still frozen":            {func(*proc) {}, nil},
		"running":                 {func(l *proc) { l.suspended = false }, ErrRunning},
		"another process":         {func(l *proc) { l.Process.PIDVersion++ }, detect.ErrNoProcess},
		"after a restart":         {func(l *proc) { l.Start = since.Add(time.Second) }, detect.ErrNoProcess},
		"the same numbers, other": {func(l *proc) { l.Process.CDHash = "00" }, detect.ErrNoProcess},
	} {
		t.Run(name, func(t *testing.T) {
			r, os, _ := setup(p)
			os.procs[50].suspended = true
			tc.change(os.procs[50])
			if err := r.Restore(p, MethodSuspend, "first", since); !errors.Is(err, tc.want) {
				t.Fatalf("Restore() = %v, want %v", err, tc.want)
			}
			wake := event.Event{Time: since.Add(time.Minute), Op: event.OpSignal, Signal: sigcont, Process: evil(60), Target: &p}
			h, o, ok := r.Tampered(wake)
			if ok != (tc.want == nil) || ok && (h.Related != "first" || o.Status != StatusAlready || o.Method != MethodSuspend) {
				t.Errorf("Tampered() = %+v, %+v, %v", h, o, ok)
			}
		})
	}
	r, _, _ := setup()
	if err := r.Restore(p, MethodSuspend, "first", since); !errors.Is(err, detect.ErrNoProcess) {
		t.Errorf("a process that has gone: %v", err)
	}
}
