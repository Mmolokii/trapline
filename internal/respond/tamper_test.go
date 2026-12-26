package respond

import (
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/policy"
)

func signal(from, to event.Process, n int) event.Event {
	return event.Event{Time: time.Now(), Op: event.OpSignal, Signal: n, Process: from, Target: &to}
}

func suspendResume(from, to event.Process, k event.SuspendKind) event.Event {
	return event.Event{Time: time.Now(), Op: event.OpSuspendResume, Suspend: k, Process: from, Target: &to}
}

func always(event.Process) policy.Decision { return policy.Decision{Action: policy.ActionFreeze} }

// frozenSetup has process 42 frozen for incident i1, and its sibling 43.
func frozenSetup(t *testing.T) (r *Responder, f *fakeOS, victim, sibling event.Process) {
	t.Helper()
	victim, sibling = evil(42), evil(43)
	victim.Executable = "/private/tmp/evil"
	r, f, _ = setup(victim, sibling)
	want(t, r.Respond(detect.Incident{ID: "i1", Process: victim}, config.FreezeProcess, always)[0], "freeze", StatusDone, MethodSuspend)
	f.calls = nil
	return r, f, victim, sibling
}

func TestTamperedKinds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for name, c := range map[string]struct {
			e    func(from, to event.Process) event.Event
			want bool
		}{
			"SIGCONT":     {func(a, b event.Process) event.Event { return signal(a, b, 19) }, true},
			"pid_resume":  {func(a, b event.Process) event.Event { return suspendResume(a, b, event.SuspendResume) }, true},
			"a new kind":  {func(a, b event.Process) event.Event { return suspendResume(a, b, event.SuspendUnknown) }, true},
			"SIGSTOP":     {func(a, b event.Process) event.Event { return signal(a, b, 17) }, false},
			"SIGKILL":     {func(a, b event.Process) event.Event { return signal(a, b, 9) }, false},
			"pid_suspend": {func(a, b event.Process) event.Event { return suspendResume(a, b, event.SuspendSuspend) }, false},
			"sockets":     {func(a, b event.Process) event.Event { return suspendResume(a, b, event.SuspendShutdownSockets) }, false},
			"no target": {func(a, b event.Process) event.Event {
				e := signal(a, b, 19)
				e.Target = nil
				return e
			}, false},
			"an open, by something frozen": {func(a, b event.Process) event.Event {
				return event.Event{Time: time.Now(), Op: event.OpOpen, Process: a, Target: &b, Signal: 19}
			}, false},
		} {
			r, f, victim, sibling := frozenSetup(t)
			h, o, ok := r.Tampered(c.e(sibling, victim))
			if ok != c.want {
				t.Errorf("%s: %v", name, ok)
				continue
			}
			if !ok {
				continue
			}
			// It had no effect, so nothing is done to the frozen process.
			want(t, o, "freeze", StatusAlready, MethodSuspend)
			if len(f.calls) != 0 {
				t.Errorf("%s: did %v", name, f.calls)
			}
			if h.Kind != detect.KindUnfreeze || h.Kind.String() != "unfreeze" || h.Related != "i1" || h.Event.Process != sibling ||
				h.Bait != (detect.Bait{Path: "/private/tmp/evil", Category: "tamper", Decoy: "frozen-process", Severity: "freeze"}) {
				t.Errorf("%s: hit %+v", name, h)
			}
		}
	})
}

func TestTamperedOnlyForWhatIsFrozen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _, victim, sibling := frozenSetup(t)
		reused := victim
		reused.PIDVersion++
		for name, target := range map[string]event.Process{"not frozen": sibling, "reused PID": reused} {
			if _, _, ok := r.Tampered(signal(sibling, target, 19)); ok {
				t.Errorf("%s: counted", name)
			}
		}
		early := signal(sibling, victim, 19)
		early.Time = time.Now().Add(-time.Minute)
		if _, _, ok := r.Tampered(early); ok {
			t.Error("a signal from before the freeze counted")
		}
		for _, release := range []func(event.Process) Outcome{r.Resume, r.Kill} {
			r.Freeze(victim)
			if o := release(victim); o.Status != StatusDone {
				t.Fatalf("release: %+v", o)
			}
			if _, _, ok := r.Tampered(signal(sibling, victim, 19)); ok {
				t.Error("counted after Trapline released it")
			}
		}
	})
}

// Trapline's own resume and kill make the same events.
func TestTraplineIsNotATamperer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _, victim, _ := frozenSetup(t)
		own := evil(r.own)
		registered := evil(50)
		r.self.Add(50, registered.PIDVersion)
		for _, p := range []event.Process{own, registered} {
			if _, _, ok := r.Tampered(suspendResume(p, victim, event.SuspendResume)); ok {
				t.Errorf("PID %d: counted", p.PID)
			}
		}
		impostor := registered
		impostor.PIDVersion++
		if _, _, ok := r.Tampered(suspendResume(impostor, victim, event.SuspendResume)); !ok {
			t.Error("a reused PID of ours is trusted")
		}
	})
}

// An attempt that worked is undone at once, every time, and the process
// stays tied to its incident.
func TestTamperedFreezesAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f, victim, sibling := frozenSetup(t)
		for range 3 {
			f.procs[42].suspended = false
			h, o, ok := r.Tampered(suspendResume(sibling, victim, event.SuspendResume))
			if !ok || h.Related != "i1" {
				t.Fatalf("hit %+v, %v", h, ok)
			}
			want(t, o, "freeze", StatusDone, MethodSuspend)
			if !f.procs[42].suspended {
				t.Fatal("still running")
			}
		}

		// Frozen again for another reason, it still belongs to the first incident.
		f.procs[42].suspended = false
		r.Freeze(victim)
		if h, _, _ := r.Tampered(signal(sibling, victim, 19)); h.Related != "i1" {
			t.Errorf("related to %q", h.Related)
		}

		// A second attempt sent before the first was undone still counts.
		between := suspendResume(sibling, victim, event.SuspendResume)
		f.procs[42].suspended = false
		r.Tampered(suspendResume(sibling, victim, event.SuspendResume))
		if _, _, ok := r.Tampered(between); !ok {
			t.Error("an attempt from before the second freeze was ignored")
		}

		f.procs[42].suspended = false
		f.suspendErr, f.signalErr = errDenied, errDenied
		_, o, ok := r.Tampered(signal(sibling, victim, 19))
		if !ok {
			t.Fatal("not counted")
		}
		want(t, o, "freeze", StatusFailed, "")

		delete(f.procs, 42)
		r.remember(victim, freeze{})
		_, o, _ = r.Tampered(signal(sibling, victim, 19))
		want(t, o, "freeze", StatusExited, "")
		if r.isFrozen(victim) {
			t.Error("a process that has gone is still remembered")
		}
	})
}

func (r *Responder) isFrozen(p event.Process) bool { _, ok := r.frozenBy(p); return ok }

// SIGSTOP is the fallback a sibling really can undo.
func TestTamperedAfterSIGSTOP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		victim, sibling := evil(42), evil(43)
		r, f, _ := setup(victim, sibling)
		f.suspendErr = errDenied
		want(t, r.Freeze(victim), "freeze", StatusDone, MethodSignal)
		f.procs[42].stopped = false
		_, o, ok := r.Tampered(signal(sibling, victim, 19))
		if !ok || !f.procs[42].stopped {
			t.Error("not frozen again")
		}
		want(t, o, "freeze", StatusDone, MethodSignal)
	})
}

// The sender goes the way of any offender: one incident per burst and
// target, the policy, then the responder.
func TestTamperPipeline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f, victim, sibling := frozenSetup(t)
		other := evil(44)
		f.procs[44] = &proc{Live: Live{Process: other, Start: t0}}
		r.Freeze(other)
		dd := detect.NewDeduper(time.Minute)
		h, _, _ := r.Tampered(signal(sibling, victim, 19))
		h2, _, _ := r.Tampered(signal(sibling, victim, 19))
		h3, _, _ := r.Tampered(signal(sibling, other, 19))
		if !dd.First(h) || dd.First(h2) || !dd.First(h3) {
			t.Error("want one incident per frozen process")
		}

		inc := detect.Enricher{}.Enrich(h)
		if inc.Kind != "unfreeze" || inc.Category != "tamper" || inc.Related != "i1" || inc.Target == nil || *inc.Target != victim || inc.Process != sibling || inc.Op != "signal" {
			t.Errorf("incident %+v", inc)
		}
		decide := func(mode config.Mode) func(event.Process) policy.Decision {
			return func(p event.Process) policy.Decision {
				return policy.Decide(policy.Subject{Process: p, Severity: policy.Severity(inc.Severity), Notarization: policy.Notarized}, mode, policy.Allowlist{})
			}
		}
		out := r.Respond(inc, config.FreezeProcess, decide(config.ModeLearning))
		if len(out) != 1 || !f.procs[43].suspended {
			t.Errorf("an unsigned sender isn't frozen: %+v", out)
		}

		// Signed software is only alerted on in learning mode.
		inc.Process = platform(45, "com.apple.kill")
		f.procs[45] = &proc{Live: Live{Process: inc.Process, Start: t0}}
		if out := r.Respond(inc, config.FreezeProcess, decide(config.ModeLearning)); len(out) != 0 {
			t.Errorf("learning mode froze a platform binary: %+v", out)
		}
		if out := r.Respond(inc, config.FreezeProcess, decide(config.ModeEnforcing)); len(out) != 1 || !f.procs[45].suspended {
			t.Errorf("enforcing mode didn't freeze it: %+v", out)
		}
	})
}

// Looking up who is frozen must not wait for an action under way: every
// signal on the system passes through here.
func TestTamperedDoesNotBlockOnOthers(t *testing.T) {
	r, f, victim, sibling := frozenSetup(t)
	r.mu.Lock()
	defer r.mu.Unlock()
	done := make(chan bool)
	go func() {
		_, _, ok := r.Tampered(signal(victim, sibling, 19))
		done <- ok
	}()
	select {
	case ok := <-done:
		if ok || len(f.calls) != 0 {
			t.Error("counted")
		}
	case <-time.After(5 * time.Second):
		t.Error("blocked")
	}
}

// Trapline releases the process while an attempt waits its turn: it must
// not be frozen again.
func TestTamperedWhileBeingReleased(t *testing.T) {
	r, f, victim, sibling := frozenSetup(t)
	r.mu.Lock()
	done := make(chan bool)
	go func() {
		_, _, ok := r.Tampered(signal(sibling, victim, 19))
		done <- ok
	}()
	time.Sleep(50 * time.Millisecond) // let it get to the lock
	r.forget(victim)
	f.procs[42].suspended = false
	r.mu.Unlock()
	if <-done || f.procs[42].suspended {
		t.Error("a process Trapline released was frozen again")
	}
}

// A frozen ancestor belongs to the same incident as the offender.
func TestTamperedAncestor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		child, parent, sibling := evil(42), evil(41), evil(43)
		r, _, _ := setup(child, parent, sibling)
		inc := detect.Incident{ID: "i1", Process: child, Ancestry: []detect.Ancestor{{PID: 41, Start: t0}}}
		if out := r.Respond(inc, config.FreezeUntrustedAncestors, always); len(out) != 2 {
			t.Fatalf("outcomes %+v", out)
		}
		if h, _, ok := r.Tampered(signal(sibling, parent, 19)); !ok || h.Related != "i1" {
			t.Errorf("hit %+v, %v", h, ok)
		}
	})
}

// afterwards waits until a planned second look is done.
func afterwards() { time.Sleep(2 * lookAgainAfter); synctest.Wait() }

// The second look runs on its own goroutine, so tests that wait for it take
// the responder's locks.

func setSuspended(r *Responder, f *fakeOS, v bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f.procs[42].suspended = v
}

func suspended(r *Responder, f *fakeOS) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return f.procs[42].suspended
}

func looks(r *Responder) int {
	r.frozenMu.Lock()
	defer r.frozenMu.Unlock()
	return len(r.checking)
}

// The event can arrive before the wake-up takes effect: "already frozen" is
// then checked once more.
func TestTamperedLooksAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f, victim, sibling := frozenSetup(t)
		for range 100 {
			_, o, _ := r.Tampered(suspendResume(sibling, victim, event.SuspendResume))
			want(t, o, "freeze", StatusAlready, MethodSuspend)
		}
		r.mu.Lock()
		before := f.looks
		r.mu.Unlock()
		afterwards()
		r.mu.Lock()
		if n := f.looks - before; n != 1 {
			t.Errorf("looked %d times after 100 attempts", n)
		}
		r.mu.Unlock()

		r.Tampered(suspendResume(sibling, victim, event.SuspendResume))
		setSuspended(r, f, false) // now it lands
		afterwards()
		if n := looks(r); !suspended(r, f) || n != 0 {
			t.Errorf("suspended %v, %d looks left", suspended(r, f), n)
		}

		// An event from before the freeze is no incident, but the signal may
		// still land after it.
		early := signal(sibling, victim, 19)
		early.Time = early.Time.Add(-time.Hour)
		if _, _, ok := r.Tampered(early); ok {
			t.Error("counted")
		}
		setSuspended(r, f, false)
		afterwards()
		if !suspended(r, f) {
			t.Error("woken by an early signal, and left running")
		}

		// Trapline lets it go before the second look.
		r.Tampered(signal(sibling, victim, 19))
		want(t, r.Resume(victim), "resume", StatusDone, MethodSuspend)
		afterwards()
		if suspended(r, f) {
			t.Error("frozen again after Trapline resumed it")
		}
	})
}

// A freeze that fails, as when siblings keep sending SIGCONT, doesn't end
// the watch: the next attempt is noticed and the freeze tried again.
//
// It runs on the real clock: synctest's stands still while the second look
// waits for the lock that a slow freeze holds.
func TestTamperedAfterAFailedFreeze(t *testing.T) {
	victim, sibling := evil(42), evil(43)
	r, f, _ := setup(victim, sibling)
	f.suspendErr, f.stopIgnored = errDenied, true
	want(t, r.Respond(detect.Incident{ID: "i1", Process: victim}, config.FreezeProcess, always)[0], "freeze", StatusFailed, "")
	h, o, ok := r.Tampered(signal(sibling, victim, 19))
	if !ok || h.Related != "i1" {
		t.Fatalf("hit %+v, %v", h, ok)
	}
	want(t, o, "freeze", StatusFailed, "")

	// Stopped by something else: not Trapline's freeze, so it adds its own.
	r.mu.Lock()
	f.procs[42].stopped, f.suspendErr = true, nil
	r.mu.Unlock()
	if o := r.Freeze(victim); o.Method != MethodSuspend || !suspended(r, f) {
		t.Errorf("outcome %+v", o)
	}
}

// An attempt that arrives while the freeze is under way waits for it.
func TestTamperedDuringAFreeze(t *testing.T) {
	for _, again := range []bool{false, true} {
		victim, sibling := evil(42), evil(43)
		r, f, _ := setup(victim, sibling)
		if again {
			want(t, r.Freeze(victim), "freeze", StatusDone, MethodSuspend)
			f.procs[42].suspended = false
		}
		counted := make(chan bool, 1)
		f.onSuspend = func(int) {
			go func() {
				_, _, ok := r.Tampered(signal(sibling, victim, 19))
				counted <- ok
			}()
			time.Sleep(50 * time.Millisecond) // let it look up who is frozen
		}
		want(t, r.Freeze(victim), "freeze", StatusDone, MethodSuspend)
		select {
		case ok := <-counted:
			if !ok {
				t.Errorf("again %v: missed", again)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("again %v: no answer", again)
		}
	}
}

func TestWatchEndsOnlyWithTheFreeze(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f, victim, sibling := frozenSetup(t)
		f.signalErr = errDenied
		f.procs[42].stopped = true // also stopped, so pid_resume isn't enough
		want(t, r.Resume(victim), "resume", StatusFailed, "")
		if !r.isFrozen(victim) {
			t.Error("still frozen, but no longer watched")
		}
		f.signalErr = nil
		f.procs[42].stopped, f.procs[42].suspended = false, false
		want(t, r.Resume(victim), "resume", StatusFailed, "") // it runs already
		if r.isFrozen(victim) {
			t.Error("resumed by the user, but still watched")
		}
		for name, act := range map[string]func(event.Process) Outcome{"resume": r.Resume, "kill": r.Kill} {
			r.Freeze(sibling)
			p := f.procs[43]
			delete(f.procs, 43)
			want(t, act(sibling), name, StatusExited, "")
			if r.isFrozen(sibling) {
				t.Errorf("%s: a process that has gone is still remembered", name)
			}
			f.procs[43] = p
			p.suspended = false
		}
	})
}

// Malware can send any number of signals; they must not fill the disk.
func TestAttemptsDoNotFloodTheLog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		victim, sibling := evil(42), evil(43)
		r, _, log := setup(victim, sibling)
		r.Freeze(victim)
		before := strings.Count(log.String(), "\n")
		for range 1000 {
			r.Tampered(signal(sibling, victim, 19))
		}
		afterwards()
		if n := strings.Count(log.String(), "\n") - before; n != 0 {
			t.Errorf("%d log lines for 1000 attempts without effect", n)
		}
	})
}
