package respond

import (
	"time"

	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/policy"
)

// CategoryTamper is the category of incidents about Trapline itself being
// attacked, next to the bait categories.
const CategoryTamper = "tamper"

// sigcont is SIGCONT's number on macOS, where the events come from.
const sigcont = 19

// Tampered reports whether e is an attempt by anyone but Trapline to wake a
// process it froze (threat model T3). If so it makes sure the process is
// frozen, at once and for every attempt, and returns the hit against the
// sender, which goes the way of any other: dedupe, enrich, decide, respond.
//
// The event can arrive before the wake-up takes effect, so the process is
// looked at once more a moment later.
//
// The outcome tells whether the attempt worked: StatusAlready means it had
// no effect, StatusDone that the process ran and was frozen again.
func (r *Responder) Tampered(e event.Event) (detect.Hit, Outcome, bool) {
	if !wakes(e) || e.Process.PID == r.own || r.self.Is(e.Process) {
		return detect.Hit{}, Outcome{}, false
	}
	f, ok := r.frozenBy(*e.Target)
	if !ok {
		return detect.Hit{}, Outcome{}, false
	}
	r.lookAgain(*e.Target)
	if e.Time.Before(f.since) {
		return detect.Hit{}, Outcome{}, false // sent before the freeze, so not aimed at it
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok = r.frozenBy(*e.Target)
	if !ok {
		return detect.Hit{}, Outcome{}, false // resumed or killed by Trapline while we waited
	}
	h := detect.Hit{
		Bait: detect.Bait{
			Path: e.Target.Executable, Category: CategoryTamper, Decoy: "frozen-process",
			Severity: string(policy.SeverityFreeze),
		},
		Kind: detect.KindUnfreeze, Event: e, Related: f.incident,
	}
	return h, r.freezeLocked(*e.Target, f), true
}

// lookAgainAfter is how long a signal or pid_resume gets to take effect.
const lookAgainAfter = 20 * time.Millisecond

// lookAgain freezes p again if it's running a moment from now and Trapline
// hasn't let it go. However many attempts there are, one look is planned at
// a time.
func (r *Responder) lookAgain(p event.Process) {
	k := key{p.PID, p.PIDVersion}
	r.frozenMu.Lock()
	defer r.frozenMu.Unlock()
	if r.checking[k] {
		return
	}
	r.checking[k] = true
	time.AfterFunc(lookAgainAfter, func() {
		r.frozenMu.Lock()
		delete(r.checking, k) // first, so that an attempt from now on gets its own look
		r.frozenMu.Unlock()
		r.mu.Lock()
		defer r.mu.Unlock()
		if f, ok := r.frozenBy(p); ok {
			r.freezeLocked(p, f)
		}
	})
}

// wakes reports whether e lets its target run again. A kind of
// proc_suspend_resume that Trapline doesn't know counts, so that a new one
// in a future macOS raises an alert instead of going unnoticed.
func wakes(e event.Event) bool {
	if e.Target == nil {
		return false
	}
	return e.Op == event.OpSignal && e.Signal == sigcont ||
		e.Op == event.OpSuspendResume && (e.Suspend == event.SuspendResume || e.Suspend == event.SuspendUnknown)
}
