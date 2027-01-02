// Package respond acts on processes: it freezes, resumes and kills them
// (ADR 0003). It holds the safety rules and no OS code; internal/platform
// carries the actions out.
//
// Before every action the live process must be the very one the event was
// about, by PID and pidversion, and must not be protected. If not, nothing
// is done and the reason is logged.
package respond

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/policy"
)

// Signal is a signal the responder sends.
type Signal uint8

// The signals, translated to the OS's numbers by the platform.
const (
	SignalStop Signal = iota + 1
	SignalContinue
	SignalKill
)

// Live is a running process as it is now.
type Live struct {
	Process event.Process
	Start   time.Time
	// Suspended means none of its code is running, whoever stopped it.
	Suspended bool
}

// Platform is what the responder needs from the OS. Every method returns
// detect.ErrNoProcess when there is no such process (any more).
type Platform interface {
	Inspect(pid int) (Live, error)
	// Suspend and Unsuspend can't check the pidversion themselves, so the
	// responder checks it before and after.
	Suspend(pid int) error
	Unsuspend(pid int) error
	// Signal reaches only the process with this PID and pidversion.
	Signal(pid int, pidversion uint32, s Signal) error
}

// Status is how an action ended.
type Status string

const (
	// StatusDone means the action was carried out and confirmed.
	StatusDone Status = "done"
	// StatusAlready means Trapline had already frozen the process.
	StatusAlready Status = "already"
	// StatusExited means the process is gone, or its PID now belongs to
	// another one. Nothing was done.
	StatusExited Status = "exited"
	// StatusProtected means Trapline never acts on this process.
	StatusProtected Status = "protected"
	// StatusFailed means it was tried and couldn't be done or confirmed.
	StatusFailed Status = "failed"
)

// Method is how a process was frozen or resumed.
type Method string

const (
	// MethodSuspend is pid_suspend, which other processes of the same user
	// can't undo.
	MethodSuspend Method = "pid_suspend"
	// MethodSignal is SIGSTOP, which they can.
	MethodSignal Method = "SIGSTOP"
)

// Outcome records one action, for the alert and the audit log.
type Outcome struct {
	Action  string        `json:"action"` // freeze, resume or kill
	Process event.Process `json:"process"`
	Status  Status        `json:"status"`
	Method  Method        `json:"method,omitempty"`
	// Began is when the responder started on a freeze that an incident or
	// Freeze asked for, and zero for everything else.
	Began time.Time `json:"began,omitzero"`
	// At is when the result was confirmed.
	At     time.Time `json:"at"`
	Reason string    `json:"reason,omitempty"`
}

type key struct {
	pid        int
	pidversion uint32
}

// Responder acts on processes. It is safe for concurrent use.
type Responder struct {
	os   Platform
	self *policy.Self
	log  *slog.Logger
	own  int

	mu sync.Mutex // one action at a time

	// Separate from mu, so that looking up who is frozen never waits for an
	// action to take effect.
	frozenMu sync.Mutex
	frozen   map[key]freeze
	checking map[key]bool // a look at it is already planned, see lookAgain
}

// freeze is what Trapline remembers about a process from just before it
// freezes it until it has let it go or seen it gone. If the freeze failed it
// is still remembered, so the next attempt to wake it is noticed and the
// freeze tried again.
type freeze struct {
	process  event.Process
	method   Method    // empty if it isn't known to be frozen
	incident string    // the incident it was frozen for, if any
	since    time.Time // just before it was frozen
}

func (r *Responder) frozenBy(p event.Process) (freeze, bool) {
	r.frozenMu.Lock()
	defer r.frozenMu.Unlock()
	f, ok := r.frozen[key{p.PID, p.PIDVersion}]
	return f, ok
}

func (r *Responder) remember(p event.Process, f freeze) {
	r.frozenMu.Lock()
	defer r.frozenMu.Unlock()
	f.process = p
	r.frozen[key{p.PID, p.PIDVersion}] = f
}

// Frozen is a process Trapline froze and hasn't let go.
type Frozen struct {
	Process  event.Process
	Incident string // what it was frozen for, if anything
}

// Frozen returns the processes that are frozen now, the first one first.
// Some may have exited, and some freezes may have failed.
func (r *Responder) Frozen() []Frozen {
	r.frozenMu.Lock()
	defer r.frozenMu.Unlock()
	all := slices.SortedFunc(maps.Values(r.frozen), func(a, b freeze) int {
		return cmp.Or(a.since.Compare(b.since), cmp.Compare(a.process.PID, b.process.PID))
	})
	out := make([]Frozen, len(all))
	for i, f := range all {
		out[i] = Frozen{f.process, f.incident}
	}
	return out
}

func (r *Responder) forget(p event.Process) {
	r.frozenMu.Lock()
	defer r.frozenMu.Unlock()
	delete(r.frozen, key{p.PID, p.PIDVersion})
}

// Holds reports whether a process is frozen for an incident.
func (r *Responder) Holds(incident string) bool {
	r.frozenMu.Lock()
	defer r.frozenMu.Unlock()
	for _, f := range r.frozen {
		if f.incident == incident {
			return true
		}
	}
	return false
}

// Tidy forgets the processes that have exited. It holds up no action.
func (r *Responder) Tidy() {
	for _, f := range r.Frozen() {
		live, err := r.os.Inspect(f.Process.PID)
		if errors.Is(err, detect.ErrNoProcess) || err == nil && live.Process.PIDVersion != f.Process.PIDVersion {
			r.forget(f.Process)
		}
	}
}

// New returns a Responder that never acts on the processes self recognises.
func New(p Platform, self *policy.Self, log *slog.Logger) *Responder {
	return &Responder{os: p, self: self, log: log, own: os.Getpid(), frozen: map[key]freeze{}, checking: map[key]bool{}}
}

// How long to wait for an action to take effect. Signals are delivered a
// moment after the call returns.
const (
	settleTimeout = 500 * time.Millisecond
	killTimeout   = 2 * time.Second
	pollEvery     = time.Millisecond
)

// Freeze stops p from running any more code, with pid_suspend or, if that
// doesn't work, SIGSTOP, and confirms that it stopped.
func (r *Responder) Freeze(p event.Process) Outcome { return r.freezeFor(p, "") }

func (r *Responder) freezeFor(p event.Process, incident string) Outcome {
	r.mu.Lock()
	defer r.mu.Unlock()
	began := time.Now()
	o := r.freezeLocked(p, freeze{incident: incident, since: began})
	o.Began = began
	return o
}

// freezeLocked freezes p and remembers it as f. The caller holds mu.
func (r *Responder) freezeLocked(p event.Process, f freeze) Outcome {
	live, refused := r.check("freeze", p)
	if refused != nil {
		return *refused
	}
	if was, ok := r.frozenBy(p); ok {
		if live.Suspended && was.method != "" {
			return r.done(Outcome{Action: "freeze", Process: live.Process, Status: StatusAlready, Method: was.method, Reason: "Trapline froze it before"})
		}
		f = freeze{incident: was.incident, since: was.since} // someone released it
	}
	// Before acting, so that an attempt to wake it meanwhile is noticed.
	r.remember(p, f)

	o := Outcome{Action: "freeze", Process: live.Process}
	errSuspend := r.suspend(p)
	switch {
	case errSuspend == nil:
		o.Status, o.Method = StatusDone, MethodSuspend
	case errors.Is(errSuspend, detect.ErrNoProcess):
		return r.done(exited(o))
	default:
		r.log.Warn("pid_suspend didn't work, trying SIGSTOP", "pid", p.PID, "err", errSuspend)
		errStop := r.os.Signal(p.PID, p.PIDVersion, SignalStop)
		if errStop == nil {
			errStop = r.await(p, true)
		}
		switch {
		case errStop == nil:
			o.Status, o.Method = StatusDone, MethodSignal
		case errors.Is(errStop, detect.ErrNoProcess):
			return r.done(exited(o))
		default:
			o.Status, o.Reason = StatusFailed, fmt.Sprintf("pid_suspend: %v; SIGSTOP: %v", errSuspend, errStop)
			return r.done(o)
		}
	}
	f.method = o.Method
	r.remember(p, f)
	return r.done(o)
}

// suspend calls pid_suspend and confirms it hit p. The call takes only a
// PID, so p could have exited and the PID changed hands since the check. The
// new owner is then released at once.
func (r *Responder) suspend(p event.Process) error {
	if err := r.os.Suspend(p.PID); err != nil {
		return err
	}
	live, err := r.os.Inspect(p.PID)
	switch {
	case err != nil:
		return err
	case live.Process.PIDVersion != p.PIDVersion:
		if err := r.os.Unsuspend(p.PID); err != nil {
			r.log.Error("couldn't release a process that took over the PID", "pid", p.PID, "signing_id", live.Process.SigningID, "err", err)
		}
		return detect.ErrNoProcess
	case !live.Suspended:
		return errors.New("it reported success but the process is running")
	}
	return nil
}

// Resume lets a frozen process run again. It undoes both kinds of freeze, so
// it works after the daemon restarted and forgot which one it used.
func (r *Responder) Resume(p event.Process) Outcome {
	r.mu.Lock()
	defer r.mu.Unlock()
	live, refused := r.check("resume", p)
	if refused != nil {
		return *refused
	}
	o := Outcome{Action: "resume", Process: live.Process}
	if !live.Suspended {
		r.forget(p) // it runs, as asked
		o.Status, o.Reason = StatusFailed, "it isn't frozen"
		return r.done(o)
	}
	o.Method = MethodSuspend
	err := r.os.Unsuspend(p.PID)
	if err == nil {
		live, err = r.os.Inspect(p.PID)
	}
	if err != nil || live.Suspended {
		o.Method = MethodSignal
		if err = r.os.Signal(p.PID, p.PIDVersion, SignalContinue); err == nil {
			err = r.await(p, false)
		}
	}
	switch {
	case err == nil:
		o.Status = StatusDone
		r.forget(p)
	case errors.Is(err, detect.ErrNoProcess):
		return r.done(exited(o))
	default:
		o.Status, o.Method, o.Reason = StatusFailed, "", err.Error()
	}
	return r.done(o)
}

// Kill ends p, frozen or not, and confirms that it's gone.
func (r *Responder) Kill(p event.Process) Outcome {
	r.mu.Lock()
	defer r.mu.Unlock()
	live, refused := r.check("kill", p)
	if refused != nil {
		return *refused
	}
	o := Outcome{Action: "kill", Process: live.Process}
	err := r.os.Signal(p.PID, p.PIDVersion, SignalKill)
	if err == nil {
		if live.Suspended {
			// In case the signal waits for the process to be resumed. It is
			// already pending, so none of its code runs. An error means it
			// has gone or wasn't frozen by pid_suspend.
			_ = r.os.Unsuspend(p.PID)
		}
		err = r.awaitExit(p)
	}
	switch {
	case err == nil:
		o.Status = StatusDone
		r.forget(p)
	case errors.Is(err, detect.ErrNoProcess):
		return r.done(exited(o))
	default:
		o.Status, o.Reason = StatusFailed, err.Error()
	}
	return r.done(o)
}

// Respond freezes the process behind an incident if decide says so. With
// scope untrusted-ancestors it goes on to the processes that started it
// (BUILD_PROMPT §0.8), nearest first, up to the first Apple platform binary
// or allowed program. decide judges each of them too, so one that the mode
// only alerts on is passed over.
func (r *Responder) Respond(inc detect.Incident, scope config.FreezeScope, decide func(event.Process) policy.Decision) []Outcome {
	if decide(inc.Process).Action != policy.ActionFreeze {
		return nil
	}
	out := []Outcome{r.freezeFor(inc.Process, inc.ID)}
	if scope == config.FreezeProcess {
		return out
	}
	for _, a := range inc.Ancestry {
		if a.Exited {
			break
		}
		live, err := r.os.Inspect(a.PID)
		if err != nil || !live.Start.Equal(a.Start) {
			r.log.Info("stopped at a parent that has exited since", "pid", a.PID, "err", err)
			break
		}
		if live.Process.PlatformBinary {
			break
		}
		d := decide(live.Process)
		if d.Action == policy.ActionObserve {
			break
		}
		if d.Action == policy.ActionFreeze {
			out = append(out, r.freezeFor(live.Process, inc.ID))
		}
	}
	return out
}

// check returns the live process if the responder may act on it, or else
// the outcome that says why not.
func (r *Responder) check(action string, p event.Process) (Live, *Outcome) {
	refuse := func(o Outcome) (Live, *Outcome) {
		o.Action = action
		o = r.done(o)
		return Live{}, &o
	}
	if why := r.protected(p); why != "" {
		return refuse(Outcome{Process: p, Status: StatusProtected, Reason: why})
	}
	live, err := r.os.Inspect(p.PID)
	switch {
	case errors.Is(err, detect.ErrNoProcess):
		return refuse(exited(Outcome{Process: p}))
	case err != nil:
		return refuse(Outcome{Process: p, Status: StatusFailed, Reason: "couldn't look the process up: " + err.Error()})
	case live.Process.PIDVersion != p.PIDVersion:
		return refuse(exited(Outcome{Process: p}))
	}
	if why := r.protected(live.Process); why != "" {
		return refuse(Outcome{Process: live.Process, Status: StatusProtected, Reason: why})
	}
	return live, nil
}

// protected says why Trapline must never act on p, or "".
func (r *Responder) protected(p event.Process) string {
	switch {
	case p.PID <= 1:
		return "protected: the kernel or launchd" // a negative PID is a group
	case p.PID == r.own || r.self.Is(p):
		return "protected: part of Trapline"
	case critical(p):
		return "protected: macOS can't run without it"
	}
	return ""
}

func exited(o Outcome) Outcome {
	o.Status, o.Method = StatusExited, ""
	o.Reason = "the process has exited, or replaced itself with another program"
	return o
}

// done stamps and logs an outcome, and forgets a process that is gone.
func (r *Responder) done(o Outcome) Outcome {
	o.At = time.Now()
	level := slog.LevelInfo
	switch o.Status {
	case StatusFailed:
		level = slog.LevelError
	case StatusAlready:
		level = slog.LevelDebug // malware can cause any number of these
	case StatusExited:
		r.forget(o.Process)
	}
	r.log.Log(context.Background(), level, "response", "action", o.Action, "status", string(o.Status), "method", string(o.Method),
		"pid", o.Process.PID, "pidversion", o.Process.PIDVersion, "signing_id", o.Process.SigningID, "reason", o.Reason)
	return o
}

// await waits until p is suspended, or isn't.
func (r *Responder) await(p event.Process, suspended bool) error {
	for deadline := time.Now().Add(settleTimeout); ; time.Sleep(pollEvery) {
		live, err := r.os.Inspect(p.PID)
		switch {
		case err != nil:
			return err
		case live.Process.PIDVersion != p.PIDVersion:
			return detect.ErrNoProcess
		case live.Suspended == suspended:
			return nil
		case time.Now().After(deadline):
			return fmt.Errorf("no effect after %v", settleTimeout)
		}
	}
}

// awaitExit waits until p is gone.
func (r *Responder) awaitExit(p event.Process) error {
	for deadline := time.Now().Add(killTimeout); ; time.Sleep(pollEvery) {
		live, err := r.os.Inspect(p.PID)
		switch {
		case errors.Is(err, detect.ErrNoProcess), err == nil && live.Process.PIDVersion != p.PIDVersion:
			return nil
		case time.Now().After(deadline):
			return fmt.Errorf("still running %v after SIGKILL", killTimeout)
		}
	}
}

// Restore remembers that p was frozen at since for an incident, before the
// daemon restarted, so that waking it is noticed again. It returns why not,
// if p isn't that process any more or is no longer frozen.
func (r *Responder) Restore(p event.Process, m Method, incident string, since time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	live, err := r.os.Inspect(p.PID)
	switch {
	case err != nil:
		return err
	// PIDs and pidversions start again when the Mac does, so the start time
	// and the code count too.
	case live.Process.PIDVersion != p.PIDVersion, live.Start.After(since), live.Process.CDHash != p.CDHash:
		return detect.ErrNoProcess
	case !live.Suspended:
		return ErrRunning
	}
	r.remember(p, freeze{method: m, incident: incident, since: since})
	return nil
}

// ErrRunning means that a process Trapline froze runs again.
var ErrRunning = errors.New("the process is running")
