package daemon

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"sync"
	"time"

	"github.com/Mmolokii/trapline/internal/audit"
	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/ipc"
	"github.com/Mmolokii/trapline/internal/notify"
	"github.com/Mmolokii/trapline/internal/policy"
	"github.com/Mmolokii/trapline/internal/respond"
)

// MethodAlerts returns the alerts that weren't shown yet, and waits if there
// are none. Alerts say where decoys are, so only Trapline's own program gets
// them, whoever runs it.
const MethodAlerts = "alerts"

// AlertsParams says up to which alert the agent has shown them.
type AlertsParams struct {
	// Key is the one from the last answer. Without it the answer has a key
	// and no alerts.
	Key   string `json:"key,omitempty"`
	Shown uint64 `json:"shown"`
}

// Alerts is a batch of them, the oldest first. It is empty if there were
// none for AlertsWait.
type Alerts struct {
	Key    string           `json:"key"`
	Alerts []notify.Message `json:"alerts"`
	// More is how many others there were. They are only in the audit log.
	More int `json:"more,omitempty"`
	// Last is what to send as Shown once these have been shown.
	Last uint64 `json:"last"`
}

const (
	// AlertsWait is how long a request waits for an alert.
	AlertsWait = 20 * time.Second
	// maxBatch keeps a flood from filling the screen.
	maxBatch  = 3
	maxQueued = 64
	// agentGrace is how long the agent may be away between two requests, or
	// while launchd starts it again, before nobody counts as watching.
	agentGrace = 30 * time.Second
	// A signal can arrive after the agent it was for has been replaced.
	knownAgents = 4
)

// alerts are waiting for the agent. The daemon keeps them until the agent
// says it has shown them, so that killing it doesn't lose any.
type alerts struct {
	mu     sync.Mutex
	queue  []notify.Message
	last   uint64 // how many there have been
	more   int    // how many didn't fit in the queue
	wake   chan struct{}
	agents []knownAgent // the newest last
	asking int          // requests under way
	seen   time.Time    // when the last one ended
}

// knownAgent is a process that has asked for alerts.
type knownAgent struct {
	event.Process
	key string
}

func newAlerts() *alerts { return &alerts{wake: make(chan struct{})} }

func (a *alerts) add(detection audit.Record, actions []audit.Record) {
	m := notify.NewMessage(detection, actions)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.last++
	if len(a.queue) < maxQueued { // the first ones matter most
		a.queue = append(a.queue, m)
	} else {
		a.more++
	}
	close(a.wake)
	a.wake = make(chan struct{})
}

// next waits for alerts after those already shown.
func (a *alerts) next(ctx context.Context, shown uint64) Alerts {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.asking++
	defer func() { a.asking--; a.seen = time.Now() }()

	// Every batch covers all there is, so shown is either the last batch's
	// end, and newer ones have come since, or from before a restart.
	if waiting := uint64(len(a.queue) + a.more); shown <= a.last && a.last-shown < waiting {
		drop := waiting - (a.last - shown)
		n := min(drop, uint64(len(a.queue)))
		a.queue = a.queue[n:]
		a.more -= int(drop - n) //nolint:gosec // G115: no more than a.more
	}
	timeout := time.NewTimer(AlertsWait)
	defer timeout.Stop()
	for len(a.queue)+a.more == 0 {
		wake := a.wake
		a.mu.Unlock()
		stop := false
		select {
		case <-wake:
		case <-timeout.C:
			stop = true
		case <-ctx.Done():
			stop = true
		}
		a.mu.Lock()
		if stop {
			break
		}
	}
	n := min(len(a.queue), maxBatch)
	return Alerts{Alerts: append([]notify.Message{}, a.queue[:n]...), More: len(a.queue) - n + a.more, Last: a.last}
}

// meet returns p's key, and remembers p to notice attempts to stop it.
//
// The key is there because macOS says which process used a connection last
// and what that runs now, not what it ran when it sent the request. Without
// it, a stealer could send requests, turn into Trapline, and have a child
// read the answers. But whoever sends a key has read an answer, so the
// request came after the check; and then the child is the last one.
func (a *alerts) meet(p event.Process) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, k := range a.agents {
		if k.PID == p.PID && k.PIDVersion == p.PIDVersion {
			return k.key
		}
	}
	key := rand.Text()
	a.agents = append(a.agents, knownAgent{p, key})
	if len(a.agents) > knownAgents {
		a.agents = a.agents[1:]
	}
	return key
}

// watched reports whether an agent is there to show alerts.
func (a *alerts) watched() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.asking > 0 || !a.seen.IsZero() && time.Since(a.seen) < agentGrace-AlertsWait
}

// stopped returns the hit if e could stop the agent. launchd (PID 1) stops
// it when the user logs out.
//
// It is only ever an alert. People stop programs with Activity Monitor and
// their shell, and those must not be frozen for it. Nothing is lost: the
// daemon keeps detecting, and launchd starts the agent again.
func (a *alerts) stopped(e event.Event) (detect.Hit, bool) {
	if e.Target == nil || e.Process.PID <= 1 || e.Process.PID == e.Target.PID || !stops(e) {
		return detect.Hit{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, k := range a.agents {
		if k.PID == e.Target.PID && k.PIDVersion == e.Target.PIDVersion {
			return detect.Hit{
				Bait: detect.Bait{
					Path: e.Target.Executable, Category: respond.CategoryTamper, Decoy: "agent",
					Severity: string(policy.SeverityAlert),
				},
				Kind: detect.KindStopAgent, Event: e,
			}, true
		}
	}
	return detect.Hit{}, false
}

// stops reports whether e ends its target or keeps it from running, unless
// the target does something about it.
func stops(e event.Event) bool {
	if e.Op == event.OpSuspendResume {
		return e.Suspend != event.SuspendResume
	}
	if e.Op != event.OpSignal {
		return false
	}
	switch e.Signal { // macOS's numbers; these are ignored by default
	case 0, 16, 19, 20, 23, 28, 29: // a test, URG, CONT, CHLD, IO, WINCH, INFO
		return false
	}
	return true
}

func (d *Daemon) serveAlerts(ctx context.Context, peer ipc.Peer, raw json.RawMessage) (any, error) {
	var p AlertsParams
	if err := ipc.Params(raw, &p); err != nil {
		return nil, err
	}
	if d.o.Program == nil {
		return nil, ipc.Errorf(ipc.CodeWrongProgram, "this daemon can't tell which program is asking")
	}
	agent, err := d.o.Program(peer.Conn)
	if err != nil {
		return nil, err
	}
	if !d.o.Self.Is(agent) {
		d.log.Warn("refused to pass on alerts: it isn't this build of Trapline", "uid", peer.UID, "pid", agent.PID)
		return nil, ipc.Errorf(ipc.CodeWrongProgram, "only the same build of Trapline as the daemon gets alerts")
	}
	key := d.alerts.meet(agent)
	if subtle.ConstantTimeCompare([]byte(p.Key), []byte(key)) != 1 {
		return Alerts{Key: key, Alerts: []notify.Message{}}, nil
	}
	out := d.alerts.next(ctx, p.Shown)
	out.Key = key
	return out, nil
}
