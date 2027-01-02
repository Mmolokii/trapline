package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/ipc"
	"github.com/Mmolokii/trapline/internal/source"
)

// MethodStatus asks for a Status. The console user may.
const MethodStatus = "status"

// Problem is something that keeps Trapline from working fully.
type Problem struct {
	Code   ProblemCode `json:"code"`
	Detail string      `json:"detail,omitempty"`
}

// ProblemCode is a stable name for a kind of problem.
type ProblemCode string

// The problems. With the first two, touches of baits go unnoticed.
const (
	ProblemSource   ProblemCode = "source"    // Status.Source says what is wrong
	ProblemNoBaits  ProblemCode = "no-baits"  // nothing is planted
	ProblemManifest ProblemCode = "manifest"  // the list of baits can't be read
	ProblemAudit    ProblemCode = "audit-log" // the last record couldn't be written
	ProblemBacklog  ProblemCode = "backlog"   // incidents came too fast, less than a minute ago
	ProblemPanic    ProblemCode = "panic"     // a bug: some events weren't dealt with
	ProblemAgent    ProblemCode = "agent"     // nobody is shown alerts
	ProblemSink     ProblemCode = "sink"      // the last alert to a service outside this Mac failed
)

// Status is how the daemon is doing. It names no bait, because whatever
// runs as the console user can ask for it.
type Status struct {
	Version string `json:"version"`
	// Build is the daemon's code hash.
	Build string `json:"build,omitempty"`
	// GrantedToOlderBuild means that Full Disk Access is missing, but an
	// earlier build of the installed daemon had it.
	GrantedToOlderBuild bool `json:"granted_to_older_build,omitempty"`
	// Protected means that a touch of a bait would be noticed now. There can
	// be problems all the same.
	Protected bool          `json:"protected"`
	Problems  []Problem     `json:"problems"`
	Mode      config.Mode   `json:"mode"`
	Baits     int           `json:"baits"`
	Started   time.Time     `json:"started"`
	Source    source.Health `json:"source"`
	Incidents uint64        `json:"incidents"` // since the start, allowed ones included
	Panics    uint64        `json:"panics"`
	// Agent means that alerts reach the user's screen.
	Agent bool `json:"agent"`
	// LastDetection is the last touch that wasn't allowed.
	LastDetection time.Time `json:"last_detection,omitzero"`
}

// WhyNotRunning is why nothing is protected without a daemon to ask.
const WhyNotRunning = "the daemon isn't running"

// WhyNot is why a touch of a bait would go unnoticed, or empty if it
// wouldn't.
func (s Status) WhyNot() string {
	switch {
	case s.Protected:
		return ""
	case s.Source.State.Protecting():
		return "no decoys are planted"
	case s.Source.State == source.StateStarting:
		return "the daemon is starting"
	case s.Source.Reason == source.ReasonFDAMissing:
		return "Full Disk Access is missing"
	default:
		return fmt.Sprintf("no file events arrive (%s %s)", s.Source.State, s.Source.Reason)
	}
}

// state is what the stages report about themselves.
type state struct {
	started       time.Time
	src           source.Source
	baits         int
	incidents     uint64
	panics        uint64
	lastDetection time.Time
	backlogAt     time.Time
	auditErr      error
	baitsErr      error
	granted       string // the last build that could see events
}

func (d *Daemon) count(f func(s *state)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	f(&d.st)
}

func (d *Daemon) setSource(src source.Source) { d.count(func(s *state) { s.src = src }) }

// Status reports on the source and every stage.
func (d *Daemon) Status() Status {
	d.mu.Lock()
	s := d.st
	d.mu.Unlock()
	out := Status{
		Version: d.o.Version, Build: d.o.Build, Problems: []Problem{}, Mode: d.o.Config.Mode, Baits: s.baits, Started: s.started,
		Source:    source.Health{State: source.StateStarting, Since: s.started},
		Incidents: s.incidents, Panics: s.panics, LastDetection: s.lastDetection,
	}
	if s.src != nil {
		out.Source = s.src.Health()
	}
	out.GrantedToOlderBuild = out.Source.Reason == source.ReasonFDAMissing && s.granted != "" && s.granted != d.o.Build
	out.Protected = out.Source.State.Protecting() && s.baits > 0
	add := func(c ProblemCode, detail string) { out.Problems = append(out.Problems, Problem{c, detail}) }
	if out.Source.State != source.StateHealthy {
		add(ProblemSource, "")
	}
	if s.baits == 0 {
		add(ProblemNoBaits, "")
	}
	// The errors themselves can hold paths; the daemon's log has them.
	if s.baitsErr != nil {
		add(ProblemManifest, "the list of baits can't be read; the daemon's log says why")
	}
	if s.auditErr != nil {
		add(ProblemAudit, "the last record couldn't be written; the daemon's log says why")
	}
	if !s.backlogAt.IsZero() && time.Since(s.backlogAt) < backlogShownFor {
		add(ProblemBacklog, "")
	}
	if s.panics > 0 {
		add(ProblemPanic, fmt.Sprintf("%d event(s) not dealt with", s.panics))
	}
	out.Agent = d.alerts.watched()
	if !out.Agent && time.Since(s.started) >= agentGrace {
		add(ProblemAgent, "alerts aren't shown on this Mac: no agent is connected")
	}
	if d.o.Notify != nil {
		failing := d.o.Notify.Failing()
		for _, name := range slices.Sorted(maps.Keys(failing)) {
			add(ProblemSink, fmt.Sprintf("alerts can't be sent to %s: %s", name, failing[name]))
		}
	}
	return out
}

// serve answers clients. Without it Trapline still detects and freezes.
func (d *Daemon) serve(ctx context.Context) {
	s := ipc.Server{
		Access: d.o.Access,
		Log:    d.o.Log.With("component", "ipc"),
		Methods: map[string]ipc.Method{
			MethodStatus: {Needs: ipc.Read, Handle: func(context.Context, ipc.Peer, json.RawMessage) (any, error) {
				return d.Status(), nil
			}},
			MethodAlerts: {Needs: ipc.Read, Handle: d.serveAlerts},
			MethodResume: {Needs: ipc.Change, Handle: d.serveResume},
			MethodKill:   {Needs: ipc.Change, Handle: d.serveKill},
		},
	}
	if err := s.Serve(ctx, d.o.Listener); err != nil && ctx.Err() == nil {
		d.log.Error("the socket stopped; commands can't reach the daemon", "err", err)
	}
}
