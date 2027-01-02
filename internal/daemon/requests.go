package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/Mmolokii/trapline/internal/audit"
	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/ipc"
	"github.com/Mmolokii/trapline/internal/respond"
)

// The changes a user can ask for. Only root may (ADR 0015).
const (
	// MethodResume lets the processes run again that were frozen for an
	// incident.
	MethodResume = "resume"
	// MethodKill ends them, and the process that touched the decoy, whether
	// or not it was frozen.
	MethodKill = "kill"
)

// IncidentParams names an incident by its ID or the start of it, which is at
// least as long as what trapline logs shows.
type IncidentParams struct {
	Incident string `json:"incident"`
}

// Acted is what came of a request. It is empty if there was nothing to do.
type Acted struct {
	Incident  string         `json:"incident"` // the whole ID
	Processes []ActedProcess `json:"processes"`
}

// ActedProcess is what came of it for one process.
type ActedProcess struct {
	PID        int            `json:"pid"`
	Executable string         `json:"executable"`
	Status     respond.Status `json:"status"`
	Reason     string         `json:"reason,omitempty"`
	// PIDInUse means that the process is gone but its PID isn't: another one
	// has it, or the process replaced itself with another program.
	PIDInUse bool `json:"pid_in_use,omitempty"`
}

var incidentID = regexp.MustCompile(`^[0-9a-f]{8,32}$`)

// How many incidents a user can still refer to: the last ones, and older ones
// that a process is still frozen for.
const (
	maxRecent = 1000
	maxHeld   = 4000
)

// incidents are the ones since the start, and the older ones that a process
// is still frozen for.
type incidents struct {
	mu     sync.Mutex
	recent []audit.Record // both oldest first
	held   []audit.Record
}

// add remembers r, which is a detection or, for an older incident, a freeze.
// holds says whether a process is frozen for an incident.
func (i *incidents) add(r audit.Record, holds func(id string) bool) {
	r.Detection, r.Decision, r.Action = nil, nil, nil // not needed, and they can be long
	i.mu.Lock()
	defer i.mu.Unlock()
	i.recent = append(i.recent, r)
	if len(i.recent) <= maxRecent {
		return
	}
	oldest := i.recent[0]
	i.recent = slices.Delete(i.recent, 0, 1)
	if !holds(oldest.ID) {
		return
	}
	if i.held = append(i.held, oldest); len(i.held) > maxHeld {
		i.held = slices.Delete(i.held, 0, 1)
	}
}

// tidy forgets older incidents that nothing is frozen for any more.
func (i *incidents) tidy(frozen []respond.Frozen) {
	still := make(map[string]bool, len(frozen))
	for _, f := range frozen {
		still[f.Incident] = true
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.held = slices.DeleteFunc(i.held, func(r audit.Record) bool { return !still[r.ID] })
}

// touchedBy reports whether id is an incident in which p touched the decoy.
func (i *incidents) touchedBy(id string, p event.Process) bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	is := func(r audit.Record) bool {
		return r.ID == id && r.Kind == audit.KindDetection && sameProcess(r.Process, p)
	}
	return slices.ContainsFunc(i.recent, is) || slices.ContainsFunc(i.held, is)
}

// find returns the incident whose ID starts with id.
func (i *incidents) find(id string) (audit.Record, error) {
	if !incidentID.MatchString(id) {
		return audit.Record{}, ipc.Errorf(ipc.CodeBadParams, "an incident's ID has at least 8 of the characters 0-9 and a-f")
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	var found audit.Record
	for _, r := range slices.Concat(i.held, i.recent) {
		switch {
		case !strings.HasPrefix(r.ID, id) || r.ID == found.ID:
		case found.ID != "":
			return audit.Record{}, ipc.Errorf(ipc.CodeBadParams, "more than one incident's ID starts with %s: give more of it", id)
		default:
			found = r
		}
	}
	if found.ID == "" {
		return audit.Record{}, ipc.Errorf(ipc.CodeNotFound, "no incident %s since the daemon started", id)
	}
	return found, nil
}

func (d *Daemon) serveResume(_ context.Context, _ ipc.Peer, params json.RawMessage) (any, error) {
	r, frozen, err := d.incident(params)
	if err != nil {
		return nil, err
	}
	return d.act(r, frozen, d.responder.Resume), nil
}

func (d *Daemon) serveKill(_ context.Context, _ ipc.Peer, params json.RawMessage) (any, error) {
	r, processes, err := d.incident(params)
	if err != nil {
		return nil, err
	}
	same := func(p event.Process) bool { return sameProcess(p, r.Process) }
	if r.Kind == audit.KindDetection && !slices.ContainsFunc(processes, same) {
		processes = append([]event.Process{r.Process}, processes...)
	}
	return d.act(r, processes, d.responder.Kill), nil
}

// incident returns the one that params name, and what is frozen for it.
func (d *Daemon) incident(params json.RawMessage) (audit.Record, []event.Process, error) {
	var p IncidentParams
	if err := ipc.Params(params, &p); err != nil {
		return audit.Record{}, nil, err
	}
	r, err := d.incidents.find(p.Incident)
	if err != nil {
		return audit.Record{}, nil, err
	}
	all := d.responder.Frozen()
	ids := []string{r.ID}
	for _, f := range all {
		// A process that touches two decoys is two incidents, but it and the
		// ones that started it are frozen for the first.
		if f.Incident != "" && sameProcess(f.Process, r.Process) && d.incidents.touchedBy(f.Incident, r.Process) {
			ids = append(ids, f.Incident)
		}
	}
	var frozen []event.Process
	for _, f := range all {
		if slices.Contains(ids, f.Incident) || sameProcess(f.Process, r.Process) {
			frozen = append(frozen, f.Process)
		}
	}
	return r, frozen, nil
}

func sameProcess(a, b event.Process) bool { return a.PID == b.PID && a.PIDVersion == b.PIDVersion }

func (d *Daemon) act(r audit.Record, processes []event.Process, do func(event.Process) respond.Outcome) Acted {
	out := Acted{Incident: r.ID, Processes: []ActedProcess{}}
	for _, p := range processes {
		o := do(p)
		d.record(audit.NewRequested(r, o))
		a := ActedProcess{PID: p.PID, Executable: p.Executable, Status: o.Status, Reason: o.Reason}
		if o.Status == respond.StatusExited {
			_, err := d.o.Platform.Inspect(p.PID)
			a.PIDInUse = !errors.Is(err, detect.ErrNoProcess)
		}
		out.Processes = append(out.Processes, a)
	}
	return out
}
