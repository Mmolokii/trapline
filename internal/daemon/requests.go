package daemon

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/Mmolokii/trapline/internal/audit"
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
}

var incidentID = regexp.MustCompile(`^[0-9a-f]{8,32}$`)

// maxIncidents is how many incidents a user can still refer to. Those with a
// frozen process are kept beyond that.
const maxIncidents = 1000

// incidents are the ones since the start, and the older ones that a process
// is still frozen for.
type incidents struct {
	mu    sync.Mutex
	known []audit.Record // oldest first
}

// add remembers r, which is a detection or, for an older incident, a freeze.
func (i *incidents) add(r audit.Record, frozen func() []respond.Frozen) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.known = append(i.known, r)
	if len(i.known) <= maxIncidents {
		return
	}
	keep := frozen()
	if n := slices.IndexFunc(i.known, func(k audit.Record) bool {
		return !slices.ContainsFunc(keep, func(f respond.Frozen) bool { return f.Incident == k.ID })
	}); n >= 0 {
		i.known = slices.Delete(i.known, n, n+1)
	}
}

// find returns the incident whose ID starts with id.
func (i *incidents) find(id string) (audit.Record, error) {
	if !incidentID.MatchString(id) {
		return audit.Record{}, ipc.Errorf(ipc.CodeBadParams, "an incident's ID has at least 8 of the characters 0-9 and a-f")
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	var found audit.Record
	for _, r := range i.known {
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
		if f.Incident != "" && sameProcess(f.Process, r.Process) {
			ids = append(ids, f.Incident)
		}
	}
	var frozen []event.Process
	for _, f := range all {
		if slices.Contains(ids, f.Incident) {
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
		out.Processes = append(out.Processes, ActedProcess{PID: p.PID, Executable: p.Executable, Status: o.Status, Reason: o.Reason})
	}
	return out
}
