package detect

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	"github.com/Mmolokii/trapline/internal/event"
)

// ErrNoProcess means the process has exited.
var ErrNoProcess = errors.New("no such process")

// ProcInfo is what the platform reports about a running process.
type ProcInfo struct {
	PID, PPID  int
	Name       string // the kernel's short command name
	Executable string // full path, when it could be read
	UID        uint32
	Start      time.Time
}

// ProcessLookup reads the live process table (sysctl KERN_PROC_PID on
// macOS). It returns ErrNoProcess for a process that has exited.
type ProcessLookup interface {
	Lookup(pid int) (ProcInfo, error)
}

// Ancestor is one process above the offender, looked up at detection time
// (BUILD_PROMPT §0.15).
type Ancestor struct {
	PID        int       `json:"pid"`
	PPID       int       `json:"ppid,omitempty"`
	Name       string    `json:"name,omitempty"`
	Executable string    `json:"executable,omitempty"`
	UID        uint32    `json:"uid"`
	Start      time.Time `json:"start,omitzero"`
	// Exited means the process had gone by the time Trapline looked.
	Exited bool `json:"exited,omitempty"`
	// Note says why a lookup is incomplete.
	Note string `json:"note,omitempty"`
}

// Incident is the record of a detection (DESIGN §4): what was touched, how,
// and by whom. The policy's decision and the response are added later.
type Incident struct {
	V    int       `json:"v"`
	ID   string    `json:"id"`
	Time time.Time `json:"time"`
	// Received is when Trapline read the event; zero if that isn't known.
	Received time.Time `json:"-"`
	Category string    `json:"category"`
	Decoy    string    `json:"decoy"`
	Severity string    `json:"severity"`
	// Bait is the path touched; Origin the planted bait it derives from,
	// when it's a copy.
	Bait        string        `json:"bait"`
	Origin      string        `json:"origin,omitempty"`
	Kind        string        `json:"kind"`
	Op          string        `json:"op"`
	DestPath    string        `json:"dest_path,omitempty"`
	Process     event.Process `json:"process"`
	Responsible *Ancestor     `json:"responsible,omitempty"`
	Ancestry    []Ancestor    `json:"ancestry"`
	// Target is the frozen process someone tried to wake, and Related the
	// incident it was frozen for. Bait is then its executable.
	Target  *event.Process `json:"target,omitempty"`
	Related string         `json:"related,omitempty"`
}

// DefaultMaxDepth bounds the parent walk.
const DefaultMaxDepth = 32

// Enricher builds incidents.
type Enricher struct {
	Lookup   ProcessLookup
	NewID    func() string // nil: 128 random bits in hex
	MaxDepth int           // zero: DefaultMaxDepth
}

// Enrich builds the incident for a hit.
func (en Enricher) Enrich(h Hit) Incident {
	p := h.Event.Process
	inc := Incident{
		V: 1, ID: en.newID(), Time: h.Event.Time, Received: h.Event.Received,
		Category: h.Bait.Category, Decoy: h.Bait.Decoy, Severity: h.Bait.Severity,
		Bait: h.Bait.Path, Origin: h.Bait.Origin,
		Kind: h.Kind.String(), Op: h.Event.Op.String(), DestPath: h.Event.DestPath,
		Process: p, Ancestry: en.Ancestry(p),
		Target: h.Event.Target, Related: h.Related,
	}
	if rp := p.ResponsiblePID; rp > 0 && rp != p.PID && en.Lookup != nil {
		a := en.ancestor(rp)
		inc.Responsible = &a
	}
	return inc
}

func (en Enricher) newID() string {
	if en.NewID != nil {
		return en.NewID()
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b) // crypto/rand.Read never fails on supported platforms
	return hex.EncodeToString(b)
}

func (en Enricher) ancestor(pid int) Ancestor {
	info, err := en.Lookup.Lookup(pid)
	switch {
	case errors.Is(err, ErrNoProcess):
		return Ancestor{PID: pid, Exited: true}
	case err != nil:
		return Ancestor{PID: pid, Note: err.Error()}
	}
	return Ancestor{PID: info.PID, PPID: info.PPID, Name: info.Name, Executable: info.Executable, UID: info.UID, Start: info.Start}
}

// Ancestry walks p's parents up to launchd (PID 1). It stops at a parent
// that exited, and at a PID whose process started after its supposed child:
// the parent exited and its PID was reused, so that process is unrelated
// and must not be blamed.
func (en Enricher) Ancestry(p event.Process) []Ancestor {
	if en.Lookup == nil {
		return []Ancestor{}
	}
	maxDepth := en.MaxDepth
	if maxDepth <= 0 {
		maxDepth = DefaultMaxDepth
	}
	var childStart time.Time
	if self, err := en.Lookup.Lookup(p.PID); err == nil {
		childStart = self.Start
	}
	out := []Ancestor{}
	seen := map[int]bool{p.PID: true}
	for pid := p.PPID; pid > 0 && len(out) < maxDepth && !seen[pid]; {
		seen[pid] = true
		a := en.ancestor(pid)
		if !a.Exited && a.Note == "" && !childStart.IsZero() && a.Start.After(childStart) {
			a = Ancestor{PID: pid, Exited: true, Note: "the parent exited and its PID now belongs to a newer process"}
		}
		out = append(out, a)
		// An exited or unreadable process is recorded with PPID 0, and
		// launchd's parent is 0, so the walk ends at either.
		childStart, pid = a.Start, a.PPID
	}
	return out
}
