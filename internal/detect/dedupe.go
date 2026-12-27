package detect

import (
	"sync"
	"time"
)

// Deduper turns bursts of hits into incidents: one per (process, bait)
// within a window. A stealer reading a wallet makes dozens of opens in a few
// milliseconds; the user should see one incident, and the responder should
// act once. Copies count as their planted bait, so reading a bait and then
// its copy is one incident.
//
// Time comes from the events, not the clock: eslogger delivers in batches,
// and replayed fixtures must dedupe the same way every time.
type Deduper struct {
	mu        sync.Mutex
	window    time.Duration
	started   map[dedupeKey]time.Time
	lastPrune time.Time
}

type dedupeKey struct {
	pid    int
	pidver uint32
	bait   string
	// The process woken, for KindUnfreeze.
	target    int
	targetVer uint32
}

// NewDeduper returns a Deduper with the given window.
func NewDeduper(window time.Duration) *Deduper {
	return &Deduper{window: window, started: map[dedupeKey]time.Time{}}
}

// First reports whether h starts a new incident. The window starts at the
// incident's first hit; a hit timestamped earlier than that (batched
// delivery) belongs to the same burst.
func (d *Deduper) First(h Hit) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	t := h.Event.Time
	k := dedupeKey{pid: h.Event.Process.PID, pidver: h.Event.Process.PIDVersion, bait: h.Bait.Root()}
	if tp := h.Event.Target; tp != nil {
		k.target, k.targetVer = tp.PID, tp.PIDVersion
	}
	d.prune(t)
	if start, ok := d.started[k]; ok && t.Sub(start) < d.window {
		return false
	}
	d.started[k] = t
	return true
}

// prune drops incidents whose window ended, at most once per window, so the
// map stays as small as the recent activity.
func (d *Deduper) prune(now time.Time) {
	if now.Sub(d.lastPrune) < d.window {
		return
	}
	d.lastPrune = now
	for k, start := range d.started {
		if now.Sub(start) >= d.window {
			delete(d.started, k)
		}
	}
}

// Len is how many incidents are remembered.
func (d *Deduper) Len() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.started)
}
