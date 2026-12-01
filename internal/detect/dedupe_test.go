package detect

import (
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/event"
)

func hitAt(pid int, pidver uint32, bait Bait, at time.Duration) Hit {
	e := ev(event.OpOpen, bait.Path, func(e *event.Event) {
		e.Time = t0.Add(at)
		e.Process.PID, e.Process.PIDVersion = pid, pidver
	})
	return Hit{Bait: bait, Kind: KindRead, Event: e}
}

func TestDedupeOneIncidentPerProcessAndBaitPerWindow(t *testing.T) {
	d := NewDeduper(2 * time.Second)
	b := testBaits()
	steps := []struct {
		h    Hit
		want bool
		why  string
	}{
		{hitAt(1, 1, b[0], 0), true, "first touch"},
		{hitAt(1, 1, b[0], 500*time.Millisecond), false, "same process, same bait, inside the window"},
		{hitAt(1, 1, b[1], 600*time.Millisecond), true, "same process, another bait"},
		{hitAt(2, 1, b[0], 700*time.Millisecond), true, "another process"},
		{hitAt(1, 2, b[0], 800*time.Millisecond), true, "same PID, new pidversion: a different process"},
		{hitAt(1, 1, b[0], 1900*time.Millisecond), false, "still inside the window, which starts at the first touch"},
		{hitAt(1, 1, b[0], 2100*time.Millisecond), true, "after the window: a new incident"},
	}
	for _, s := range steps {
		if got := d.First(s.h); got != s.want {
			t.Errorf("%s: got %v", s.why, got)
		}
	}
}

func TestDedupeTreatsDerivativesAsTheirOrigin(t *testing.T) {
	d := NewDeduper(time.Second)
	b := testBaits()[0]
	copyOf := Bait{Path: "/private/tmp/c", Origin: b.Path, Decoy: b.Decoy}
	if !d.First(hitAt(1, 1, b, 0)) {
		t.Fatal("first")
	}
	if d.First(hitAt(1, 1, copyOf, 100*time.Millisecond)) {
		t.Error("reading a copy right after the bait is the same incident")
	}
}

func TestDedupeForgetsOldEntries(t *testing.T) {
	d := NewDeduper(time.Second)
	b := testBaits()[0]
	for i := range 100 {
		d.First(hitAt(i, 1, b, time.Duration(i)*time.Second))
	}
	if n := d.Len(); n > 2 {
		t.Errorf("%d entries kept for a 1 s window; old ones must be pruned", n)
	}
}

func TestDedupeOutOfOrderEventIsNotAnotherIncident(t *testing.T) {
	d := NewDeduper(time.Second)
	b := testBaits()[0]
	d.First(hitAt(1, 1, b, 5*time.Second))
	// eslogger delivers in batches; an earlier timestamp arriving later is
	// part of the same burst, not a new incident.
	if d.First(hitAt(1, 1, b, 4*time.Second)) {
		t.Error("an earlier event in the same burst opened a new incident")
	}
}
