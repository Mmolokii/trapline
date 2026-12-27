package detect

import (
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/event"
)

// An attempt to wake a frozen process is deduplicated per target, and its
// incident names the target.
func TestUnfreezeHit(t *testing.T) {
	wake := func(target event.Process) Hit {
		return Hit{
			Bait: Bait{Path: "/private/tmp/evil", Category: "tamper"}, Kind: KindUnfreeze, Related: "i1",
			Event: event.Event{Time: t0, Op: event.OpSignal, Signal: 19, Process: event.Process{PID: 5, PIDVersion: 1}, Target: &target},
		}
	}
	a, b, reused := event.Process{PID: 42, PIDVersion: 1}, event.Process{PID: 43, PIDVersion: 1}, event.Process{PID: 42, PIDVersion: 2}
	d := NewDeduper(time.Minute)
	for i, c := range []struct {
		target event.Process
		first  bool
	}{{a, true}, {a, false}, {b, true}, {reused, true}, {b, false}} {
		if got := d.First(wake(c.target)); got != c.first {
			t.Errorf("hit %d: First = %v", i, got)
		}
	}
	inc := Enricher{}.Enrich(wake(a))
	if inc.Kind != "unfreeze" || inc.Target == nil || *inc.Target != a || inc.Related != "i1" {
		t.Errorf("incident %+v", inc)
	}
}
