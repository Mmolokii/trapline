//go:build darwin && cgo

package measure

import (
	"os"
	"testing"

	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/platform/darwin"
	"github.com/Mmolokii/trapline/internal/respond"
)

// TestFreezeWithRealProcessControl freezes real children for real. Only the
// event is faked. Without root pid_suspend is refused, so this uses SIGSTOP.
func TestFreezeWithRealProcessControl(t *testing.T) {
	g := newFreezeRig(t, 3)
	g.event = func(_ int, e *event.Event) bool {
		live, err := darwin.Control{}.Inspect(e.Process.PID)
		if err != nil {
			t.Error(err)
			return false
		}
		g.pids = append(g.pids, e.Process.PID)
		e.Process = live.Process
		return true
	}
	r, err := Freeze(t.Context(), g.start, darwin.Control{}, darwin.ProcessTable{}, g.cfg)
	if err != nil || r.Frozen != 3 || r.ReadFirst != 3 {
		t.Fatalf("r = %+v, %v", r, err)
	}
	if want := respond.MethodSignal; os.Geteuid() != 0 && r.Methods[want] != 3 {
		t.Errorf("methods = %v, want %s", r.Methods, want)
	}
	g.checkClean()
}
