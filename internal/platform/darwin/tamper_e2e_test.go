//go:build e2e && darwin && cgo

// Live test of unfreeze detection (#28): another process tries to wake a
// frozen one, and the real eslogger reports it. Run it with
// `make e2e-tamper`; it needs sudo and, on a real Mac, Full Disk Access. It
// only touches processes it starts itself.

package darwin

import (
	"log/slog"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/policy"
	"github.com/Mmolokii/trapline/internal/respond"
	"github.com/Mmolokii/trapline/internal/source"
	"github.com/Mmolokii/trapline/internal/source/eslogger"
)

const (
	wakeHow = "TRAPLINE_E2E_WAKE_HOW"
	wakePID = "TRAPLINE_E2E_WAKE_PID"
)

// TestWakeHelper is the attacker: it wakes a process, then stays around.
func TestWakeHelper(t *testing.T) {
	pid, err := strconv.Atoi(os.Getenv(wakePID))
	if err != nil {
		t.Skip("only runs as a child of TestE2ETamper")
	}
	if os.Getenv(wakeHow) == "SIGCONT" {
		err = unix.Kill(pid, unix.SIGCONT)
	} else {
		err = Control{}.Unsuspend(pid)
	}
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Second)
}

func TestE2ETamper(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("needs root: use `make e2e-tamper`")
	}
	src, err := eslogger.Start(t.Context(), eslogger.Config{Keep: eslogger.NewPrefilter(true).Keep})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = src.Close() })
	waitUntil(t, "eslogger (on a real Mac it needs Full Disk Access)", func() bool { return src.Health().State == source.StateHealthy })

	c := Control{}
	r := respond.New(c, policy.NewSelf(policy.Identity{}), slog.New(slog.DiscardHandler))
	victim, size := ticker(t)
	running := func() bool { a := size(); time.Sleep(300 * time.Millisecond); return size() > a }
	first := detect.Incident{ID: "first", Process: victim, Severity: "freeze"}
	freeze := func(event.Process) policy.Decision { return policy.Decision{Action: policy.ActionFreeze} }
	if out := r.Respond(first, config.FreezeProcess, freeze); out[0].Status != respond.StatusDone {
		t.Fatalf("freeze: %+v", out)
	}

	for _, tc := range []struct {
		how   string
		works bool
	}{
		{"SIGCONT", false},   // no effect on pid_suspend
		{"pid_resume", true}, // works, for root
	} {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestWakeHelper$")
		cmd.Env = append(os.Environ(), wakeHow+"="+tc.how, wakePID+"="+strconv.Itoa(victim.PID))
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = unix.Kill(cmd.Process.Pid, unix.SIGKILL)
			_ = c.Unsuspend(cmd.Process.Pid) // it is frozen by then
			_ = cmd.Wait()
		})

		hit, o := awaitTamper(t, src, r)
		statusOK := o.Status == respond.StatusAlready || tc.works && o.Status == respond.StatusDone
		if hit.Event.Process.PID != cmd.Process.Pid || hit.Related != "first" || !statusOK {
			t.Fatalf("%s: hit %+v, outcome %+v", tc.how, hit, o)
		}
		// StatusAlready after pid_resume means the event came before its
		// effect; the second look then freezes the process.
		time.Sleep(100 * time.Millisecond)
		if running() {
			t.Fatalf("%s: the process runs", tc.how)
		}
		inc := detect.Enricher{Lookup: ProcessTable{}}.Enrich(hit)
		d := policy.Decide(policy.Subject{Process: inc.Process, Severity: policy.Severity(inc.Severity)}, config.ModeLearning, policy.Allowlist{})
		out := r.Respond(inc, config.FreezeProcess, func(event.Process) policy.Decision { return d })
		if len(out) != 1 || out[0].Status != respond.StatusDone {
			t.Fatalf("%s: the sender wasn't frozen: %+v %+v", tc.how, d, out)
		}
		t.Logf("%-10s by PID %d (%s): incident %s/%s, related to %q; frozen process: %s %.1f ms after; sender: %s, %s",
			tc.how, inc.Process.PID, inc.Process.SigningID, inc.Category, inc.Kind, inc.Related,
			o.Status, float64(o.At.Sub(inc.Time).Microseconds())/1000, d.Action, out[0].Status)
	}

	// Trapline's own pid_resume isn't tampering. It goes around the responder
	// here, so that the process is still one it watches.
	if err := c.Unsuspend(victim.PID); err != nil {
		t.Fatal(err)
	}
	for timeout := time.After(10 * time.Second); ; {
		select {
		case e, ok := <-src.Events():
			if !ok {
				t.Fatalf("source stopped: %+v", src.Health())
			}
			if h, _, ok := r.Tampered(e); ok {
				t.Fatalf("counted: %+v", h)
			}
			if e.Op != event.OpSuspendResume || e.Suspend != event.SuspendResume || e.Process.PID != os.Getpid() || e.Target.PID != victim.PID {
				continue
			}
			t.Log("pid_resume by Trapline itself: seen, no incident")
			return
		case <-timeout:
			t.Fatal("no event for Trapline's own pid_resume")
		}
	}
}

func awaitTamper(t *testing.T, src source.Source, r *respond.Responder) (detect.Hit, respond.Outcome) {
	t.Helper()
	timeout := time.After(10 * time.Second)
	for {
		select {
		case e, ok := <-src.Events():
			if !ok {
				t.Fatalf("source stopped: %+v", src.Health())
			}
			if h, o, ok := r.Tampered(e); ok {
				return h, o
			}
		case <-timeout:
			t.Fatalf("no tamper event; health %+v", src.Health())
		}
	}
}
