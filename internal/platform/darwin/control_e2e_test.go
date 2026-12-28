//go:build e2e && darwin && cgo

// Live test of the responder as root (#26): pid_suspend, pid_resume and
// SIGKILL on a real process. Run it with `make e2e-respond`; it needs sudo
// but not Full Disk Access, and only touches a process it starts itself.

package darwin

import (
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/policy"
	"github.com/Mmolokii/trapline/internal/respond"
)

// ticker is a process that appends a byte to a file every 10 ms, so whether
// it's running can be seen from outside.
func ticker(t *testing.T) (event.Process, func() int64) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "ticks")
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", `while :; do printf . >>"$0"; /bin/sleep 0.01; done`, out)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Kill(cmd.Process.Pid, unix.SIGKILL); _ = cmd.Wait() })
	size := func() int64 {
		fi, err := os.Stat(out)
		if err != nil {
			return 0
		}
		return fi.Size()
	}
	waitUntil(t, "the ticker to start", func() bool { return size() > 3 })
	l, err := Control{}.Inspect(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	return l.Process, size
}

func waitUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func ps(t *testing.T, pid int) string {
	t.Helper()
	out, _ := exec.CommandContext(t.Context(), "/bin/ps", "-o", "pid=,stat=,comm=", "-p", strconv.Itoa(pid)).Output()
	return strings.TrimSpace(string(out))
}

func TestE2EFreezeResumeKill(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("needs root: use `make e2e-respond`")
	}
	c := Control{}
	r := respond.New(c, policy.NewSelf(policy.Identity{}), slog.New(slog.DiscardHandler))
	p, size := ticker(t)
	// A frozen process may still finish the write it was in the middle of
	// (TestE2EFreezeMidWrite), so one byte doesn't count as running. In
	// 300 ms a running ticker writes many.
	running := func() bool { a := size(); time.Sleep(300 * time.Millisecond); return size() > a+1 }
	suspended := func() bool {
		l, err := c.Inspect(p.PID)
		return err == nil && l.Suspended
	}
	step := func(what string, o respond.Outcome, wantMethod respond.Method, wantRunning bool) {
		t.Helper()
		if o.Status != respond.StatusDone || o.Method != wantMethod {
			t.Fatalf("%s: %+v", what, o)
		}
		run, sus := running(), suspended()
		t.Logf("%-24s %s by %q; running %v, suspended %v; ps: %s", what, o.Status, o.Method, run, sus, ps(t, p.PID))
		if run != wantRunning || sus == wantRunning {
			t.Fatalf("%s: running %v, suspended %v", what, run, sus)
		}
	}

	step("freeze", r.Freeze(p), respond.MethodSuspend, false)

	// A sibling's SIGCONT doesn't undo it (ADR 0003, threat model T3).
	if err := unix.Kill(p.PID, unix.SIGCONT); err != nil {
		t.Fatal(err)
	}
	if run, sus := running(), suspended(); run || !sus {
		t.Fatalf("after SIGCONT: running %v, suspended %v", run, sus)
	}
	t.Log("SIGCONT                  no effect")

	if o := r.Freeze(p); o.Status != respond.StatusAlready {
		t.Fatalf("freeze twice: %+v", o)
	}
	t.Logf("second pid_suspend       %v", c.Suspend(p.PID))
	step("resume", r.Resume(p), respond.MethodSuspend, true)
	step("freeze again", r.Freeze(p), respond.MethodSuspend, false)

	start := time.Now()
	if o := r.Kill(p); o.Status != respond.StatusDone {
		t.Fatalf("kill: %+v", o)
	}
	t.Logf("kill (while frozen)      done in %v; ps: %q", time.Since(start).Round(time.Millisecond), ps(t, p.PID))
	if running() {
		t.Fatal("still running after the kill")
	}
}

// TestE2EFreezeLateWrites counts what a process still writes after it was
// frozen. Suspending a process doesn't undo a system call it is already in,
// so one write may land late. A second one would mean its code still ran.
func TestE2EFreezeLateWrites(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("needs root: use `make e2e-respond`")
	}
	const cycles = 100
	r := respond.New(Control{}, policy.NewSelf(policy.Identity{}), slog.New(slog.DiscardHandler))
	p, size := ticker(t)
	late := map[int64]int{} // bytes written after the freeze: how often
	for i := range cycles {
		if o := r.Freeze(p); o.Status != respond.StatusDone || o.Method != respond.MethodSuspend {
			t.Fatalf("cycle %d: freeze: %+v", i, o)
		}
		frozen := size()
		time.Sleep(100 * time.Millisecond)
		late[size()-frozen]++
		if o := r.Resume(p); o.Status != respond.StatusDone {
			t.Fatalf("cycle %d: resume: %+v", i, o)
		}
		waitUntil(t, "the ticker to go on", func() bool { return size() > frozen+3 })
	}
	t.Logf("bytes written after the freeze (count of %d freezes): %v", cycles, late)
	for n, times := range late {
		if n > 1 {
			t.Errorf("%d bytes written after the freeze, in %d of %d freezes: want at most the one in progress", n, times, cycles)
		}
	}
}

// TestE2EFreezeMidWrite freezes a process that is nearly always in the middle
// of a large write. That write may still finish, but no other may start.
func TestE2EFreezeMidWrite(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("needs root: use `make e2e-respond`")
	}
	const (
		freezes = 20
		block   = 32 << 20
	)
	c := Control{}
	r := respond.New(c, policy.NewSelf(policy.Identity{}), slog.New(slog.DiscardHandler))
	out := filepath.Join(t.TempDir(), "blocks")
	size := func() int64 {
		fi, err := os.Stat(out)
		if err != nil {
			return 0
		}
		return fi.Size()
	}
	late := map[int64]int{} // blocks written after the freeze: how often
	for i := range freezes {
		cmd := exec.CommandContext(t.Context(), "/bin/dd", "if=/dev/zero", "of="+out, "bs=32m", "count=60")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if cmd.ProcessState == nil { // not waited for, so the PID is still its own
				_ = unix.Kill(cmd.Process.Pid, unix.SIGKILL)
				_ = c.Unsuspend(cmd.Process.Pid)
				_ = cmd.Wait()
			}
		})
		waitUntil(t, "dd to write", func() bool { return size() >= block })
		l, err := c.Inspect(cmd.Process.Pid)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Duration(i) * time.Millisecond) // a different moment each time
		if o := r.Freeze(l.Process); o.Status != respond.StatusDone || o.Method != respond.MethodSuspend {
			t.Fatalf("freeze %d: %+v", i, o)
		}
		frozen := size()
		time.Sleep(500 * time.Millisecond)
		n := (size() - frozen + block - 1) / block
		late[n]++
		if n > 1 {
			t.Errorf("freeze %d: %d blocks written after it, want at most the one in progress", i, n)
		}
		if o := r.Kill(l.Process); o.Status != respond.StatusDone {
			t.Fatalf("kill %d: %+v", i, o)
		}
		_ = cmd.Wait()
		if err := os.Remove(out); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("blocks written after the freeze (count of %d freezes): %v", freezes, late)
}

// TestE2EKillSignalAlone records whether SIGKILL ends a pid_suspended
// process by itself, which decides if Kill's pid_resume is needed.
func TestE2EKillSignalAlone(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("needs root: use `make e2e-respond`")
	}
	c := Control{}
	p, _ := ticker(t)
	if err := c.Suspend(p.PID); err != nil {
		t.Fatal(err)
	}
	if err := c.Signal(p.PID, p.PIDVersion, respond.SignalKill); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	_, err := c.Inspect(p.PID)
	t.Logf("1 s after SIGKILL to a suspended process: %v; ps: %q", err, ps(t, p.PID))
	_ = c.Unsuspend(p.PID)
	waitUntil(t, "the killed process to go", func() bool { _, err := c.Inspect(p.PID); return err != nil })
}
