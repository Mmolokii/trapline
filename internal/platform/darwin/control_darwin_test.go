//go:build darwin && cgo

package darwin

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/policy"
	"github.com/Mmolokii/trapline/internal/respond"
)

var _ respond.Platform = Control{}

func TestInspect(t *testing.T) {
	p := startSleep(t)
	l, err := Control{}.Inspect(p.PID)
	if err != nil {
		t.Fatal(err)
	}
	q := l.Process
	if q.PIDVersion != p.PIDVersion || q.PPID != os.Getpid() || q.UID != uint32(os.Getuid()) || q.Executable != "/bin/sleep" {
		t.Errorf("process %+v", q)
	}
	if q.SigningID != "com.apple.sleep" || q.TeamID != "" || !q.PlatformBinary || !q.SignatureValid || len(q.CDHash) != 40 {
		t.Errorf("identity %+v", q)
	}
	if l.Suspended || time.Since(l.Start) > time.Minute {
		t.Errorf("live %+v", l)
	}
	// codesign reads the same cdhash from the running process.
	out, err := exec.CommandContext(t.Context(), "/usr/bin/codesign", "-dvvv", "+"+strconv.Itoa(p.PID)).CombinedOutput()
	if err != nil || !strings.Contains(string(out), q.CDHash) {
		t.Errorf("cdhash %s isn't codesign's: %v\n%s", q.CDHash, err, out)
	}
	// The ancestry's start times must compare equal to Inspect's, or the
	// responder would take every parent for a reused PID.
	info, err := ProcessTable{}.Lookup(p.PID)
	if err != nil || !info.Start.Equal(l.Start) {
		t.Errorf("start %v, the process table says %v (%v)", l.Start, info.Start, err)
	}
}

func TestInspectThisAdHocBinary(t *testing.T) {
	l, err := Control{}.Inspect(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if p := l.Process; p.PlatformBinary || p.TeamID != "" || p.SigningID == "" || !p.SignatureValid {
		t.Errorf("identity %+v", p)
	}
}

// TestInspectHardened: the flag that decides who may pass for Trapline.
// Apple's programs are hardened, a test binary isn't.
func TestInspectHardened(t *testing.T) {
	c := exec.CommandContext(t.Context(), "/bin/sleep", "60")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	for pid, want := range map[int]bool{c.Process.Pid: true, os.Getpid(): false} {
		if l, err := (Control{}).Inspect(pid); err != nil || l.Process.Hardened != want {
			t.Errorf("%+v, %v; want hardened %v", l.Process, err, want)
		}
	}
}

func TestInspectExitedProcess(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "/usr/bin/true")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// Not waited for yet, so it becomes a zombie: that counts as exited.
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, err := Control{}.Inspect(cmd.Process.Pid)
		if errors.Is(err, detect.ErrNoProcess) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("zombie: %v", err)
		}
		time.Sleep(time.Millisecond)
	}
	_ = cmd.Wait()
	if _, err := (Control{}).Inspect(cmd.Process.Pid); !errors.Is(err, detect.ErrNoProcess) {
		t.Errorf("reaped: %v", err)
	}
}

// TestInspectExitingProcess: between the start of its exit and being a
// zombie, the kernel no longer describes a process. That is gone too, not an
// error.
func TestInspectExitingProcess(t *testing.T) {
	for range 100 {
		cmd := exec.CommandContext(t.Context(), "/usr/bin/true")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		var err error
		for deadline := time.Now().Add(5 * time.Second); err == nil && time.Now().Before(deadline); {
			_, err = Control{}.Inspect(cmd.Process.Pid)
		}
		_ = cmd.Wait()
		if !errors.Is(err, detect.ErrNoProcess) {
			t.Fatalf("a process that exits: %v", err)
		}
	}
}

func TestSignalNeedsTheRightPIDVersion(t *testing.T) {
	p := startSleep(t)
	c := Control{}
	for _, s := range []respond.Signal{respond.SignalStop, respond.SignalKill} {
		if err := c.Signal(p.PID, p.PIDVersion+1, s); !errors.Is(err, detect.ErrNoProcess) {
			t.Errorf("signal %d to another pidversion: %v", s, err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if l, err := c.Inspect(p.PID); err != nil || l.Suspended {
		t.Errorf("the process was hit: %+v, %v", l, err)
	}
	if err := c.Signal(p.PID, p.PIDVersion, 0); !errors.Is(err, unix.EINVAL) {
		t.Errorf("unknown signal: %v", err)
	}
	if err := c.Signal(-p.PID, p.PIDVersion, respond.SignalStop); !errors.Is(err, unix.EINVAL) {
		t.Errorf("process group: %v", err)
	}
}

// TestExecChangesThePIDVersion: a process that replaces itself with another
// program keeps its PID but isn't the process the event was about.
func TestExecChangesThePIDVersion(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", "read x; exec /bin/sleep 60")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	before, err := PIDVersion(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(in, "\n")
	deadline := time.Now().Add(5 * time.Second)
	for {
		l, err := Control{}.Inspect(cmd.Process.Pid)
		if err == nil && l.Process.SigningID == "com.apple.sleep" {
			if l.Process.PIDVersion == before {
				t.Error("exec kept the pidversion")
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no exec: %+v, %v", l, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestResponderOnARealProcess runs the responder on a real process. Without
// root pid_suspend is refused, so it falls back to SIGSTOP; as root it's
// pid_suspend. The e2e test covers the latter in detail.
func TestResponderOnARealProcess(t *testing.T) {
	p := startSleep(t)
	var log bytes.Buffer
	r := respond.New(Control{}, policy.NewSelf(policy.Identity{}), slog.New(slog.NewTextHandler(&log, nil)))
	want := respond.MethodSignal
	if os.Geteuid() == 0 {
		want = respond.MethodSuspend
	}
	if o := r.Freeze(p); o.Status != respond.StatusDone || o.Method != want {
		t.Fatalf("freeze: %+v", o)
	}
	if o := r.Resume(p); o.Status != respond.StatusDone || o.Method != want {
		t.Fatalf("resume: %+v", o)
	}
	r.Freeze(p)
	if o := r.Kill(p); o.Status != respond.StatusDone {
		t.Fatalf("kill: %+v", o)
	}
	if o := r.Kill(p); o.Status != respond.StatusExited {
		t.Fatalf("kill again: %+v", o)
	}
	if o := r.Freeze(event.Process{PID: os.Getpid()}); o.Status != respond.StatusProtected {
		t.Fatalf("itself: %+v", o)
	}
}
