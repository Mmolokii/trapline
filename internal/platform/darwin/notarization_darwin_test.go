//go:build darwin && cgo

package darwin

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/policy"
)

// offline never looks a ticket up, so these tests don't depend on a network.
func offline() Notarization {
	return Notarization{check: checkCode, fetch: func(context.Context, string) error { return nil }}
}

func startSleep(t *testing.T) event.Process {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "/bin/sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	v, err := PIDVersion(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	return event.Process{PID: cmd.Process.Pid, PIDVersion: v, Executable: "/bin/sleep"}
}

// TestThisTestBinaryIsNotNotarized: go builds are ad-hoc signed.
func TestThisTestBinaryIsNotNotarized(t *testing.T) {
	v, err := PIDVersion(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	got, err := offline().CheckNotarization(t.Context(), event.Process{PID: os.Getpid(), PIDVersion: v})
	if err != nil || got != policy.NotNotarized {
		t.Errorf("got %v, %v", got, err)
	}
}

func TestExitedOrReusedPIDIsUnknown(t *testing.T) {
	p := startSleep(t)
	if _, err := offline().CheckNotarization(t.Context(), p); err != nil {
		t.Fatalf("running process: %v", err)
	}
	reused := p
	reused.PIDVersion++
	if got, err := offline().CheckNotarization(t.Context(), reused); !errors.Is(err, errExited) || got != policy.NotarizationUnknown {
		t.Errorf("another pidversion (a reused PID): %v, %v", got, err)
	}
	if err := unix.Kill(p.PID, unix.SIGKILL); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		got, err := offline().CheckNotarization(t.Context(), p)
		if err != nil && got == policy.NotarizationUnknown {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("killed process: %v, %v", got, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestFileSwappedWhileRunning: whatever is at the path now doesn't vouch for
// the process that was started from it.
func TestFileSwappedWhileRunning(t *testing.T) {
	if os.Getenv("TRAPLINE_TEST_SLEEP") != "" {
		fmt.Println("running") // the child, below
		time.Sleep(time.Minute)
		return
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(path string) error{
		"deleted": os.Remove,
		"replaced by Apple's sleep": func(path string) error {
			return errors.Join(os.Remove(path), exec.CommandContext(t.Context(), "/bin/cp", "/bin/sleep", path).Run())
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "program")
			if err := exec.CommandContext(t.Context(), "/bin/cp", self, path).Run(); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), path, "-test.run=^TestFileSwappedWhileRunning$") //nolint:gosec // our own test binary
			cmd.Env = append(os.Environ(), "TRAPLINE_TEST_SLEEP=1")
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
			// Wait until it runs. macOS checks a new program's file at launch, and
			// its syspolicyd crashes if the file goes away meanwhile (#131).
			// Programs that start just then can hang.
			if line, err := bufio.NewReader(out).ReadString('\n'); line != "running\n" {
				t.Fatalf("the child didn't start: %q, %v", line, err)
			}
			v, err := PIDVersion(cmd.Process.Pid)
			if err != nil {
				t.Fatal(err)
			}
			p := event.Process{PID: cmd.Process.Pid, PIDVersion: v, Executable: path}
			if got, err := offline().CheckNotarization(t.Context(), p); err != nil || got != policy.NotNotarized {
				t.Fatalf("before: %v, %v", got, err)
			}
			if err := change(path); err != nil {
				t.Fatal(err)
			}
			got, err := offline().CheckNotarization(t.Context(), p)
			if got == policy.Notarized {
				t.Error("the file at the path answered for the process")
			}
			t.Logf("after: %v, %v", got, err)
		})
	}
}

func TestPIDVersionOfNoProcess(t *testing.T) {
	if v, err := PIDVersion(1 << 30); err == nil {
		t.Errorf("got %d", v)
	}
}

func TestLookupCutOffIsAnError(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if err := runToEnd(ctx, exec.CommandContext(ctx, "/bin/sleep", "60")); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("cut off: err = %v", err)
	}
	if err := fetchTicket(ctx, "/bin/sleep"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("already late: err = %v", err)
	}
	if err := runToEnd(t.Context(), exec.CommandContext(t.Context(), "/usr/bin/false")); err != nil {
		t.Errorf("a verdict of no: err = %v", err)
	}
	if err := runToEnd(t.Context(), exec.CommandContext(t.Context(), "/nonexistent")); err == nil {
		t.Error("a missing program isn't an error")
	}
}

// TestCheckRunningApps checks every process of this user, offline, and logs
// how many macOS vouches for and how long it took (docs/performance.md).
// Any program may be running, so it only requires that something could be
// checked and that some answer was reached for it.
func TestCheckRunningApps(t *testing.T) {
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.uid", os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	var took []time.Duration
	counts := map[policy.Notarization]int{}
	for _, k := range procs {
		pid := int(k.Proc.P_pid)
		v, err := PIDVersion(pid)
		if err != nil {
			continue
		}
		start := time.Now()
		got, err := offline().CheckNotarization(t.Context(), event.Process{PID: pid, PIDVersion: v})
		if err != nil {
			t.Logf("process %d: %v", pid, err)
			continue
		}
		took = append(took, time.Since(start))
		counts[got]++
	}
	if len(took) == 0 {
		t.Fatal("no process could be checked")
	}
	slices.Sort(took)
	t.Logf("%d processes: %d vouched for, %d not; p50 %v, p95 %v, max %v", len(took), counts[policy.Notarized], counts[policy.NotNotarized],
		took[len(took)/2], took[len(took)*95/100], took[len(took)-1])
}
