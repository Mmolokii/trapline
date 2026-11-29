//go:build unix

package eslogger

import (
	"context"
	"errors"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/source"
)

// reaped reports whether pid no longer exists at all. A zombie (exited but
// not waited for) still answers kill(pid, 0), so this also proves no zombie
// was left behind.
func reaped(pid int) bool {
	return errors.Is(syscall.Kill(pid, 0), syscall.ESRCH)
}

func TestRunsInItsOwnProcessGroup(t *testing.T) {
	f := newFake(t, []string{"idle"}, nil)
	s, err := Start(context.Background(), f.config())
	must(t, err)
	defer s.Close()
	eventually(t, "pgid recorded", func() bool { return f.read("pgid") != "" })
	pgid, err := strconv.Atoi(f.read("pgid"))
	must(t, err)
	if pgid == syscall.Getpgrp() {
		t.Fatalf("eslogger shares our process group %d; it would hide our own events (ADR 0010)", pgid)
	}
	if pgid != f.pid() {
		t.Errorf("pgid %d isn't the child's own PID %d", pgid, f.pid())
	}
}

func TestCloseSendsSIGTERMAndReaps(t *testing.T) {
	f := newFake(t, []string{"stream"}, nil)
	s, err := Start(context.Background(), f.config())
	must(t, err)
	eventually(t, "child started", func() bool { return f.pid() != 0 })
	pid := f.pid()

	start := time.Now()
	must(t, s.Close())
	if took := time.Since(start); took > 250*time.Millisecond {
		t.Errorf("Close took %v; SIGTERM should be enough", took)
	}
	if !reaped(pid) {
		t.Fatalf("child %d still exists after Close (zombie or running)", pid)
	}
	if st := s.Health().State; st != source.StateStopped {
		t.Errorf("state = %v", st)
	}
	if !strings.Contains(f.logs.String(), `"how":"SIGTERM"`) {
		t.Errorf("stop not logged as SIGTERM: %s", f.logs.String())
	}
	if _, ok := <-s.Events(); ok {
		// Draining is allowed; the channel must close eventually.
		for range s.Events() {
		}
	}
}

func TestStubbornChildGetsSIGKILL(t *testing.T) {
	f := newFake(t, []string{"stubborn"}, nil)
	s, err := Start(context.Background(), f.config())
	must(t, err)
	eventually(t, "child started", func() bool { return f.pid() != 0 })
	pid := f.pid()
	time.Sleep(50 * time.Millisecond) // let it install the SIGTERM trap

	// Drain events so the reader isn't blocked on a full channel.
	go func() {
		for range s.Events() {
		}
	}()
	start := time.Now()
	must(t, s.Close())
	took := time.Since(start)
	if took < 300*time.Millisecond || took > 3*time.Second {
		t.Errorf("Close took %v, want about StopTimeout (300ms) then SIGKILL", took)
	}
	if !reaped(pid) {
		t.Fatalf("stubborn child %d survived", pid)
	}
	if !strings.Contains(f.logs.String(), `"how":"SIGKILL"`) {
		t.Errorf("stop not logged as SIGKILL: %s", f.logs.String())
	}
}

func TestContextCancelStopsDuringBackoff(t *testing.T) {
	f := newFake(t, []string{"fda"}, nil)
	cfg := f.config()
	cfg.MinBackoff, cfg.MaxBackoff = time.Hour, time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	s, err := Start(ctx, cfg)
	must(t, err)
	eventually(t, "failed", func() bool { return s.Health().State == source.StateFailed })
	cancel()
	done := make(chan struct{})
	go func() { _ = s.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("cancel during an hour-long backoff didn't stop the source")
	}
	if st := s.Health().State; st != source.StateStopped {
		t.Errorf("state = %v", st)
	}
}

// If eslogger ever ran without its own process group, signalling the group
// fails; the direct signal must still stop it, or Close would hang (found by
// the e2e proof in #54).
func TestSignalGroupFallsBackToTheProcess(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "/bin/sleep", "30") // deliberately in our own process group
	must(t, cmd.Start())
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	must(t, terminate(cmd.Process))
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("terminate didn't stop a process that has no group of its own")
	}

	cmd = exec.CommandContext(t.Context(), "/bin/sleep", "30")
	must(t, cmd.Start())
	go func() { done <- cmd.Wait() }()
	must(t, kill(cmd.Process))
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("kill didn't stop a process that has no group of its own")
	}
}
