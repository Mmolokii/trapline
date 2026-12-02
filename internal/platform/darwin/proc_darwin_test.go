//go:build darwin

package darwin

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/event"
)

func TestLookupSelf(t *testing.T) {
	p, err := ProcessTable{}.Lookup(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	exe, _ := os.Executable()
	exe, _ = filepath.EvalSymlinks(exe)
	if p.PPID != os.Getppid() || p.UID != uint32(os.Geteuid()) || p.Name == "" { //nolint:gosec // euid fits
		t.Errorf("self %+v", p)
	}
	if got, _ := filepath.EvalSymlinks(p.Executable); got != exe {
		t.Errorf("executable %q, want %q", p.Executable, exe)
	}
	if p.Start.After(time.Now()) || time.Since(p.Start) > time.Hour {
		t.Errorf("start %v", p.Start)
	}
}

func TestLookupLaunchd(t *testing.T) {
	p, err := ProcessTable{}.Lookup(1)
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "launchd" || p.PPID != 0 || p.UID != 0 {
		t.Errorf("launchd %+v", p)
	}
}

func TestLookupExitedProcess(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "/usr/bin/true")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if _, err := (ProcessTable{}).Lookup(cmd.Process.Pid); !errors.Is(err, detect.ErrNoProcess) {
		t.Errorf("exited process: %v", err)
	}
}

// TestAncestryOfThisTestReachesLaunchd is the parent walk live: from the
// test binary up through go test, the shell and the terminal to launchd,
// every ancestor alive and older than its child.
func TestAncestryOfThisTestReachesLaunchd(t *testing.T) {
	en := detect.Enricher{Lookup: ProcessTable{}}
	got := en.Ancestry(event.Process{PID: os.Getpid(), PPID: os.Getppid()})
	if len(got) == 0 || got[len(got)-1].PID != 1 {
		t.Fatalf("ancestry doesn't end at launchd: %+v", got)
	}
	for i, a := range got {
		if a.Exited || a.Note != "" {
			t.Errorf("ancestor %d: %+v", i, a)
		}
		if i > 0 && a.Start.After(got[i-1].Start) {
			t.Errorf("ancestor %d (%s) started after its child", i, a.Name)
		}
	}
	t.Logf("%d ancestors: first %s (%d), last %s (%d)", len(got), got[0].Name, got[0].PID, got[len(got)-1].Name, got[len(got)-1].PID)
}
