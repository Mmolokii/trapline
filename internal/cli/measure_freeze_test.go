package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/measure"
	"github.com/Mmolokii/trapline/internal/respond"
	"github.com/Mmolokii/trapline/internal/source"
	"github.com/Mmolokii/trapline/internal/source/eslogger"
	"github.com/Mmolokii/trapline/internal/source/sourcetest"
)

// fakeControl pretends to freeze the tool's children. Its source reports an
// open of the probe by the latest child, over and over.
type fakeControl struct {
	mu        sync.Mutex
	pid       int
	suspended map[int]bool
	fail      bool
}

func (c *fakeControl) Inspect(pid int) (respond.Live, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pid = pid
	return respond.Live{Process: event.Process{PID: pid, PIDVersion: 1}, Suspended: c.suspended[pid]}, nil
}

func (c *fakeControl) Suspend(pid int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fail {
		return syscall.EPERM
	}
	c.suspended[pid] = true
	return nil
}

func (c *fakeControl) Unsuspend(int) error { return nil }

func (c *fakeControl) Signal(int, uint32, respond.Signal) error {
	return errors.New("no signals")
}

func (c *fakeControl) Lookup(int) (detect.ProcInfo, error) {
	return detect.ProcInfo{}, detect.ErrNoProcess
}

func fakeFreezeDeps(t *testing.T) (measureDeps, *fakeControl, *int) {
	t.Helper()
	dir := t.TempDir()
	deps, loadRate := fakeMeasureDeps(t, dir)
	c := &fakeControl{suspended: map[int]bool{}}
	deps.control, deps.procs = c, c
	deps.start = func(ctx context.Context, _ eslogger.Config) (source.Source, error) {
		f := sourcetest.New(ctx, 4096)
		probes, _ := filepath.Glob(filepath.Join(dir, "trapline-freeze-*", "*"))
		if len(probes) != 1 {
			t.Errorf("probes = %v", probes)
			return nil, os.ErrNotExist
		}
		probe, err := filepath.EvalSymlinks(probes[0])
		if err != nil {
			return nil, err
		}
		go func() {
			for ; ctx.Err() == nil; time.Sleep(time.Millisecond) {
				c.mu.Lock()
				pid := c.pid
				c.mu.Unlock()
				if pid != 0 {
					f.Emit(event.Event{
						Time: time.Now().Add(-3 * time.Millisecond), Op: event.OpOpen, Access: event.AccessRead,
						File: event.File{Path: event.CanonicalPath(probe)}, Process: event.Process{PID: pid, PIDVersion: 1},
					})
				}
			}
		}()
		return f, nil
	}
	return deps, c, loadRate
}

func TestMeasureFreezeReportsAndWritesJSON(t *testing.T) {
	deps, _, loadRate := fakeFreezeDeps(t)
	loadStopped := false
	spawn := deps.spawnLoad
	deps.spawnLoad = func(ctx context.Context, rate int) (func(), error) {
		_, err := spawn(ctx, rate)
		return func() { loadStopped = true }, err
	}
	out, errOut := &syncWriter{}, &syncWriter{}
	jsonPath := filepath.Join(t.TempDir(), "report.json")
	err := runMeasureFreeze(t.Context(), out, errOut, deps, freezeOptions{
		trials: 100, interval: time.Millisecond, timeout: 5 * time.Second, loadRate: 2000, out: jsonPath,
	})
	if err != nil {
		t.Fatalf("%v\n%s", err, errOut.String())
	}
	if *loadRate != 2000 || !loadStopped {
		t.Errorf("load rate %d, stopped %v", *loadRate, loadStopped)
	}
	for _, want := range []string{"Machine: Mac16,1, Apple M4", "background load 2000 opens/s", "100 of 100 processes frozen", "pid_suspend 100, SIGSTOP 0", "p99", "0 exited first, 0 with no event within 5s, 0 failed", "before being frozen: "} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("report missing %q:\n%s", want, out.String())
		}
	}
	if !strings.Contains(errOut.String(), "100 of 100") {
		t.Errorf("no progress:\n%s", errOut.String())
	}
	b, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var rep FreezeReport
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatal(err)
	}
	if f := rep.Freeze; f.Frozen != 100 || f.P50 < 3*time.Millisecond || f.Methods[respond.MethodSuspend] != 100 ||
		rep.Params["trials"] != "100" || rep.Params["load_rate"] != "2000" || rep.Machine.Build != "26B131" {
		t.Errorf("report = %+v", rep)
	}
}

func TestMeasureFreezeWithoutAnyFreeze(t *testing.T) {
	deps, c, _ := fakeFreezeDeps(t)
	c.fail = true
	out := &syncWriter{}
	err := runMeasureFreeze(t.Context(), out, &syncWriter{}, deps, freezeOptions{trials: 7, interval: time.Millisecond, timeout: 5 * time.Second})
	if err == nil || !strings.Contains(err.Error(), "no process was frozen") {
		t.Errorf("err = %v", err)
	}
	text := out.String()
	if !strings.Contains(text, "0 of 7 processes frozen") || !strings.Contains(text, "7 failed") || strings.Contains(text, "p50") ||
		strings.Count(text, "failure: trial") != 5 || !strings.Contains(text, "and 2 more failures") {
		t.Errorf("report:\n%s", text)
	}
}

func TestPrintFreezeReportNamesEveryOutcome(t *testing.T) {
	var b bytes.Buffer
	printFreezeReport(&b, FreezeReport{Freeze: measure.FreezeResult{
		Trials: 21, Frozen: 11, Methods: map[respond.Method]int{respond.MethodSuspend: 8, respond.MethodSignal: 3},
		Exited: 2, Missed: 4, Late: []time.Duration{time.Second}, Failed: 1, Failures: []string{"trial 9: why"}, ReadFirst: 6, Timeout: time.Second, Note: "degraded",
	}})
	for _, want := range []string{"11 of 21", "pid_suspend 8, SIGSTOP 3", "2 exited first, 4 with no event within 1s, 1 failed", "6 of 11", "of the 4 missed events, 1 came later and 3 never did", "note: degraded", "failure: trial 9: why"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q:\n%s", want, b.String())
		}
	}
}

// Closing the terminal stops the run cleanly instead of killing the tool.
func TestMeasureFreezeCleansUpOnHangup(t *testing.T) {
	deps, _, _ := fakeFreezeDeps(t)
	go func() {
		time.Sleep(200 * time.Millisecond)
		_ = syscall.Kill(os.Getpid(), syscall.SIGHUP)
	}()
	err := runMeasureFreeze(t.Context(), &syncWriter{}, &syncWriter{}, deps, freezeOptions{trials: 1, interval: time.Hour, timeout: time.Second})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
	if left, _ := os.ReadDir(deps.tempDir()); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

func TestMeasureFreezeValidation(t *testing.T) {
	deps, _, _ := fakeFreezeDeps(t)
	ok := freezeOptions{trials: 1, interval: time.Millisecond, timeout: time.Second}
	run := func(o freezeOptions) error {
		return runMeasureFreeze(t.Context(), &syncWriter{}, &syncWriter{}, deps, o)
	}
	for _, change := range []func(*freezeOptions){
		func(o *freezeOptions) { o.trials = 0 },
		func(o *freezeOptions) { o.interval = 0 },
		func(o *freezeOptions) { o.timeout = 0 },
		func(o *freezeOptions) { o.loadRate = -1 },
	} {
		bad := ok
		change(&bad)
		if err := run(bad); err == nil || !strings.Contains(err.Error(), "must be positive") {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	deps.spawnLoad = func(context.Context, int) (func(), error) { return nil, os.ErrPermission }
	withLoad := ok
	withLoad.loadRate = 5
	if err := run(withLoad); !errors.Is(err, os.ErrPermission) {
		t.Errorf("load error = %v", err)
	}
	badOut := ok
	badOut.out = filepath.Join(t.TempDir(), "no", "dir", "r.json")
	if err := run(badOut); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("unwritable --out: %v", err)
	}
	deps.euid = func() int { return 501 }
	if err := run(ok); err == nil || !strings.Contains(err.Error(), "sudo trapline debug measure-freeze") {
		t.Errorf("not root: %v", err)
	}
}

func TestMeasureFreezeCommandWiring(t *testing.T) {
	out, _, err := run(t, "debug", "measure-freeze", "--help")
	if err != nil || !strings.Contains(out, "--load-rate") || !strings.Contains(out, "(default 1000)") {
		t.Errorf("help: %v\n%s", err, out)
	}
	cmd := newDebugMeasureFreezeCommand(measureDeps{euid: func() int { return 501 }})
	cmd.SetArgs(nil)
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "need root") {
		t.Errorf("err = %v", err)
	}
}
