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
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/measure"
	"github.com/Mmolokii/trapline/internal/source"
	"github.com/Mmolokii/trapline/internal/source/eslogger"
	"github.com/Mmolokii/trapline/internal/source/sourcetest"
)

type stepClock struct {
	mu sync.Mutex
	n  time.Duration
}

func (c *stepClock) Self() (time.Duration, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n += 5 * time.Millisecond
	return c.n, nil
}

func (c *stepClock) Eslogger() (time.Duration, error) { return c.Self() }

// fakeMeasureDeps runs `debug measure` as root against a fake source that
// passes synthetic lines through cfg.Keep and, for the latency phase, keeps
// reporting opens of any probe file it finds in dir.
func fakeMeasureDeps(t *testing.T, dir string) (measureDeps, *int) {
	t.Helper()
	loadRate := new(int)
	line := []byte(`{"event_type":10,"time":"2026-11-29T00:00:00Z","global_seq_num":1,"process":{"audit_token":{"pid":1,"pidversion":1,"euid":0},"executable":{"path":"/bin/x"},"signing_id":"x","codesigning_flags":1},"event":{"open":{"fflag":1,"file":{"path":"\/x\/y"}}}}`)
	return measureDeps{
		euid: func() int { return 0 },
		start: func(ctx context.Context, cfg eslogger.Config) (source.Source, error) {
			f := sourcetest.New(ctx, 256)
			go func() {
				for ctx.Err() == nil {
					if cfg.Keep != nil {
						cfg.Keep(line)
					}
					if probes, _ := filepath.Glob(filepath.Join(dir, "trapline-latency-*.dat")); len(probes) > 0 {
						p := probes[0]
						if real, err := filepath.EvalSymlinks(p); err == nil {
							p = real
						}
						f.Emit(event.Event{
							Time: time.Now().Add(-3 * time.Millisecond), Op: event.OpOpen,
							File: event.File{Path: event.CanonicalPath(p)}, Process: event.Process{PID: os.Getpid()},
						})
					}
					time.Sleep(200 * time.Microsecond)
				}
			}()
			return f, nil
		},
		clock: &stepClock{},
		machine: func() measure.Machine {
			return measure.Machine{Model: "Mac16,1", CPU: "Apple M4", Cores: "10", MemoryGB: "16", MacOS: "27.2.1", Build: "26B131", SIP: "enabled"}
		},
		tempDir: func() string { return dir },
		spawnLoad: func(_ context.Context, rate int) (func(), error) {
			*loadRate = rate
			return func() {}, nil
		},
	}, loadRate
}

func TestMeasureReportsAndWritesJSON(t *testing.T) {
	dir := t.TempDir()
	deps, loadRate := fakeMeasureDeps(t, dir)
	out, errOut := &syncWriter{}, &syncWriter{}
	jsonPath := filepath.Join(t.TempDir(), "report.json")
	err := runMeasure(context.Background(), out, errOut, deps, measureOptions{
		duration: 60 * time.Millisecond, opens: 20, interval: time.Millisecond, loadRate: 2000, out: jsonPath,
	})
	if err != nil {
		t.Fatalf("runMeasure: %v\n%s", err, errOut.String())
	}
	if *loadRate != 2000 {
		t.Errorf("background load rate = %d", *loadRate)
	}
	text := out.String()
	for _, want := range []string{"Machine: Mac16,1, Apple M4, 10 cores, 16 GB, macOS 27.2.1 (26B131); enabled", "decode-all", "prefilter", "lines/s", "20/20 opens seen", "p99"} {
		if !strings.Contains(text, want) {
			t.Errorf("report missing %q:\n%s", want, text)
		}
	}
	if !strings.Contains(errOut.String(), "Background load: 2000 opens/s") || !strings.Contains(errOut.String(), "Report written to") {
		t.Errorf("progress output:\n%s", errOut.String())
	}

	b, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var rep Report
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatalf("report isn't JSON: %v", err)
	}
	if len(rep.Rates) != 2 || rep.Rates[0].Mode != "decode-all" || rep.Rates[1].Mode != "prefilter" ||
		rep.Latency.Seen != 20 || rep.Params["load_rate"] != "2000" || rep.Machine.CPU != "Apple M4" || rep.Trapline == "" {
		t.Errorf("report = %+v", rep)
	}
	if rep.Rates[0].Decoded != rep.Rates[0].Lines || rep.Rates[1].Decoded != 0 {
		t.Errorf("decoded counts: decode-all %d/%d, prefilter %d/%d",
			rep.Rates[0].Decoded, rep.Rates[0].Lines, rep.Rates[1].Decoded, rep.Rates[1].Lines)
	}
}

func TestMeasureValidation(t *testing.T) {
	deps, _ := fakeMeasureDeps(t, t.TempDir())
	ok := measureOptions{duration: time.Millisecond, opens: 1, interval: time.Millisecond}
	deps.euid = func() int { return 501 }
	if err := runMeasure(context.Background(), &syncWriter{}, &syncWriter{}, deps, ok); err == nil || !strings.Contains(err.Error(), "sudo trapline debug measure") {
		t.Errorf("not root: %v", err)
	}
	deps.euid = func() int { return 0 }
	for _, bad := range []measureOptions{
		{duration: 0, opens: 1, interval: time.Millisecond},
		{duration: time.Millisecond, opens: 0, interval: time.Millisecond},
		{duration: time.Millisecond, opens: 1, interval: 0},
		{duration: time.Millisecond, opens: 1, interval: time.Millisecond, loadRate: -1},
	} {
		if err := runMeasure(context.Background(), &syncWriter{}, &syncWriter{}, deps, bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	deps.spawnLoad = func(context.Context, int) (func(), error) { return nil, os.ErrPermission }
	if err := runMeasure(context.Background(), &syncWriter{}, &syncWriter{}, deps, measureOptions{duration: time.Millisecond, opens: 1, interval: time.Millisecond, loadRate: 5}); !errors.Is(err, os.ErrPermission) {
		t.Errorf("load spawn error = %v", err)
	}
}

func TestMeasurePropagatesSourceFailure(t *testing.T) {
	deps, _ := fakeMeasureDeps(t, t.TempDir())
	deps.start = func(ctx context.Context, cfg eslogger.Config) (source.Source, error) {
		f := sourcetest.New(ctx, 1)
		f.SetHealth(source.StateFailed, source.ReasonFDAMissing, "no FDA")
		return f, nil
	}
	err := runMeasure(context.Background(), &syncWriter{}, &syncWriter{}, deps, measureOptions{duration: time.Millisecond, opens: 1, interval: time.Millisecond})
	if !errors.Is(err, measure.ErrNotProtecting) || !strings.Contains(err.Error(), "fda-missing") {
		t.Errorf("err = %v", err)
	}
}

func TestMeasureBadOutPath(t *testing.T) {
	dir := t.TempDir()
	deps, _ := fakeMeasureDeps(t, dir)
	err := runMeasure(context.Background(), &syncWriter{}, &syncWriter{}, deps, measureOptions{
		duration: 10 * time.Millisecond, opens: 2, interval: time.Millisecond, out: filepath.Join(dir, "no", "such", "dir", "r.json"),
	})
	if err == nil {
		t.Error("unwritable --out accepted")
	}
}

func TestMeasureCommandWiring(t *testing.T) {
	out, _, err := run(t, "debug", "measure", "--help")
	if err != nil || !strings.Contains(out, "--load-rate") || !strings.Contains(out, "--opens") {
		t.Errorf("help: %v\n%s", err, out)
	}
	cmd := newDebugMeasureCommand(measureDeps{euid: func() int { return 501 }})
	var o, e bytes.Buffer
	cmd.SetOut(&o)
	cmd.SetErr(&e)
	cmd.SetArgs(nil)
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "needs root") {
		t.Errorf("err = %v", err)
	}
	if !strings.Contains(func() string { o, _, _ := run(t, "debug", "--help"); return o }(), "measure") {
		t.Error("measure not listed under debug")
	}
}

func TestDebugLoadRunsUntilCancelled(t *testing.T) {
	cmd := newDebugLoadCommand()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	cmd.SetArgs([]string{"--rate", "100"})
	if err := cmd.ExecuteContext(ctx); err != nil {
		t.Errorf("debug load: %v", err)
	}
	bad := newDebugLoadCommand()
	bad.SetArgs([]string{"--rate", "0"})
	if err := bad.ExecuteContext(context.Background()); err == nil {
		t.Error("rate 0 accepted")
	}
}

func TestLiveMeasureDepsAreWired(t *testing.T) {
	d := liveMeasureDeps()
	if d.euid == nil || d.start == nil || d.clock == nil || d.machine == nil || d.tempDir == nil || d.spawnLoad == nil || d.control == nil || d.procs == nil {
		t.Fatalf("live deps = %+v", d)
	}
	if _, err := d.start(context.Background(), eslogger.Config{Path: "relative"}); !errors.Is(err, eslogger.ErrRelativePath) {
		t.Errorf("start(relative) = %v", err)
	}
	// d.spawnLoad isn't called: it re-runs os.Executable(), which under
	// `go test` is this test binary, so it would run the whole suite again
	// (and spawn again). The real `trapline debug measure --load-rate` run in
	// #10 exercises it.
}

func TestPctAndMs(t *testing.T) {
	if pct(1, 0) != 0 || pct(1, 4) != 25 {
		t.Error("pct")
	}
	if ms(1234567*time.Nanosecond) != "1.2ms" {
		t.Errorf("ms = %q", ms(1234567*time.Nanosecond))
	}
}
