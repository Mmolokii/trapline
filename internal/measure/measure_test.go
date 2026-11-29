package measure

import (
	"bufio"
	"context"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/source"
	"github.com/Mmolokii/trapline/internal/source/eslogger"
	"github.com/Mmolokii/trapline/internal/source/sourcetest"
)

func fixtureLines(t *testing.T) [][]byte {
	t.Helper()
	f, err := os.Open("../../testdata/eslogger/27.2.1/events.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out [][]byte
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<22)
	for sc.Scan() {
		out = append(out, append([]byte(nil), sc.Bytes()...))
	}
	return out
}

// replayStarter imitates the live source: it feeds recorded lines through
// cfg.Keep in a loop, decodes the kept ones and delivers them.
func replayStarter(lines [][]byte) Starter {
	return func(ctx context.Context, cfg eslogger.Config) (source.Source, error) {
		fake := sourcetest.New(ctx, 1024)
		go func() {
			for i := 0; ctx.Err() == nil; i++ {
				line := lines[i%len(lines)]
				if cfg.Keep == nil || cfg.Keep(line) {
					if e, err := eslogger.Decode(line); err == nil {
						fake.Emit(e)
					}
				}
				if i%len(lines) == 0 {
					time.Sleep(time.Millisecond)
				}
			}
		}()
		return fake, nil
	}
}

type fakeClock struct {
	mu          sync.Mutex
	self, eslog time.Duration
	esErr       error
}

func (c *fakeClock) Self() (time.Duration, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.self += 10 * time.Millisecond
	return c.self, nil
}

func (c *fakeClock) Eslogger() (time.Duration, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.eslog += 20 * time.Millisecond
	return c.eslog, c.esErr
}

func TestRateDecodeAllVersusPrefilter(t *testing.T) {
	lines := fixtureLines(t)
	start := replayStarter(lines)

	all, err := Rate(context.Background(), start, &fakeClock{}, "decode-all", 150*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if all.Lines == 0 || all.Decoded != all.Lines || all.LinesPerSec <= 0 || all.Seconds < 0.15 {
		t.Errorf("decode-all = %+v", all)
	}
	if all.SelfCPU != 10*time.Millisecond || all.EsloggerCPU != 20*time.Millisecond {
		t.Errorf("CPU deltas = %v, %v", all.SelfCPU, all.EsloggerCPU)
	}
	if all.SelfCPUPct <= 0 || all.SelfPerLine <= 0 || all.EsloggerPct <= 0 {
		t.Errorf("derived CPU figures = %+v", all)
	}

	pre, err := Rate(context.Background(), start, &fakeClock{}, "prefilter", 150*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	// Only the always-kept process events (signal, proc_suspend_resume) pass.
	if pre.Lines == 0 || pre.Decoded == 0 || pre.Decoded*10 > pre.Lines {
		t.Errorf("prefilter kept %d of %d lines", pre.Decoded, pre.Lines)
	}
}

func TestRateErrors(t *testing.T) {
	start := replayStarter(fixtureLines(t))
	if _, err := Rate(context.Background(), start, &fakeClock{}, "fast", time.Millisecond); err == nil {
		t.Error("unknown mode accepted")
	}
	r, err := Rate(context.Background(), start, &fakeClock{esErr: errors.New("no child")}, "prefilter", 50*time.Millisecond)
	if err != nil || r.EsloggerCPU != 0 || !strings.Contains(r.Interference, "eslogger CPU unavailable") {
		t.Errorf("eslogger clock error: %+v, %v", r, err)
	}
	failing := func(context.Context, eslogger.Config) (source.Source, error) { return nil, os.ErrPermission }
	if _, err := Rate(context.Background(), failing, &fakeClock{}, "prefilter", time.Millisecond); !errors.Is(err, os.ErrPermission) {
		t.Errorf("start error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Rate(ctx, start, &fakeClock{}, "prefilter", time.Hour); err == nil {
		t.Error("cancelled context: want error")
	}
}

func TestRateReportsUnhealthySource(t *testing.T) {
	start := func(ctx context.Context, cfg eslogger.Config) (source.Source, error) {
		f := sourcetest.New(ctx, 8)
		go func() {
			time.Sleep(20 * time.Millisecond)
			f.SetHealth(source.StateDegraded, source.ReasonExited, "restarting")
		}()
		return f, nil
	}
	r, err := Rate(context.Background(), start, &fakeClock{}, "prefilter", 80*time.Millisecond)
	if err != nil || !strings.Contains(r.Interference, "degraded exited") {
		t.Errorf("Rate = %+v, %v", r, err)
	}
}

// latencyStarter returns a fake source and replaces openProbe so each probe
// open emits a matching event stamped delay ago (or nothing when skip says).
func latencyStarter(t *testing.T, delay time.Duration, skip func(i int) bool) Starter {
	t.Helper()
	var fake *sourcetest.Fake
	var mu sync.Mutex
	i := 0
	old := openProbe
	t.Cleanup(func() { openProbe = old })
	openProbe = func(path string) error {
		mu.Lock()
		defer mu.Unlock()
		n := i
		i++
		if skip != nil && skip(n) {
			return nil
		}
		fake.Emit(event.Event{Time: time.Now().Add(-delay), Op: event.OpClose, File: event.File{Path: path}, Process: event.Process{PID: os.Getpid()}})
		fake.Emit(event.Event{Time: time.Now().Add(-delay), Op: event.OpOpen, File: event.File{Path: path}, Process: event.Process{PID: os.Getpid()}})
		return nil
	}
	return func(ctx context.Context, cfg eslogger.Config) (source.Source, error) {
		mu.Lock()
		defer mu.Unlock()
		fake = sourcetest.New(ctx, 64)
		return fake, nil
	}
}

func TestLatencyMeasuresKernelToDelivery(t *testing.T) {
	start := latencyStarter(t, 40*time.Millisecond, nil)
	r, err := Latency(context.Background(), start, t.TempDir(), 50, time.Millisecond, time.Second, rand.New(rand.NewPCG(1, 2)))
	if err != nil {
		t.Fatal(err)
	}
	if r.Opens != 50 || r.Seen != 50 || r.Missed != 0 {
		t.Fatalf("counts = %+v", r)
	}
	for name, d := range map[string]time.Duration{"min": r.Min, "p50": r.P50, "p99": r.P99, "max": r.Max} {
		if d < 40*time.Millisecond || d > time.Second {
			t.Errorf("%s = %v, want about 40ms", name, d)
		}
	}
	if r.Min > r.P50 || r.P50 > r.P90 || r.P90 > r.P95 || r.P95 > r.P99 || r.P99 > r.Max {
		t.Errorf("percentiles out of order: %+v", r)
	}
}

func TestLatencyCountsMissedOpens(t *testing.T) {
	start := latencyStarter(t, 0, func(i int) bool { return i%2 == 1 })
	r, err := Latency(context.Background(), start, t.TempDir(), 10, time.Millisecond, 30*time.Millisecond, rand.New(rand.NewPCG(1, 2)))
	if err != nil {
		t.Fatal(err)
	}
	if r.Seen != 5 || r.Missed != 5 {
		t.Errorf("seen %d, missed %d", r.Seen, r.Missed)
	}
}

func TestLatencyErrors(t *testing.T) {
	if _, err := Latency(context.Background(), nil, filepath.Join(t.TempDir(), "missing", "dir"), 1, time.Millisecond, time.Millisecond, rand.New(rand.NewPCG(1, 2))); err == nil {
		t.Error("unwritable probe dir: want error")
	}
	failing := func(context.Context, eslogger.Config) (source.Source, error) { return nil, os.ErrPermission }
	if _, err := Latency(context.Background(), failing, t.TempDir(), 1, time.Millisecond, time.Millisecond, rand.New(rand.NewPCG(1, 2))); !errors.Is(err, os.ErrPermission) {
		t.Errorf("start error = %v", err)
	}
	failed := func(ctx context.Context, cfg eslogger.Config) (source.Source, error) {
		f := sourcetest.New(ctx, 1)
		f.SetHealth(source.StateFailed, source.ReasonFDAMissing, "no FDA")
		return f, nil
	}
	if _, err := Latency(context.Background(), failed, t.TempDir(), 1, time.Millisecond, time.Millisecond, rand.New(rand.NewPCG(1, 2))); !errors.Is(err, ErrNotProtecting) {
		t.Errorf("failed source = %v", err)
	}
	closing := func(ctx context.Context, cfg eslogger.Config) (source.Source, error) {
		f := sourcetest.New(ctx, 1)
		go func() { time.Sleep(10 * time.Millisecond); _ = f.Close() }()
		return f, nil
	}
	old := openProbe
	defer func() { openProbe = old }()
	openProbe = func(string) error { return nil }
	if _, err := Latency(context.Background(), closing, t.TempDir(), 3, time.Millisecond, time.Second, rand.New(rand.NewPCG(1, 2))); !errors.Is(err, ErrNotProtecting) {
		t.Errorf("source closed mid-run = %v", err)
	}
	openProbe = func(string) error { return os.ErrNotExist }
	ok := func(ctx context.Context, cfg eslogger.Config) (source.Source, error) {
		return sourcetest.New(ctx, 1), nil
	}
	if _, err := Latency(context.Background(), ok, t.TempDir(), 1, time.Millisecond, time.Millisecond, rand.New(rand.NewPCG(1, 2))); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("open error = %v", err)
	}
	openProbe = func(string) error { return nil }
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Latency(ctx, ok, t.TempDir(), 1, time.Millisecond, time.Millisecond, rand.New(rand.NewPCG(1, 2))); err == nil {
		t.Error("cancelled context: want error")
	}
}

func TestPercentile(t *testing.T) {
	var d []time.Duration
	for i := 1; i <= 100; i++ {
		d = append(d, time.Duration(i))
	}
	for p, want := range map[float64]time.Duration{50: 50, 90: 90, 95: 95, 99: 99, 100: 100, 1: 1, 0: 1} {
		if got := percentile(d, p); got != want {
			t.Errorf("p%v = %v, want %v", p, got, want)
		}
	}
	if percentile(nil, 50) != 0 {
		t.Error("empty input")
	}
	if got := percentile([]time.Duration{7}, 99); got != 7 {
		t.Errorf("single = %v", got)
	}
}

func TestLoad(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	f := filepath.Join(t.TempDir(), "a")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	n, err := Load(ctx, 1000, []string{"/nonexistent/skip-me", f})
	if err != nil {
		t.Fatal(err)
	}
	// 1000/s for 0.3 s; shared CI machines can be slow, so the bound is loose.
	if n < 100 || n > 400 {
		t.Errorf("Load made %d opens in 300ms at 1000/s", n)
	}
	if _, err := Load(context.Background(), 0, []string{f}); err == nil {
		t.Error("rate 0 accepted")
	}
	if _, err := Load(context.Background(), 10, []string{"/nonexistent/a"}); err == nil {
		t.Error("no usable files accepted")
	}
}

func TestAwaitProtectingTimesOutOnContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	f := sourcetest.New(context.Background(), 1)
	defer f.Close()
	f.SetHealth(source.StateStarting, source.ReasonNone, "")
	if err := awaitProtecting(ctx, f); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v", err)
	}
}
