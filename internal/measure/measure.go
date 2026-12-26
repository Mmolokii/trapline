// Package measure produces the numbers in docs/performance.md from a live
// event source (#10): the system-wide event rate, Trapline's and eslogger's
// CPU with and without the prefilter, and open-to-delivery latency. It runs
// through `trapline debug measure`, which needs root.
//
// Nothing here estimates: every figure is counted or timed during the run,
// and the report says how.
package measure

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/source"
	"github.com/Mmolokii/trapline/internal/source/eslogger"
)

// Starter starts an event source; eslogger.Start in production.
type Starter func(ctx context.Context, cfg eslogger.Config) (source.Source, error)

// CPUClock reports CPU time used so far: by this process, and by the
// eslogger child of the current source (0 if unknown).
type CPUClock interface {
	Self() (time.Duration, error)
	Eslogger() (time.Duration, error)
}

// RateResult is one run of the rate measurement.
type RateResult struct {
	Mode         string        `json:"mode"` // "decode-all" or "prefilter"
	Seconds      float64       `json:"seconds"`
	Lines        int64         `json:"lines"`         // eslogger lines seen
	Decoded      int64         `json:"decoded"`       // lines that reached the decoder
	Events       int64         `json:"events"`        // events delivered
	LinesPerSec  float64       `json:"lines_per_sec"` // system-wide event rate
	SelfCPU      time.Duration `json:"self_cpu_ns"`
	EsloggerCPU  time.Duration `json:"eslogger_cpu_ns"`
	SelfCPUPct   float64       `json:"self_cpu_pct"`     // of one core
	EsloggerPct  float64       `json:"eslogger_cpu_pct"` // of one core
	SelfPerLine  float64       `json:"self_ns_per_line"`
	Interference string        `json:"note,omitempty"`
}

// Rate runs the source for d with the given mode and reports the event rate
// and CPU. In "decode-all" every line is decoded (no prefilter); in
// "prefilter" only lines that can concern watched (here: none) are, which is
// how Trapline runs.
func Rate(ctx context.Context, start Starter, clock CPUClock, mode string, d time.Duration) (RateResult, error) {
	// Counted under one lock, so that a snapshot never has a line decoded
	// but not counted.
	var mu sync.Mutex
	var lines, decoded int64
	count := func(kept bool) bool {
		mu.Lock()
		defer mu.Unlock()
		lines++
		if kept {
			decoded++
		}
		return kept
	}
	counted := func() (int64, int64) {
		mu.Lock()
		defer mu.Unlock()
		return lines, decoded
	}
	var keep func([]byte) bool
	switch mode {
	case "decode-all":
		keep = func([]byte) bool { return count(true) }
	case "prefilter":
		// A plausible bait name that won't occur, as in the benchmarks.
		pf := eslogger.NewPrefilter(true, "/Users/user/Library/Application Support/Exodus/exodus.wallet/seed.seco")
		keep = func(line []byte) bool { return count(pf.Keep(line)) }
	default:
		return RateResult{}, fmt.Errorf("unknown mode %q", mode)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	src, err := start(ctx, eslogger.Config{Keep: keep})
	if err != nil {
		return RateResult{}, err
	}
	defer src.Close()
	if err := awaitProtecting(ctx, src); err != nil {
		return RateResult{}, err
	}

	var events atomic.Int64
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		for range src.Events() {
			events.Add(1)
		}
	}()

	l0, d0 := counted()
	e0 := events.Load()
	self0, err := clock.Self()
	if err != nil {
		return RateResult{}, err
	}
	es0, esErr := clock.Eslogger()
	t0 := time.Now()
	select {
	case <-time.After(d):
	case <-ctx.Done():
		return RateResult{}, ctx.Err()
	}
	elapsed := time.Since(t0)
	self1, err := clock.Self()
	if err != nil {
		return RateResult{}, err
	}
	es1, esErr1 := clock.Eslogger()

	l1, d1 := counted()
	r := RateResult{
		Mode:    mode,
		Seconds: elapsed.Seconds(),
		Lines:   l1 - l0,
		Decoded: d1 - d0,
		Events:  events.Load() - e0,
		SelfCPU: self1 - self0,
	}
	if esErr == nil && esErr1 == nil && es1 >= es0 {
		r.EsloggerCPU = es1 - es0
	} else {
		r.Interference = "eslogger CPU unavailable"
	}
	r.LinesPerSec = float64(r.Lines) / r.Seconds
	r.SelfCPUPct = 100 * r.SelfCPU.Seconds() / r.Seconds
	r.EsloggerPct = 100 * r.EsloggerCPU.Seconds() / r.Seconds
	if r.Lines > 0 {
		r.SelfPerLine = float64(r.SelfCPU.Nanoseconds()) / float64(r.Lines)
	}
	if note := healthNote(src.Health()); note != "" {
		r.Interference = note
	}
	cancel()
	_ = src.Close()
	<-drained
	return r, nil
}

// healthNote says what was wrong with the source at the end of a run, or "".
func healthNote(h source.Health) string {
	if h.Dropped == 0 && h.State == source.StateHealthy {
		return ""
	}
	return fmt.Sprintf("source health during run: %s %s, %d dropped", h.State, h.Reason, h.Dropped)
}

// Percentiles summarises a set of durations.
type Percentiles struct {
	Min time.Duration `json:"min_ns"`
	P50 time.Duration `json:"p50_ns"`
	P90 time.Duration `json:"p90_ns"`
	P95 time.Duration `json:"p95_ns"`
	P99 time.Duration `json:"p99_ns"`
	Max time.Duration `json:"max_ns"`
}

// summarize sorts d and returns its percentiles, all zero if it's empty.
func summarize(d []time.Duration) Percentiles {
	if len(d) == 0 {
		return Percentiles{}
	}
	slices.Sort(d)
	return Percentiles{
		Min: d[0], P50: percentile(d, 50), P90: percentile(d, 90),
		P95: percentile(d, 95), P99: percentile(d, 99), Max: d[len(d)-1],
	}
}

// LatencyResult is the open-to-delivery measurement.
type LatencyResult struct {
	Opens    int           `json:"opens"`
	Seen     int           `json:"seen"`
	Missed   int           `json:"missed"`
	Interval time.Duration `json:"interval_ns"` // mean gap between opens (jittered ±50%)
	Percentiles
}

// ErrNotProtecting means the source failed before it delivered anything.
var ErrNotProtecting = errors.New("event source isn't delivering events")

// Latency opens a probe file n times from this process, about interval
// apart (jittered so opens don't line up with eslogger's batching), and
// measures each open's delay from the kernel's event timestamp to the
// decoded event arriving here. An open not seen within timeout counts as
// missed.
func Latency(ctx context.Context, start Starter, dir string, n int, interval, timeout time.Duration, rng *rand.Rand) (LatencyResult, error) {
	probe, err := writeProbe(filepath.Join(dir, fmt.Sprintf("trapline-latency-%d.dat", time.Now().UnixNano())))
	if err != nil {
		return LatencyResult{}, err
	}
	defer os.Remove(probe)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	src, err := start(ctx, eslogger.Config{Keep: eslogger.NewPrefilter(false, probe).Keep})
	if err != nil {
		return LatencyResult{}, err
	}
	defer src.Close()
	if err := awaitProtecting(ctx, src); err != nil {
		return LatencyResult{}, err
	}

	res := LatencyResult{Opens: n, Interval: interval}
	delays := make([]time.Duration, 0, n)
	pid := os.Getpid()
	for i := 0; i < n; i++ {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		if err := openProbe(probe); err != nil {
			return res, err
		}
		d, ok, err := awaitOpen(ctx, src, probe, pid, timeout)
		if err != nil {
			return res, err
		}
		if ok {
			delays = append(delays, d)
		} else {
			res.Missed++
		}
		// Jitter the gap by ±50% so opens sample every phase of eslogger's
		// delivery batches.
		select {
		case <-time.After(jitter(interval, rng)):
		case <-ctx.Done():
			return res, ctx.Err()
		}
	}
	res.Seen = len(delays)
	res.Percentiles = summarize(delays)
	return res, nil
}

// jitter returns d changed by up to ±50%.
func jitter(d time.Duration, rng *rand.Rand) time.Duration {
	return time.Duration(float64(d) * (0.5 + rng.Float64()))
}

const probeContent = "probe\n"

// writeProbe creates a probe file and returns its path as events report it.
func writeProbe(path string) (string, error) {
	if err := os.WriteFile(path, []byte(probeContent), 0o600); err != nil {
		return "", err
	}
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	return event.CanonicalPath(path), nil
}

// openProbe opens and closes the probe file. Tests replace it to see each
// open, since a fake source can't observe real file opens.
var openProbe = func(path string) error {
	f, err := os.Open(path) //nolint:gosec // the probe file this package created
	if err != nil {
		return err
	}
	return f.Close()
}

// awaitOpen waits for the next open of path by pid and returns its delay
// from the kernel timestamp to now. Other events (the matching close, other
// processes) are skipped.
func awaitOpen(ctx context.Context, src source.Source, path string, pid int, timeout time.Duration) (time.Duration, bool, error) {
	deadline := time.After(timeout)
	for {
		select {
		case e, ok := <-src.Events():
			if !ok {
				return 0, false, fmt.Errorf("%w: %+v", ErrNotProtecting, src.Health())
			}
			if e.Op == event.OpOpen && e.File.Path == path && e.Process.PID == pid {
				return time.Since(e.Time), true, nil
			}
		case <-deadline:
			return 0, false, nil
		case <-ctx.Done():
			return 0, false, ctx.Err()
		}
	}
}

// percentile returns the nearest-rank percentile of sorted durations.
func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	rank := int(float64(len(sorted))*p/100+0.999999) - 1
	if rank < 0 {
		rank = 0
	}
	if rank >= len(sorted) {
		rank = len(sorted) - 1
	}
	return sorted[rank]
}

// awaitProtecting waits until the source is delivering events, or fails.
func awaitProtecting(ctx context.Context, src source.Source) error {
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	timeout := time.After(15 * time.Second)
	for {
		h := src.Health()
		switch {
		case h.State.Protecting():
			return nil
		case h.State == source.StateFailed || h.State == source.StateStopped:
			return fmt.Errorf("%w: %s (%s)", ErrNotProtecting, h.Reason, h.Detail)
		}
		select {
		case <-tick.C:
		case <-timeout:
			return fmt.Errorf("%w: not healthy after 15 s: %+v", ErrNotProtecting, h)
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
