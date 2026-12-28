package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/measure"
	"github.com/Mmolokii/trapline/internal/platform/darwin"
	"github.com/Mmolokii/trapline/internal/respond"
	"github.com/Mmolokii/trapline/internal/source"
	"github.com/Mmolokii/trapline/internal/source/eslogger"
	"github.com/Mmolokii/trapline/internal/version"
)

// measureDeps are the parts of `debug measure` that touch the OS.
type measureDeps struct {
	euid      func() int
	start     measure.Starter
	clock     measure.CPUClock
	machine   func() measure.Machine
	tempDir   func() string
	spawnLoad func(ctx context.Context, rate int) (stop func(), err error)
	control   respond.Platform
	procs     detect.ProcessLookup
}

func liveMeasureDeps() measureDeps {
	return measureDeps{
		euid: os.Geteuid,
		start: func(ctx context.Context, cfg eslogger.Config) (source.Source, error) {
			cfg.Logger = slog.New(slog.DiscardHandler)
			return eslogger.Start(ctx, cfg)
		},
		clock:   measure.LiveClock{},
		machine: measure.DescribeMachine,
		tempDir: os.TempDir,
		spawnLoad: func(ctx context.Context, rate int) (func(), error) {
			exe, err := os.Executable()
			if err != nil {
				return nil, err
			}
			ctx, cancel := context.WithCancel(ctx)
			cmd := exec.CommandContext(ctx, exe, "debug", "load", "--rate", strconv.Itoa(rate)) //nolint:gosec // our own binary
			if err := cmd.Start(); err != nil {
				cancel()
				return nil, err
			}
			return func() { cancel(); _ = cmd.Wait() }, nil
		},
		control: darwin.Control{},
		procs:   darwin.ProcessTable{},
	}
}

// RunInfo is what's needed to repeat a measurement.
type RunInfo struct {
	When     time.Time         `json:"when"`
	Trapline string            `json:"trapline"`
	Go       string            `json:"go"`
	Machine  measure.Machine   `json:"machine"`
	Params   map[string]string `json:"params"`
}

func (d measureDeps) runInfo(params map[string]string) RunInfo {
	return RunInfo{When: time.Now().UTC(), Trapline: version.Get().String(), Go: runtime.Version(), Machine: d.machine(), Params: params}
}

// Report is everything `debug measure` measured.
type Report struct {
	RunInfo
	Rates   []measure.RateResult  `json:"rates"`
	Latency measure.LatencyResult `json:"latency"`
}

type measureOptions struct {
	duration time.Duration
	opens    int
	interval time.Duration
	loadRate int
	out      string
}

func newDebugMeasureCommand(deps measureDeps) *cobra.Command {
	var o measureOptions
	cmd := &cobra.Command{
		Use:   "measure",
		Short: "Measure event rate, CPU and delivery latency on this Mac (#10)",
		Long: `Runs the live event source and measures, on this machine:

  1. the system-wide eslogger event rate, and Trapline's and eslogger's CPU,
     with every line decoded (no prefilter),
  2. the same with the prefilter, which is how Trapline runs,
  3. open-to-delivery latency: a probe file is opened --opens times, about
     --interval apart (jittered), and each open's delay from the kernel's
     timestamp to the decoded event is recorded.

--load-rate adds a steady background of file opens from a separate process,
for "under load" numbers. Needs root, and Full Disk Access for the app you
run it from. Example:

  sudo trapline debug measure --out idle.json
  sudo trapline debug measure --load-rate 2000 --out busy.json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runMeasure(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), deps, o)
		},
	}
	cmd.Flags().DurationVar(&o.duration, "duration", 30*time.Second, "length of each rate run")
	cmd.Flags().IntVar(&o.opens, "opens", 1000, "probe opens for the latency measurement")
	cmd.Flags().DurationVar(&o.interval, "interval", 20*time.Millisecond, "mean gap between probe opens")
	cmd.Flags().IntVar(&o.loadRate, "load-rate", 0, "background file opens per second (0 = none)")
	cmd.Flags().StringVar(&o.out, "out", "", "also write the report as JSON to this file")
	return cmd
}

func runMeasure(ctx context.Context, out, errOut io.Writer, deps measureDeps, o measureOptions) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if deps.euid() != 0 {
		return errors.New("eslogger needs root; run: sudo trapline debug measure")
	}
	if o.duration <= 0 || o.opens <= 0 || o.interval <= 0 || o.loadRate < 0 {
		return errors.New("--duration, --opens and --interval must be positive, --load-rate not negative")
	}
	rep := Report{RunInfo: deps.runInfo(map[string]string{
		"duration":  o.duration.String(),
		"opens":     strconv.Itoa(o.opens),
		"interval":  o.interval.String(),
		"load_rate": strconv.Itoa(o.loadRate),
	})}
	stop, err := deps.startLoad(ctx, errOut, o.loadRate)
	if err != nil {
		return err
	}
	defer stop()

	for _, mode := range []string{"decode-all", "prefilter"} {
		fmt.Fprintf(errOut, "Measuring event rate and CPU (%s) for %v…\n", mode, o.duration)
		r, err := measure.Rate(ctx, deps.start, deps.clock, mode, o.duration)
		if err != nil {
			return fmt.Errorf("rate (%s): %w", mode, err)
		}
		rep.Rates = append(rep.Rates, r)
	}
	fmt.Fprintf(errOut, "Measuring delivery latency over %d opens…\n", o.opens)
	lat, err := measure.Latency(ctx, deps.start, deps.tempDir(), o.opens, o.interval, 5*time.Second,
		rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), 0x7a11))) //nolint:gosec // jitter, not security
	if err != nil {
		return fmt.Errorf("latency: %w", err)
	}
	rep.Latency = lat

	printReport(out, rep)
	return writeReport(errOut, o.out, rep)
}

// startLoad starts the background load, if any.
func (d measureDeps) startLoad(ctx context.Context, errOut io.Writer, rate int) (stop func(), err error) {
	if rate == 0 {
		return func() {}, nil
	}
	stop, err = d.spawnLoad(ctx, rate)
	if err != nil {
		return nil, fmt.Errorf("starting background load: %w", err)
	}
	fmt.Fprintf(errOut, "Background load: %d opens/s from a separate process.\n", rate)
	return stop, nil
}

// writeReport writes rep as JSON to path, if there is one.
func writeReport(errOut io.Writer, path string, rep any) error {
	if path == "" {
		return nil
	}
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil { //nolint:gosec // a report the user asked for
		return err
	}
	fmt.Fprintf(errOut, "Report written to %s\n", path)
	return nil
}

func printRunInfo(w io.Writer, r RunInfo) {
	m := r.Machine
	fmt.Fprintf(w, "Machine: %s, %s, %s cores, %s GB, macOS %s (%s); %s\n", m.Model, m.CPU, m.Cores, m.MemoryGB, m.MacOS, m.Build, m.SIP)
	fmt.Fprintf(w, "Build:   %s, %s; background load %s opens/s\n\n", r.Trapline, r.Go, r.Params["load_rate"])
}

func printReport(w io.Writer, r Report) {
	printRunInfo(w, r.RunInfo)
	fmt.Fprintln(w, "Event rate and CPU")
	for _, x := range r.Rates {
		fmt.Fprintf(w, "  %-10s %7.0f lines/s  decoded %6.2f%%  trapline CPU %5.2f%% of a core (%4.0f ns/line)  eslogger CPU %5.2f%%",
			x.Mode, x.LinesPerSec, pct(x.Decoded, x.Lines), x.SelfCPUPct, x.SelfPerLine, x.EsloggerPct)
		if x.Interference != "" {
			fmt.Fprintf(w, "  [%s]", x.Interference)
		}
		fmt.Fprintln(w)
	}
	l := r.Latency
	fmt.Fprintf(w, "\nDelivery latency (kernel timestamp → decoded event), %d/%d opens seen\n", l.Seen, l.Opens)
	printPercentiles(w, l.Percentiles)
}

func printPercentiles(w io.Writer, p measure.Percentiles) {
	fmt.Fprintf(w, "  min %v  p50 %v  p90 %v  p95 %v  p99 %v  max %v\n",
		ms(p.Min), ms(p.P50), ms(p.P90), ms(p.P95), ms(p.P99), ms(p.Max))
}

func pct(part, whole int64) float64 {
	if whole == 0 {
		return 0
	}
	return 100 * float64(part) / float64(whole)
}

func ms(d time.Duration) string { return d.Round(100 * time.Microsecond).String() }

func newDebugLoadCommand() *cobra.Command {
	var rate int
	cmd := &cobra.Command{
		Use:    "load",
		Short:  "Generate a steady stream of file opens (used by debug measure)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			_, err := measure.Load(ctx, rate, measure.DefaultLoadFiles)
			return err
		},
	}
	cmd.Flags().IntVar(&rate, "rate", 1000, "opens per second")
	return cmd
}
