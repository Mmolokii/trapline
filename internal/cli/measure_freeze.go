package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/Mmolokii/trapline/internal/measure"
	"github.com/Mmolokii/trapline/internal/respond"
)

// FreezeReport is what `debug measure-freeze` measured.
type FreezeReport struct {
	RunInfo
	Freeze measure.FreezeResult `json:"freeze"`
}

type freezeOptions struct {
	trials   int
	interval time.Duration
	timeout  time.Duration
	loadRate int
	out      string
}

func newDebugMeasureFreezeCommand(deps measureDeps) *cobra.Command {
	var o freezeOptions
	cmd := &cobra.Command{
		Use:   "measure-freeze",
		Short: "Measure the time from an open to the process being frozen (#29)",
		Long: `Runs the live event source and, --trials times, one after another:

  1. starts a process and pauses for about --interval (jittered),
  2. lets the process open a probe file in a new temporary directory,
  3. freezes it when the open's event arrives, through the matcher, the
     policy (enforcing mode) and the responder,
  4. kills it.

The latency runs from the kernel's timestamp on the open to the process
being confirmed frozen. Only processes started by this command are frozen or
killed. Interrupting it kills the current one and removes the directory.

The pause lets the events that the previous trial caused leave eslogger's
buffer, so they don't make the next open's event arrive sooner.

--load-rate adds a steady background of file opens from a separate process,
for "under load" numbers. Needs root, and Full Disk Access for the app you
run it from. Example:

  sudo trapline debug measure-freeze --out idle.json
  sudo trapline debug measure-freeze --load-rate 2000 --out busy.json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runMeasureFreeze(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), deps, o)
		},
	}
	cmd.Flags().IntVar(&o.trials, "trials", 1000, "processes to freeze")
	cmd.Flags().DurationVar(&o.interval, "interval", 300*time.Millisecond, "mean pause before each open")
	cmd.Flags().DurationVar(&o.timeout, "timeout", 5*time.Second, "give up on a trial after this long")
	cmd.Flags().IntVar(&o.loadRate, "load-rate", 0, "background file opens per second (0 = none)")
	cmd.Flags().StringVar(&o.out, "out", "", "also write the report as JSON to this file")
	return cmd
}

func runMeasureFreeze(ctx context.Context, out, errOut io.Writer, deps measureDeps, o freezeOptions) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if deps.euid() != 0 {
		return errors.New("eslogger and pid_suspend need root; run: sudo trapline debug measure-freeze")
	}
	if o.trials <= 0 || o.interval <= 0 || o.timeout <= 0 || o.loadRate < 0 {
		return errors.New("--trials, --interval and --timeout must be positive, --load-rate not negative")
	}
	// main handles Ctrl-C and SIGTERM. Closing the terminal must not leave a
	// frozen process behind either.
	ctx, stopSignals := signal.NotifyContext(ctx, syscall.SIGHUP)
	defer stopSignals()

	rep := FreezeReport{RunInfo: deps.runInfo(map[string]string{
		"trials":    strconv.Itoa(o.trials),
		"interval":  o.interval.String(),
		"timeout":   o.timeout.String(),
		"load_rate": strconv.Itoa(o.loadRate),
	})}
	stop, err := deps.startLoad(ctx, errOut, o.loadRate)
	if err != nil {
		return err
	}
	defer stop()

	fmt.Fprintf(errOut, "Freezing %d processes, one at a time…\n", o.trials)
	rep.Freeze, err = measure.Freeze(ctx, deps.start, deps.control, deps.procs, measure.FreezeConfig{
		Trials: o.trials, Interval: o.interval, Timeout: o.timeout, Dir: deps.tempDir(),
		Rand: rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), 0x7a11)), //nolint:gosec // jitter, not security
		Progress: func(done int) {
			if done%100 == 0 {
				fmt.Fprintf(errOut, "  %d of %d\n", done, o.trials)
			}
		},
	})
	if err != nil {
		return fmt.Errorf("measure freezes: %w", err)
	}
	printFreezeReport(out, rep)
	if err := writeReport(errOut, o.out, rep); err != nil {
		return err
	}
	if rep.Freeze.Frozen == 0 {
		return errors.New("no process was frozen, so there is no latency")
	}
	return nil
}

func printFreezeReport(w io.Writer, r FreezeReport) {
	printRunInfo(w, r.RunInfo)
	f := r.Freeze
	fmt.Fprintf(w, "Freeze latency (kernel timestamp → confirmed frozen), %d of %d processes frozen\n", f.Frozen, f.Trials)
	if f.Frozen > 0 {
		printPercentiles(w, f.Percentiles)
	}
	fmt.Fprintf(w, "  frozen by: pid_suspend %d, SIGSTOP %d\n", f.Methods[respond.MethodSuspend], f.Methods[respond.MethodSignal])
	fmt.Fprintf(w, "  not frozen: %d exited first, %d with no event within %v, %d failed\n", f.Exited, f.Missed, f.Timeout, f.Failed)
	if f.Missed > 0 {
		fmt.Fprintf(w, "  of the %d missed events, %d came later and %d never did\n", f.Missed, len(f.Late), f.Missed-len(f.Late))
	}
	fmt.Fprintf(w, "  had read the file before being frozen: %d of %d\n", f.ReadFirst, f.Frozen)
	fmt.Fprintf(w, "  eslogger: %.0f lines/s over %.0f s\n", f.LinesPerSec, f.Seconds)
	if f.Note != "" {
		fmt.Fprintf(w, "  note: %s\n", f.Note)
	}
	const show = 5
	for _, why := range f.Failures[:min(show, len(f.Failures))] {
		fmt.Fprintf(w, "  failure: %s\n", why)
	}
	if more := len(f.Failures) - show; more > 0 {
		fmt.Fprintf(w, "  and %d more failures (all are in the --out report)\n", more)
	}
}
