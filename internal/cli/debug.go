package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/source"
	"github.com/Mmolokii/trapline/internal/source/eslogger"
)

// debugDeps are the parts of `debug events` that touch the OS, swapped out
// in tests.
type debugDeps struct {
	euid  func() int
	start func(ctx context.Context, cfg eslogger.Config) (source.Source, error)
	// healthEvery is how often the command checks the source's health.
	healthEvery time.Duration
	// terminalApp names the app the command was probably run from, for the
	// Full Disk Access hint ("" if unknown). Called only on that failure.
	terminalApp func() string
}

func liveDebugDeps() debugDeps {
	return debugDeps{
		euid: os.Geteuid,
		start: func(ctx context.Context, cfg eslogger.Config) (source.Source, error) {
			return eslogger.Start(ctx, cfg)
		},
		healthEvery: 250 * time.Millisecond,
		terminalApp: func() string {
			if app := appAncestor(os.Getppid(), psParent); app != "" {
				return app
			}
			// sudo usually clears TERM_PROGRAM, so this is only a fallback.
			return os.Getenv("TERM_PROGRAM")
		},
	}
}

// appAncestor walks up from pid to the first process whose executable lives
// in an app bundle and returns that bundle's outermost .app name: the app
// macOS most likely holds responsible for TCC (Full Disk Access) checks.
// Terminal.app runs login and the shell directly; apps such as VS Code run
// their terminal inside a nested helper app, hence "outermost".
func appAncestor(pid int, parent func(pid int) (ppid int, exe string, err error)) string {
	for i := 0; i < 32 && pid > 1; i++ {
		ppid, exe, err := parent(pid)
		if err != nil {
			return ""
		}
		if i := strings.Index(exe, ".app/"); i >= 0 {
			return path.Base(exe[:i+len(".app")])
		}
		pid = ppid
	}
	return ""
}

// psParent returns a process's parent PID and executable path using ps(1).
func psParent(pid int) (int, string, error) {
	out, err := exec.Command("/bin/ps", "-o", "ppid=,comm=", "-p", strconv.Itoa(pid)).Output() //nolint:gosec,noctx // fixed binary, numeric argument
	if err != nil {
		return 0, "", err
	}
	fields := strings.Fields(string(out))
	if len(fields) < 2 {
		return 0, "", fmt.Errorf("unexpected ps output %q", out)
	}
	ppid, err := strconv.Atoi(fields[0])
	if err != nil {
		return 0, "", err
	}
	exe := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(out)), fields[0]))
	return ppid, exe, nil
}

func newDebugCommand(deps debugDeps) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "debug",
		Short: "Developer tools for looking at what Trapline sees",
	}
	cmd.AddCommand(newDebugEventsCommand(deps))
	cmd.AddCommand(newDebugMeasureCommand(liveMeasureDeps()))
	cmd.AddCommand(newDebugMeasureFreezeCommand(liveMeasureDeps()))
	cmd.AddCommand(newDebugLoadCommand())
	cmd.AddCommand(newDebugAppsCommand(liveAppsDeps()))
	return cmd
}

func newDebugEventsCommand(deps debugDeps) *cobra.Command {
	var (
		paths   []string
		asJSON  bool
		verbose bool
	)
	cmd := &cobra.Command{
		Use:   "events --path <file> [--path <file>...]",
		Short: "Print live file events for the given paths",
		Long: `Runs eslogger and prints every event on the given files (or on any file
with the same name, such as a hard link or a copy) until interrupted.

Needs root, and Full Disk Access for the app you run it from (the
terminal, not sudo). Example:

  sudo trapline debug events --path ~/Documents/wallet.dat`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if len(paths) == 0 {
				return errors.New("give at least one --path")
			}
			return runDebugEvents(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), deps, debugOptions{paths: paths, json: asJSON, verbose: verbose})
		},
	}
	cmd.Flags().StringArrayVar(&paths, "path", nil, "file to watch (repeatable)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print each decoded event as JSON")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "also show the event source's own logs (eslogger starts, exits, restarts)")
	return cmd
}

type debugOptions struct {
	paths   []string
	json    bool
	verbose bool
}

// errWatchFailed is returned when the event source can't run; the details
// have already been printed.
var errWatchFailed = errors.New("watching failed")

func runDebugEvents(ctx context.Context, out, errOut io.Writer, deps debugDeps, opts debugOptions) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if deps.euid() != 0 {
		return fmt.Errorf("eslogger needs root; run: sudo trapline debug events %s", quotePaths(opts.paths))
	}
	watched, err := canonicalPaths(opts.paths)
	if err != nil {
		return err
	}
	names := map[string]bool{}
	for _, p := range watched {
		names[path.Base(p)] = true
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The source's lifecycle logs duplicate the explanations printed below,
	// so they're only shown with --verbose.
	logger := slog.New(slog.DiscardHandler)
	if opts.verbose {
		logger = slog.New(slog.NewTextHandler(errOut, nil))
	}
	src, err := deps.start(ctx, eslogger.Config{Keep: eslogger.NewPrefilter(true, watched...).Keep, Logger: logger})
	if err != nil {
		return err
	}
	defer src.Close()

	enc := json.NewEncoder(out)
	tick := time.NewTicker(deps.healthEvery)
	defer tick.Stop()
	announced := false
	for {
		select {
		case <-ctx.Done():
			return nil
		case e, ok := <-src.Events():
			if !ok {
				return reportStopped(errOut, src.Health(), deps.terminalApp)
			}
			if !concerns(e, names) {
				continue
			}
			if opts.json {
				if err := enc.Encode(e); err != nil {
					return err
				}
			} else if _, err := fmt.Fprintln(out, formatEvent(e, time.Local)); err != nil {
				return err
			}
		case <-tick.C:
			h := src.Health()
			switch {
			case h.State == source.StateFailed:
				return reportFailure(errOut, h, deps.terminalApp)
			case h.State.Protecting() && !announced:
				announced = true
				fmt.Fprintf(errOut, "Watching %d path(s) (and same-named copies). Press Ctrl-C to stop.\n", len(watched))
			}
		}
	}
}

// concerns reports whether e is on a watched name. The prefilter also passes
// process events (signal, proc_suspend_resume) and look-alike lines; only
// file events on a watched name are printed.
func concerns(e event.Event, names map[string]bool) bool {
	for _, p := range e.Paths() {
		if names[path.Base(p)] {
			return true
		}
	}
	return false
}

// formatEvent renders one event on one line: time (in loc; --json has the
// full timestamp), op (with access for opens), pid, signing ID, team ID,
// path(s).
func formatEvent(e event.Event, loc *time.Location) string {
	op := e.Op.String()
	switch {
	case e.Op == event.OpOpen:
		op += "(" + e.Access.String() + ")"
	case e.Op == event.OpClose && e.Modified:
		op += "(modified)"
	}
	signing, team := orDash(e.Process.SigningID), orDash(e.Process.TeamID)
	line := fmt.Sprintf("%s %-15s pid=%-6d signing=%s team=%s %s",
		e.Time.In(loc).Format("15:04:05.000"), op, e.Process.PID, signing, team, e.File.Path)
	if e.DestPath != "" {
		line += " -> " + e.DestPath
	}
	return line
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func reportFailure(w io.Writer, h source.Health, terminalApp func() string) error {
	fmt.Fprintf(w, "eslogger can't run: %s\n", h.Detail)
	switch h.Reason {
	case source.ReasonFDAMissing:
		app := "your terminal app"
		if name := terminalApp(); name != "" {
			app = fmt.Sprintf("the app you ran this from, probably %q", name)
		}
		fmt.Fprintf(w, `
macOS checks the app you ran this from, not sudo or root. Give Full Disk
Access to %s:
  System Settings > Privacy & Security > Full Disk Access
Then quit and reopen the terminal app and run this again.
`, app)
	case source.ReasonNotRoot:
		fmt.Fprintln(w, "\nRun it with sudo.")
	case source.ReasonUnknownEvent:
		fmt.Fprintln(w, "\nThis macOS's eslogger doesn't know an event Trapline subscribes to; please report it with `sw_vers` output.")
	}
	return errWatchFailed
}

func reportStopped(w io.Writer, h source.Health, terminalApp func() string) error {
	if h.State == source.StateFailed {
		return reportFailure(w, h, terminalApp)
	}
	return nil
}

// canonicalPaths makes each path absolute and canonical, and also adds its
// symlink-resolved form when that differs, so ~/Desktop through a symlink
// still matches what the kernel reports.
func canonicalPaths(raw []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if c := event.CanonicalPath(p); c != "" && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	for _, p := range raw {
		if strings.TrimSpace(p) == "" {
			return nil, errors.New("--path can't be empty")
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, err
		}
		add(abs)
		if real, err := filepath.EvalSymlinks(abs); err == nil {
			add(real)
		}
	}
	return out, nil
}

func quotePaths(paths []string) string {
	parts := make([]string, 0, len(paths))
	for _, p := range paths {
		parts = append(parts, "--path "+shellQuote(p))
	}
	return strings.Join(parts, " ")
}

// shellQuote returns s unchanged if it's made only of characters a shell
// leaves alone, and single-quoted otherwise.
func shellQuote(s string) string {
	safe := func(r rune) bool {
		return r == '/' || r == '.' || r == '-' || r == '_' || r == '~' ||
			(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
	}
	if s != "" && strings.IndexFunc(s, func(r rune) bool { return !safe(r) }) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
