package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Mmolokii/trapline/internal/bait"
	"github.com/Mmolokii/trapline/internal/doctor"
	"github.com/Mmolokii/trapline/internal/ipc"
	"github.com/Mmolokii/trapline/internal/platform/darwin"
	"github.com/Mmolokii/trapline/internal/version"
)

// fullDiskAccessPane is that page of System Settings.
const fullDiskAccessPane = "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"

// doctorDeps are the parts of doctor that touch the OS.
type doctorDeps struct {
	options func() doctor.Options
	// openPane opens a page of System Settings. It is nil if nobody is
	// there to see it.
	openPane func(ctx context.Context, url string) error
}

func liveDoctorDeps() doctorDeps {
	d := doctorDeps{options: liveDoctorOptions}
	if fi, err := os.Stdout.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		d.openPane = func(ctx context.Context, url string) error {
			return exec.CommandContext(ctx, "/usr/bin/open", url).Run() //nolint:gosec // G204: a constant
		}
	}
	return d
}

func liveDoctorOptions() doctor.Options {
	in, baits := liveInstallDeps(), liveBaitsDeps()
	build := ""
	if me, err := (darwin.Control{}).Inspect(os.Getpid()); err == nil && me.Process.Hardened { // otherwise the daemon doesn't know it
		build = me.Process.CDHash
	}
	return doctor.Options{
		Installer:  in.installer,
		Socket:     ipc.Default(),
		Status:     in.status,
		LoadConfig: func() error { _, err := baits.loadConfig(); return err },
		Baits:      func() ([]bait.CheckResult, error) { return checkBaits(baits.manifestPath, baits.manifestOwner) },
		Version:    version.Get().Version,
		Build:      build,
	}
}

// checkBaits looks at every planted path, whoever they were planted for.
func checkBaits(manifest string, owner int) ([]bait.CheckResult, error) {
	m, err := bait.LoadManifest(manifest, owner)
	if err != nil || len(m.Baits) == 0 {
		return nil, err
	}
	return bait.Writer{Home: m.Home, UID: m.UID}.Check(m.Entries()), nil
}

func newDoctorCommand(deps doctorDeps) *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Find out why Trapline isn't protecting this Mac",
		Long: `Checks the installation, the daemon, Full Disk Access, the event source and
the decoys, and says how to fix what is wrong. It changes nothing. If Full
Disk Access is missing, it opens that page of System Settings.

Run it with sudo to check the decoys too. It exits with an error if a check
failed.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runDoctor(cmd.Context(), cmd.OutOrStdout(), deps)
		},
	}
}

func runDoctor(ctx context.Context, w io.Writer, deps doctorDeps) error {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	count := map[doctor.State]int{}
	pane := false
	for _, c := range doctor.Run(ctx, deps.options()) {
		count[c.State]++
		pane = pane || c.FullDiskAccess
		fmt.Fprintf(w, "%-8s %s: %s\n", c.State, c.Name, indent(tame(c.Detail)))
		if c.Fix != "" {
			fmt.Fprintf(w, "         -> %s\n", indent(c.Fix))
		}
	}
	fmt.Fprintln(w)
	if pane {
		if deps.openPane == nil || deps.openPane(ctx, fullDiskAccessPane) != nil {
			fmt.Fprintf(w, "To open that page of System Settings: open '%s'\n", fullDiskAccessPane)
		} else {
			fmt.Fprintln(w, "That page of System Settings is open now.")
		}
	}
	if n := count[doctor.Fail]; n > 0 {
		return fmt.Errorf("%d check(s) failed", n)
	}
	switch warnings, skipped := count[doctor.Warn], count[doctor.Skipped]; {
	case warnings+skipped > 0:
		fmt.Fprintf(w, "Nothing failed, but there are %d warning(s), and %d check(s) were skipped.\n", warnings, skipped)
	default:
		fmt.Fprintln(w, "Everything is in order.")
	}
	return nil
}

func indent(s string) string { return strings.ReplaceAll(s, "\n", "\n            ") }

// tame keeps text from elsewhere from controlling the terminal. Unlike
// printable, it keeps line breaks, which doctor's own lists have.
func tame(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = printable(l)
	}
	return strings.Join(lines, "\n")
}
