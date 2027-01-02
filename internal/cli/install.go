package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/Mmolokii/trapline/internal/audit"
	"github.com/Mmolokii/trapline/internal/bait"
	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/daemon"
	"github.com/Mmolokii/trapline/internal/install"
	"github.com/Mmolokii/trapline/internal/ipc"
	"github.com/Mmolokii/trapline/internal/platform/darwin"
	"github.com/Mmolokii/trapline/internal/source"
)

// installDeps are the parts of install and uninstall that touch the OS.
type installDeps struct {
	euid      func() int
	program   func() (string, error)
	installer install.Installer
	manifest  string
	baits     baitsDeps
	status    func(ctx context.Context) (daemon.Status, error)
	wait      time.Duration // how long the daemon gets to come up
}

func liveInstallDeps() installDeps {
	socket := ipc.Default()
	paths := install.Default()
	paths.State = []string{config.DefaultPath, bait.DefaultManifestPath, bait.DefaultCopiesPath, daemon.DefaultGrantFile, socket.Path, socket.Path + ".lock"}
	paths.LogFiles = append(daemonLog().Names(), audit.Default().Names()...)
	var session install.Launchd
	if uid, ok := darwin.ConsoleUser(); ok {
		session = darwin.NewUserLaunchd(uid)
	}
	return installDeps{
		euid:      os.Geteuid,
		program:   os.Executable,
		installer: install.Installer{Paths: paths, Launchd: darwin.NewLaunchd(), Session: session},
		manifest:  bait.DefaultManifestPath,
		baits:     liveBaitsDeps(),
		status:    askDaemon(socket),
		wait:      15 * time.Second,
	}
}

// askDaemon asks the daemon behind a socket for its status.
func askDaemon(socket ipc.Socket) statusFunc {
	return func(ctx context.Context) (st daemon.Status, err error) {
		c, err := socket.Dial(ctx)
		if err != nil {
			return st, err
		}
		defer func() { _ = c.Close() }()
		err = c.Call(ctx, daemon.MethodStatus, nil, &st)
		return st, err
	}
}

func newInstallCommand(deps installDeps) *cobra.Command {
	return &cobra.Command{
		Use:   "install",
		Short: "Run Trapline in the background, now and after every restart",
		Long: `Copies this program into a folder only root can change, and has launchd run
it as a daemon, and as an agent that shows alerts to whoever logs in. Run it
again to update an older version.

It plants no decoys: see trapline baits plant.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runInstall(cmd.Context(), cmd.OutOrStdout(), deps)
		},
	}
}

func runInstall(ctx context.Context, w io.Writer, deps installDeps) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if deps.euid() != 0 {
		return errNeedsRoot
	}
	path, err := deps.program()
	if err != nil {
		return err
	}
	f, err := os.Open(path) //nolint:gosec // G304: this program itself
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	errAgent := deps.installer.Install(f)
	if errAgent != nil && !errors.Is(errAgent, install.ErrAgent) {
		return errAgent
	}
	fmt.Fprintf(w, "Installed %s\n", deps.installer.Program)

	st, err := awaitDaemon(ctx, deps)
	if err != nil {
		return fmt.Errorf("it is installed, but the daemon doesn't answer: %w\nIts log is %s/%s", err, deps.installer.Logs, install.DaemonLog)
	}
	fmt.Fprintln(w, "The daemon is running.")
	if errAgent != nil {
		fmt.Fprintf(w, "\nAlerts won't appear until you log out and in again: %s\n", printable(errAgent.Error()))
	}
	if st.Source.Reason == source.ReasonFDAMissing {
		fmt.Fprintf(w, `
NOT PROTECTED: macOS doesn't let it see file activity yet.
  1. Open System Settings > Privacy & Security > Full Disk Access.
  2. Click +, press Command-Shift-G, and enter:
     %s
  3. Switch it on, and run this command again.
`, deps.installer.Program)
	}
	if st.Baits == 0 {
		fmt.Fprintln(w, "\nNo decoys are planted yet. To plant them: sudo trapline baits plant")
	}
	if st.Protected {
		fmt.Fprintf(w, "Watching %d decoy files.\n", st.Baits)
	}
	return nil
}

// awaitDaemon returns the daemon's status once it knows whether it can see
// events, or the last one it gave.
func awaitDaemon(ctx context.Context, deps installDeps) (daemon.Status, error) {
	ctx, cancel := context.WithTimeout(ctx, deps.wait)
	defer cancel()
	var last daemon.Status
	lastErr := errors.New("no answer")
	for {
		if st, err := deps.status(ctx); err == nil {
			last, lastErr = st, nil
			if st.Source.State != source.StateStarting {
				return last, nil
			}
		} else if ctx.Err() == nil {
			lastErr = err
		}
		select {
		case <-time.After(100 * time.Millisecond):
		case <-ctx.Done():
			return last, lastErr
		}
	}
}

func newUninstallCommand(deps installDeps) *cobra.Command {
	var purge bool
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Stop Trapline and remove it, the decoys included",
		Long: `Stops the daemon, removes every decoy, and removes everything Trapline
installed, its configuration included. Then it checks that each of them has
gone. The logs stay unless you use --purge.

Processes that are frozen stay frozen until you restart the Mac.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runUninstall(cmd.OutOrStdout(), deps, purge)
		},
	}
	cmd.Flags().BoolVar(&purge, "purge", false, "remove the logs too, with the record of every detection")
	return cmd
}

func runUninstall(w io.Writer, deps installDeps, purge bool) error {
	if deps.euid() != 0 {
		return errNeedsRoot
	}
	removed, errBaits := deps.installer.Uninstall(purge, func() error { return removeAllBaits(w, deps) }, deps.manifest)
	if removed == nil && errBaits != nil {
		return errBaits // nothing was done
	}
	fmt.Fprintln(w)
	left := 0
	for _, r := range removed {
		switch {
		case r.Err != nil:
			left++
			fmt.Fprintf(w, "still there  %s (%v)\n", r.Path, r.Err)
		case r.Found:
			fmt.Fprintf(w, "removed      %s\n", r.Path)
		}
	}
	if !purge {
		fmt.Fprintf(w, "\nThe logs are still in %s. To remove them too: --purge\n", deps.installer.Logs)
	}
	if errBaits != nil {
		return fmt.Errorf("not every decoy could be removed, so the list of them stays in %s: %w", deps.manifest, errBaits)
	}
	if left > 0 {
		return fmt.Errorf("%d path(s) could not be removed", left)
	}
	fmt.Fprintln(w, "\nTrapline is uninstalled.")
	return nil
}

// removeAllBaits removes the decoys of the user they were planted for,
// whoever runs uninstall.
func removeAllBaits(w io.Writer, deps installDeps) error {
	b := deps.baits
	m, err := bait.LoadManifest(b.manifestPath, b.manifestOwner)
	if err != nil {
		return err
	}
	b.target = func(int) (targetUser, error) { return targetUser{Home: m.Home, UID: m.UID}, nil }
	// A broken configuration must not keep the decoys on the disk.
	b.loadConfig = func() (config.Config, error) { return config.Default(), nil }
	return runBaitsRemove(w, b)
}
