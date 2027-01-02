package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"github.com/Mmolokii/trapline/internal/daemon"
	"github.com/Mmolokii/trapline/internal/ipc"
	"github.com/Mmolokii/trapline/internal/respond"
)

// actFunc asks the daemon to do something about an incident.
type actFunc func(ctx context.Context, method, incident string) (daemon.Acted, error)

func askToAct(socket ipc.Socket) actFunc {
	return func(ctx context.Context, method, incident string) (a daemon.Acted, err error) {
		c, err := socket.Dial(ctx)
		if err != nil {
			return a, err
		}
		defer func() { _ = c.Close() }()
		err = c.Call(ctx, method, daemon.IncidentParams{Incident: incident}, &a)
		return a, err
	}
}

func newResumeCommand(act actFunc) *cobra.Command {
	return &cobra.Command{
		Use:   "resume <incident>",
		Short: "Let a frozen program run again",
		Long: `Lets every process run again that was frozen for an incident. Its ID is in
sudo trapline logs. The start of it, as shown there, is enough.

A parent that was already frozen for an earlier incident stays frozen: resume
that one too.

Only do this if you know the program. It carries on where it was stopped, and
Trapline may freeze it again if it touches another decoy.

Needs root, so that malware running as you can't resume itself.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAct(cmd.Context(), cmd.OutOrStdout(), act, daemon.MethodResume, args[0])
		},
	}
}

func newKillCommand(act actFunc) *cobra.Command {
	return &cobra.Command{
		Use:   "kill <incident>",
		Short: "End the program that touched a decoy",
		Long: `Ends the process that touched the decoy, frozen or not, and every other one
that was frozen for the incident. Its ID is in sudo trapline logs. The start of
it, as shown there, is enough.

After the daemon has restarted, it only knows the processes that are still
frozen.

What the program hadn't saved is lost. Its files stay where they are, so it can
be started again.

Needs root.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAct(cmd.Context(), cmd.OutOrStdout(), act, daemon.MethodKill, args[0])
		},
	}
}

func runAct(ctx context.Context, w io.Writer, act actFunc, method, incident string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	a, err := act(ctx, method, incident)
	var refused *ipc.Error
	switch {
	case errors.As(err, &refused) && refused.Code == ipc.CodeForbidden:
		return errNeedsRoot
	case errors.As(err, &refused) && refused.Code == ipc.CodeNotFound:
		return fmt.Errorf("%w; sudo trapline logs lists them all", err)
	case err != nil:
		return err
	case len(a.Processes) == 0:
		return fmt.Errorf("nothing is frozen for incident %s; if its program is, that was for an earlier one (see sudo trapline logs)", printable(incident))
	}
	done, failed := "Resumed", "resume"
	if method == daemon.MethodKill {
		done, failed = "Ended", "end"
	}
	ok := true
	for _, p := range a.Processes {
		name := fmt.Sprintf("%s (PID %d)", printable(p.Executable), p.PID)
		switch p.Status {
		case respond.StatusDone:
			fmt.Fprintf(w, "%s %s.\n", done, name)
		case respond.StatusExited:
			if p.PIDInUse {
				ok = false
				fmt.Fprintf(w, "Couldn't %s %s: that PID is another program now. It may be the same one, which replaced itself: see ps -p %d.\n", failed, name, p.PID)
				break
			}
			fmt.Fprintf(w, "%s has already exited.\n", name)
		default:
			ok = false
			fmt.Fprintf(w, "Couldn't %s %s: %s.\n", failed, name, printable(p.Reason))
		}
	}
	if !ok {
		return fmt.Errorf("couldn't %s every process", failed)
	}
	return nil
}
