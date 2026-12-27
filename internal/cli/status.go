package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"github.com/Mmolokii/trapline/internal/daemon"
	"github.com/Mmolokii/trapline/internal/ipc"
	"github.com/Mmolokii/trapline/internal/source"
)

type statusFunc func(ctx context.Context) (daemon.Status, error)

// errNotProtected makes the exit code say so. The reason is printed before.
var errNotProtected = errors.New("this Mac is not protected; trapline doctor says how to fix it")

func newStatusCommand(status statusFunc) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show whether this Mac is protected",
		Long: `Asks the daemon whether it would notice a touch of a decoy now. It exits with
an error if it wouldn't.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runStatus(cmd.Context(), cmd.OutOrStdout(), status, asJSON)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the daemon's answer as JSON")
	return cmd
}

func runStatus(ctx context.Context, w io.Writer, status statusFunc, asJSON bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	st, err := status(ctx)
	if err != nil && !errors.Is(err, ipc.ErrNotRunning) {
		return fmt.Errorf("it isn't known whether this Mac is protected: %w", err)
	}
	running := err == nil
	switch {
	case asJSON && !running:
		return err
	case asJSON:
		b, err := json.MarshalIndent(st, "", "  ")
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "%s\n", b)
	case !running:
		fmt.Fprintln(w, "NOT PROTECTED: the daemon isn't running")
	default:
		printStatus(w, st)
	}
	if !st.Protected {
		return errNotProtected
	}
	return nil
}

func printStatus(w io.Writer, st daemon.Status) {
	if st.Protected {
		fmt.Fprintln(w, "PROTECTED")
	} else {
		fmt.Fprintf(w, "NOT PROTECTED: %s\n", printable(whyNot(st)))
	}
	last := "none since the daemon started"
	if !st.LastDetection.IsZero() {
		last = st.LastDetection.Local().Format("2006-01-02 15:04:05") + " (see: sudo trapline logs)"
	}
	alerts := "shown on this Mac's screen"
	if !st.Agent {
		alerts = "not shown: no agent is connected"
	}
	fmt.Fprintf(w, `
Mode            %s
Decoy files     %d
Alerts          %s
Last detection  %s
Daemon          %s, since %s
`, printable(string(st.Mode)), st.Baits, alerts, last, printable(st.Version), st.Started.Local().Format("2006-01-02 15:04"))
	first := true
	for _, p := range st.Problems {
		text := problemText(p, st)
		if text == "" {
			continue
		}
		if first {
			fmt.Fprintln(w, "\nProblems (trapline doctor says how to fix them):")
			first = false
		}
		fmt.Fprintf(w, "  %s\n", printable(text))
	}
}

// whyNot is why a touch of a decoy would go unnoticed.
func whyNot(st daemon.Status) string {
	switch {
	case st.Source.State.Protecting():
		return "no decoys are planted"
	case st.Source.State == source.StateStarting:
		return "the daemon is starting"
	case st.Source.Reason == source.ReasonFDAMissing:
		return "Full Disk Access is missing"
	default:
		return fmt.Sprintf("no file events arrive (%s %s)", st.Source.State, st.Source.Reason)
	}
}

// problemText describes a problem, or is empty if the first line of the
// output has already said it.
func problemText(p daemon.Problem, st daemon.Status) string {
	switch p.Code {
	case daemon.ProblemSource:
		if !st.Source.State.Protecting() {
			return ""
		}
		return fmt.Sprintf("some file events may be missed: %s", st.Source.Detail)
	case daemon.ProblemNoBaits:
		if st.Source.State.Protecting() {
			return ""
		}
		return "no decoys are planted"
	case daemon.ProblemAgent:
		return "" // it has a line of its own
	case daemon.ProblemBacklog:
		return "incidents came faster than they could be dealt with in the last minute"
	default:
		return fmt.Sprintf("%s: %s", p.Code, p.Detail)
	}
}
