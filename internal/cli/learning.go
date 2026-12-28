package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Mmolokii/trapline/internal/audit"
	"github.com/Mmolokii/trapline/internal/learning"
	"github.com/Mmolokii/trapline/internal/policy"
)

func newLearningCommand(files audit.Files, now func() time.Time) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "learning",
		Short: "See what enforcing mode would freeze",
		Args:  cobra.NoArgs,
	}
	var since string
	var asJSON bool
	report := &cobra.Command{
		Use:   "report",
		Short: "Sum up which programs touched the decoys, and what is known about each",
		Long: `Lists every program that touched a decoy and isn't allowed, from the audit
log. In enforcing mode each of them would be frozen. Programs are told apart by
their code signature, never by name or path.

A program that is signed isn't therefore safe: only allow one you know.

The log is only readable by root, so run this with sudo.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runLearningReport(cmd.OutOrStdout(), cmd.ErrOrStderr(), files, now(), since, asJSON)
		},
	}
	report.Flags().StringVar(&since, "since", "7d", "only touches from this time on: a duration before now (24h, 7d), a date or a time")
	report.Flags().BoolVar(&asJSON, "json", false, "print one program per line as JSON, for jq")
	cmd.AddCommand(report)
	return cmd
}

func runLearningReport(w, errw io.Writer, files audit.Files, now time.Time, since string, asJSON bool) error {
	from, err := parseWhen(since, now)
	if err != nil {
		return fmt.Errorf("--since: %w", err)
	}
	r, err := learning.Build(files, from, policy.DefaultAllowlist())
	switch {
	case errors.Is(err, fs.ErrPermission):
		return errNeedsRoot
	case errors.Is(err, fs.ErrNotExist):
		fmt.Fprintf(errw, "Nothing has been recorded yet: there is no log at %s.\n", files.Path)
		return nil
	case err != nil:
		return err
	}
	if r.Skipped > 0 {
		fmt.Fprintf(errw, "%d line(s) of the log couldn't be read and were skipped, so something may be missing here.\n", r.Skipped)
	}
	if asJSON {
		for _, p := range r.Programs {
			line, err := audit.EncodeLine(p)
			if err != nil {
				return err
			}
			if _, err := w.Write(line); err != nil {
				return err
			}
		}
		return nil
	}
	printLearningReport(w, r, from)
	return nil
}

var adviceTitles = map[learning.Advice]string{
	learning.Investigate: "Look into these first",
	learning.Interpreter: "Shells and interpreters: find out which script it was",
	learning.Review:      "Signed software: allow only what you know",
}

func printLearningReport(w io.Writer, r learning.Report, from time.Time) {
	period := ""
	if !from.IsZero() {
		period = " since " + from.Local().Format("2006-01-02 15:04")
	}
	if len(r.Programs) == 0 {
		fmt.Fprintf(w, "No program that isn't allowed touched a decoy%s.\n", period)
	} else {
		fmt.Fprintf(w, "Programs that touched a decoy%s and aren't allowed: %d.\nEnforcing mode would freeze them, except for decoys that only ever alert.\n", period, len(r.Programs))
	}
	var title learning.Advice
	for _, p := range r.Programs {
		if p.Advice != title {
			title = p.Advice
			fmt.Fprintf(w, "\n%s\n", adviceTitles[title])
		}
		fmt.Fprintln(w)
		printProgram(w, p)
	}
	if len(r.Programs) > 0 {
		fmt.Fprintln(w, "\nThere is no command to allow a program yet, so stay in learning mode if you need one of these.")
	}
	if r.Allowed > 0 {
		fmt.Fprintf(w, "\nNot listed: %d touch(es) by programs that are allowed, such as Spotlight.\n", r.Allowed)
	}
}

func printProgram(w io.Writer, p learning.Program) {
	fmt.Fprintf(w, "  %s\n", printable(who(p)))
	line := func(name, value string) { fmt.Fprintf(w, "    %-8s %s\n", name, printable(value)) }
	line("path", p.Executable)
	touched := "no decoy"
	if p.Touches > 0 {
		var kinds []string
		for _, k := range p.KindNames() {
			kinds = append(kinds, fmt.Sprintf("%s %d", k, p.Kinds[k]))
		}
		touched = fmt.Sprintf("%d time(s) (%s): %s", p.Touches, strings.Join(kinds, ", "), strings.Join(p.DecoyNames(), ", "))
	}
	line("touched", touched)
	when := p.Last.Local().Format("2006-01-02 15:04")
	if first := p.First.Local().Format("2006-01-02 15:04"); first != when {
		when = first + " to " + when
	}
	line("when", when)
	if p.Freezes > 0 {
		line("frozen", fmt.Sprintf("Trapline decided to freeze it %d time(s)", p.Freezes))
	}
	line("note", p.Reason)
}

// who names a program by its signature.
func who(p learning.Program) string {
	switch {
	case p.SigningID == "":
		return "unsigned program"
	case !p.SignatureValid:
		return p.SigningID + " (signature not valid)"
	case p.PlatformBinary:
		return p.SigningID + " (part of macOS)"
	case p.TeamID != "":
		return p.SigningID + " (signed by team " + p.TeamID + ")"
	}
	return p.SigningID + " (ad-hoc signed, build " + p.CDHash + ")"
}
