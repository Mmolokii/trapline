package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/Mmolokii/trapline/internal/audit"
	"github.com/Mmolokii/trapline/internal/event"
)

type logsOptions struct {
	since, until, bait, process string
	json                        bool
}

func newLogsCommand(files audit.Files, now func() time.Time) *cobra.Command {
	var o logsOptions
	cmd := &cobra.Command{
		Use:   "logs",
		Short: "Show what touched the decoys, and what Trapline did about it",
		Long: `Shows the audit log, oldest first: one line per detection and one per
action. Filters combine; a record must match all of them.

Times are a duration before now (90m, 24h, 7d), a local date or time
(2026-12-26, "2026-12-26 19:04") or RFC 3339.

The log is only readable by root, so run this with sudo.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runLogs(cmd.OutOrStdout(), cmd.ErrOrStderr(), files, now(), o)
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&o.since, "since", "", "only records from this time on")
	fl.StringVar(&o.until, "until", "", "only records before this time")
	fl.StringVar(&o.bait, "bait", "", "only this decoy or category (exodus, wallet), or paths containing this text (copies of a decoy included)")
	fl.StringVar(&o.process, "process", "", "only this PID or team ID, or signing IDs and executables containing this text")
	fl.BoolVar(&o.json, "json", false, "print the records as JSON Lines, for jq")
	return cmd
}

func runLogs(w, errw io.Writer, files audit.Files, now time.Time, o logsOptions) error {
	since, err := parseWhen(o.since, now)
	if err != nil {
		return fmt.Errorf("--since: %w", err)
	}
	until, err := parseWhen(o.until, now)
	if err != nil {
		return fmt.Errorf("--until: %w", err)
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	shown := 0
	skipped, err := files.Read(func(r audit.Record, line []byte) error {
		if !since.IsZero() && r.Time.Before(since) || !until.IsZero() && !r.Time.Before(until) ||
			!matchesBait(r, o.bait) || !matchesProcess(r.Process, o.process) {
			return nil
		}
		shown++
		if o.json {
			_, err := fmt.Fprintf(w, "%s\n", line)
			return err
		}
		if shown == 1 {
			fmt.Fprintln(tw, "TIME\tINCIDENT\tEVENT\tRESULT\tDECOY\tPROCESS\tDETAIL")
		}
		_, err := fmt.Fprintln(tw, row(r))
		return err
	})
	if ferr := tw.Flush(); err == nil {
		err = ferr
	}
	switch {
	case errors.Is(err, fs.ErrPermission):
		return errNeedsRoot
	case errors.Is(err, fs.ErrNotExist):
		fmt.Fprintf(errw, "Nothing has been recorded yet: there is no log at %s.\n", files.Path)
		return nil
	case err != nil:
		return err
	}
	if skipped > 0 {
		fmt.Fprintf(errw, "%d line(s) couldn't be read and were skipped. A crash while writing leaves one.\n", skipped)
	}
	if shown == 0 {
		fmt.Fprintln(errw, "No matching records.")
	}
	return nil
}

// row is a record as tab-separated columns.
func row(r audit.Record) string {
	var what, result, detail string
	switch {
	case r.Detection != nil:
		what, detail = "touched ("+r.Detection.Kind+")", r.Bait
		if r.Detection.Origin != "" {
			detail += ", a copy of " + r.Detection.Origin
		}
		if r.Detection.DestPath != "" {
			detail += " to " + r.Detection.DestPath
		}
		if t := r.Detection.Target; t != nil {
			what = "tampered (" + r.Detection.Kind + ")"
			detail = fmt.Sprintf("tried to wake frozen PID %d (%s)", t.PID, r.Bait)
		}
		if r.Decision != nil {
			result = string(r.Decision.Action)
			detail += "; " + r.Decision.Reason
		}
	case r.Action != nil:
		what, result = r.Action.Type, string(r.Action.Status)
		detail = fmt.Sprintf("%.1f ms after the touch", r.Action.LatencyMS)
		if r.Action.Requested {
			detail = "asked for with trapline " + r.Action.Type
		}
		if r.Action.Method != "" {
			detail = string(r.Action.Method) + ", " + detail
		}
		if r.Action.Reason != "" {
			detail += "; " + r.Action.Reason
		}
	}
	id := r.ID
	if len(id) > 8 {
		id = id[:8]
	}
	cols := []string{
		r.Time.Local().Format("2006-01-02 15:04:05.000"), id, what, result, r.Category + "/" + r.Decoy,
		fmt.Sprintf("%s (PID %d)", filepath.Base(r.Process.Executable), r.Process.PID), detail,
	}
	for i := range cols {
		cols[i] = printable(cols[i])
	}
	return strings.Join(cols, "\t")
}

// printable escapes what a terminal could act on, and tabs and newlines. An
// attacker chooses their own file names.
func printable(s string) string {
	var b strings.Builder
	for _, c := range s {
		if unicode.IsPrint(c) {
			b.WriteRune(c)
		} else {
			q := strconv.QuoteRuneToASCII(c)
			b.WriteString(q[1 : len(q)-1])
		}
	}
	return b.String()
}

func contains(s, sub string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(sub))
}

func matchesBait(r audit.Record, f string) bool {
	return f == "" || strings.EqualFold(r.Category, f) || strings.EqualFold(r.Decoy, f) || contains(r.Bait, f) ||
		r.Detection != nil && contains(r.Detection.Origin, f)
}

func matchesProcess(p event.Process, f string) bool {
	if pid, err := strconv.Atoi(f); err == nil {
		// Exact, but malware can call itself 4242 too.
		return p.PID == pid || p.TeamID == f || filepath.Base(p.Executable) == f
	}
	return f == "" || strings.EqualFold(p.TeamID, f) || contains(p.SigningID, f) || contains(p.Executable, f)
}

// parseWhen reads a duration before now, a local date or time, or RFC 3339.
// An empty string is the zero time.
func parseWhen(s string, now time.Time) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if days, ok := strings.CutSuffix(s, "d"); ok {
		if n, err := strconv.Atoi(days); err == nil && n >= 0 {
			return now.AddDate(0, 0, -n), nil
		}
	}
	if d, err := time.ParseDuration(s); err == nil && d >= 0 {
		return now.Add(-d), nil
	}
	for _, layout := range []string{time.DateOnly, "2006-01-02 15:04", time.DateTime, time.RFC3339} {
		if t, err := time.ParseInLocation(layout, s, now.Location()); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("%q is not a duration (24h, 7d), a date (2026-12-26) or a time (\"2026-12-26 19:04\")", s)
}
