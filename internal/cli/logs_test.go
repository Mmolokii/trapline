package cli

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/audit"
	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/policy"
	"github.com/Mmolokii/trapline/internal/respond"
)

var logsNow = time.Date(2026, 12, 26, 19, 0, 0, 0, time.Local)

// logsFixture has a wallet detection and its freeze three hours ago, and an
// env detection ten minutes ago.
func logsFixture(t *testing.T) audit.Files {
	t.Helper()
	f := audit.Files{Path: filepath.Join(t.TempDir(), "log", "audit.jsonl"), MaxSize: 1 << 20, Keep: 2, Owner: os.Getuid()}
	l, err := f.Open(slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	wallet := detect.Incident{
		ID: "aaaaaaaa11111111", Time: logsNow.Add(-3 * time.Hour), Category: "wallet", Decoy: "exodus", Bait: "/Users/test/seed.seco", Kind: "copy", DestPath: "/private/tmp/out",
		Process: event.Process{PID: 42, Executable: "/private/tmp/e\x1b[2Jvil", SigningID: "a.out"},
	}
	env := detect.Incident{
		ID: "bbbbbbbb22222222", Time: logsNow.Add(-10 * time.Minute), Category: "env", Decoy: "dotenv", Bait: "/Users/test/copy", Origin: "/Users/test/.env", Kind: "read",
		Process: event.Process{PID: 420, Executable: "/Applications/Ed.app/4242", SigningID: "com.example.Ed", TeamID: "EXAMPLE123", CDHash: "1111111111111111111111111111111111111111", SignatureValid: true},
	}
	for _, r := range []audit.Record{
		audit.NewDetection(wallet, policy.Decision{Action: policy.ActionFreeze, Reason: "unsigned"}),
		audit.NewAction(wallet, respond.Outcome{Action: "freeze", Process: wallet.Process, Status: respond.StatusDone, Method: respond.MethodSuspend, At: wallet.Time.Add(12 * time.Millisecond), Reason: "note"}),
		audit.NewDetection(env, policy.Decision{Action: policy.ActionAlert, Reason: "alert only"}),
	} {
		if err := l.Append(r); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func TestLogsTable(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := runLogs(&out, &errOut, logsFixture(t), logsNow, logsOptions{}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 || errOut.Len() != 0 {
		t.Fatalf("output:\n%s%s", out.String(), errOut.String())
	}
	for i, wants := range [][]string{
		{"TIME", "INCIDENT", "EVENT", "RESULT", "DECOY", "PROCESS", "DETAIL"},
		{"2026-12-26 16:00:00.000", "aaaaaaaa ", "touched (copy)", "freeze", "wallet/exodus", `e\x1b[2Jvil (PID 42)`, "/Users/test/seed.seco to /private/tmp/out; unsigned"},
		{"2026-12-26 16:00:00.012", "aaaaaaaa ", "freeze", "done", "pid_suspend, 12.0 ms after the touch; note"},
		{"2026-12-26 18:50:00.000", "bbbbbbbb ", "touched (read)", "alert", "env/dotenv", "4242 (PID 420)", "/Users/test/copy, a copy of /Users/test/.env; alert only"},
	} {
		for _, w := range wants {
			if !strings.Contains(lines[i], w) {
				t.Errorf("line %d misses %q: %s", i, w, lines[i])
			}
		}
	}
}

func TestLogsShowsRequests(t *testing.T) {
	r := audit.NewRequested(audit.Record{ID: "aaaaaaaa11111111"}, respond.Outcome{Action: "resume", Status: respond.StatusDone, At: logsNow})
	if got := row(r); !strings.Contains(got, "asked for with trapline resume") || strings.Contains(got, "after the touch") {
		t.Errorf("row: %s", got)
	}
}

func TestLogsShowsTampering(t *testing.T) {
	r := audit.NewDetection(detect.Incident{
		ID: "c", Time: logsNow, Category: "tamper", Decoy: "frozen-process", Bait: "/private/tmp/evil", Kind: "unfreeze",
		Process: event.Process{PID: 7, Executable: "/bin/kill"}, Target: &event.Process{PID: 42},
	}, policy.Decision{Action: policy.ActionAlert, Reason: "why"})
	for _, w := range []string{"tampered (unfreeze)", "alert", "tamper/frozen-process", "kill (PID 7)", "tried to wake frozen PID 42 (/private/tmp/evil); why"} {
		if got := row(r); !strings.Contains(got, w) {
			t.Errorf("row misses %q: %s", w, got)
		}
	}
}

func TestLogsFilters(t *testing.T) {
	f := logsFixture(t)
	for name, tc := range map[string]struct {
		o    logsOptions
		want int
	}{
		"none":                  {logsOptions{}, 3},
		"since a duration":      {logsOptions{since: "1h"}, 1},
		"since is inclusive":    {logsOptions{since: "3h"}, 3},
		"since days":            {logsOptions{since: "1d"}, 3},
		"since a local time":    {logsOptions{since: "2026-12-26 18:00"}, 1},
		"since a date":          {logsOptions{since: "2026-12-27"}, 0},
		"until is exclusive":    {logsOptions{until: "2026-12-26 16:00"}, 0},
		"until":                 {logsOptions{until: "1h"}, 2},
		"between":               {logsOptions{since: "4h", until: "2h"}, 2},
		"category":              {logsOptions{bait: "Wallet"}, 2},
		"decoy":                 {logsOptions{bait: "dotenv"}, 1},
		"part of the path":      {logsOptions{bait: "SEED"}, 2},
		"PID is exact":          {logsOptions{process: "42"}, 2},
		"numeric executable":    {logsOptions{process: "4242"}, 1},
		"path of the original":  {logsOptions{bait: "/.env"}, 1},
		"signing ID":            {logsOptions{process: "example.ed"}, 1},
		"team ID":               {logsOptions{process: "example123"}, 1},
		"part of a team ID":     {logsOptions{process: "example12"}, 0},
		"executable":            {logsOptions{process: "/private/tmp"}, 2},
		"all must match":        {logsOptions{bait: "wallet", process: "420"}, 0},
		"nothing matches bait":  {logsOptions{bait: "opera"}, 0},
		"nothing matches a PID": {logsOptions{process: "4"}, 0},
	} {
		var out, errOut bytes.Buffer
		tc.o.json = true
		if err := runLogs(&out, &errOut, f, logsNow, tc.o); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if n := strings.Count(out.String(), "\n"); n != tc.want {
			t.Errorf("%s: %d records, want %d", name, n, tc.want)
		}
		if none := strings.Contains(errOut.String(), "No matching records"); none != (tc.want == 0) {
			t.Errorf("%s: stderr %q", name, errOut.String())
		}
	}
}

func TestLogsJSONIsTheLogItself(t *testing.T) {
	f := logsFixture(t)
	var out bytes.Buffer
	if err := runLogs(&out, &bytes.Buffer{}, f, logsNow, logsOptions{json: true}); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(f.Path); !bytes.Equal(raw, out.Bytes()) {
		t.Errorf("got\n%s\nwant\n%s", out.Bytes(), raw)
	}
}

func TestLogsReportsProblems(t *testing.T) {
	f := logsFixture(t)
	raw, _ := os.ReadFile(f.Path)
	if err := os.WriteFile(f.Path, append(raw, `{"v":1,"ti`...), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if err := runLogs(&out, &errOut, f, logsNow, logsOptions{}); err != nil || !strings.Contains(errOut.String(), "1 line(s) couldn't be read") {
		t.Errorf("cut line: %v, %q", err, errOut.String())
	}

	for _, o := range []logsOptions{{since: "yesterday"}, {until: "-5h"}, {since: "-1d"}} {
		if err := runLogs(&out, &errOut, f, logsNow, o); err == nil {
			t.Errorf("%+v accepted", o)
		}
	}

	if os.Getuid() != 0 {
		if err := os.Chmod(f.Path, 0); err != nil {
			t.Fatal(err)
		}
		if err := runLogs(&out, &errOut, f, logsNow, logsOptions{}); !errors.Is(err, errNeedsRoot) {
			t.Errorf("unreadable log: %v", err)
		}
	}

	f.Owner++
	if err := os.Chmod(f.Path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runLogs(&out, &errOut, f, logsNow, logsOptions{}); !errors.Is(err, audit.ErrInsecure) {
		t.Errorf("another owner: %v", err)
	}

	f.Path = filepath.Join(t.TempDir(), "none", "audit.jsonl")
	errOut.Reset()
	if err := runLogs(&out, &errOut, f, logsNow, logsOptions{}); err != nil || !strings.Contains(errOut.String(), "Nothing has been recorded yet") {
		t.Errorf("no log: %v, %q", err, errOut.String())
	}
}

func TestLogsCommandWiring(t *testing.T) {
	out, _, err := run(t, "logs", "--help")
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"--since", "--until", "--bait", "--process", "--json"} {
		if !strings.Contains(out, w) {
			t.Errorf("help misses %s", w)
		}
	}
	var o bytes.Buffer
	cmd := newLogsCommand(logsFixture(t), func() time.Time { return logsNow })
	cmd.SetOut(&o)
	cmd.SetArgs([]string{"--since", "1h", "--json"})
	if err := cmd.Execute(); err != nil || strings.Count(o.String(), "\n") != 1 {
		t.Errorf("execute: %v\n%s", err, o.String())
	}
}
