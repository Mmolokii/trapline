package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/audit"
	"github.com/Mmolokii/trapline/internal/learning"
)

func learningReport(t *testing.T, f audit.Files, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var out, errOut bytes.Buffer
	cmd := newLearningCommand(f, func() time.Time { return logsNow })
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs(append([]string{"report"}, args...))
	err = cmd.Execute()
	return out.String(), errOut.String(), err
}

func TestLearningReport(t *testing.T) {
	out, errOut, err := learningReport(t, logsFixture(t))
	if err != nil || errOut != "" {
		t.Fatalf("err %v, stderr %q", err, errOut)
	}
	last := -1
	for _, w := range []string{
		"since 2026-12-19 19:00 and aren't allowed: 2.",
		"Look into these first", "a.out (signature not valid)", `/private/tmp/e\x1b[2Jvil`, "1 time(s) (copy 1): wallet/exodus", "decided to freeze it 1 time(s)",
		"Signed software", "com.example.Ed", "EXAMPLE123", "env/dotenv",
	} {
		i := strings.Index(out, w)
		if i <= last {
			t.Errorf("%q is missing or out of place in:\n%s", w, out)
		}
		last = i
	}
	if strings.ContainsRune(out, 0x1b) {
		t.Error("a program's name reached the terminal unescaped")
	}
}

func TestLearningReportJSON(t *testing.T) {
	out, _, err := learningReport(t, logsFixture(t), "--json", "--since", "4h")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 {
		t.Fatalf("output:\n%s", out)
	}
	var p learning.Program
	if err := json.Unmarshal([]byte(lines[0]), &p); err != nil || p.Touches != 1 || p.Advice != learning.Investigate || p.Executable != "/private/tmp/e\x1b[2Jvil" {
		t.Errorf("first line = %+v, %v", p, err)
	}
}

func TestLearningReportNothing(t *testing.T) {
	out, _, err := learningReport(t, logsFixture(t), "--since", "1m")
	if err != nil || !strings.HasPrefix(out, "No program that isn't allowed touched a decoy since") {
		t.Errorf("out %q, err %v", out, err)
	}
	none := audit.Files{Path: filepath.Join(t.TempDir(), "none.jsonl"), Owner: os.Getuid()}
	if out, errOut, err := learningReport(t, none); err != nil || out != "" || !strings.Contains(errOut, "Nothing has been recorded yet") {
		t.Errorf("no log: out %q, stderr %q, err %v", out, errOut, err)
	}
}

func TestLearningReportErrors(t *testing.T) {
	if _, _, err := learningReport(t, logsFixture(t), "--since", "soon"); err == nil {
		t.Error("accepted --since soon")
	}
	f := logsFixture(t)
	if err := os.Chmod(f.Path, 0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := learningReport(t, f); !errors.Is(err, errNeedsRoot) && os.Getuid() != 0 {
		t.Errorf("unreadable log: %v", err)
	}
	f = logsFixture(t)
	f.Owner++
	if _, _, err := learningReport(t, f); !errors.Is(err, audit.ErrInsecure) {
		t.Errorf("someone else's log: %v", err)
	}
}

func TestLearningReportSaysWhatItSkipped(t *testing.T) {
	f := logsFixture(t)
	b, err := os.ReadFile(f.Path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.Path, append(b, "{cut\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, errOut, err := learningReport(t, f); err != nil || !strings.Contains(errOut, "1 line(s)") {
		t.Errorf("stderr %q, err %v", errOut, err)
	}
}
