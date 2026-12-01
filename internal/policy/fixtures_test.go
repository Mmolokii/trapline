package policy

import (
	"bufio"
	"os"
	"path/filepath"
	"testing"

	"github.com/Mmolokii/trapline/internal/source/eslogger"
)

// TestDefaultsAllowNothingInTheRecordedEvents runs the default allowlist over
// every process in the recorded eslogger fixtures (macOS 15, 26, 27): cat,
// cp, python3, bash, Gatekeeper, and ad-hoc signed test binaries whose
// signing ID is just their name. None of them is a service that reads every
// file, so a default rule that allows one of them is too broad.
func TestDefaultsAllowNothingInTheRecordedEvents(t *testing.T) {
	files, err := filepath.Glob("../../testdata/eslogger/*/events.jsonl")
	if err != nil || len(files) == 0 {
		t.Fatalf("no fixtures: %v", err)
	}
	a := DefaultAllowlist()
	n := 0
	for _, path := range files {
		f, err := os.Open(path) //nolint:gosec // test fixtures
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			e, err := eslogger.Decode(sc.Bytes())
			if err != nil {
				continue
			}
			n++
			if r, ok := a.Allowed(e.Process); ok {
				t.Errorf("%s: %s (%s, platform %v) allowed by %s", path, e.Process.Executable, e.Process.SigningID, e.Process.PlatformBinary, r.Name)
			}
		}
		_ = f.Close()
	}
	if n < 300 {
		t.Errorf("only %d events decoded", n)
	}
}
