package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Mmolokii/trapline/internal/version"
)

func run(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var out, errOut bytes.Buffer
	root := NewRootCommand(&out, &errOut)
	root.SetArgs(args)
	err = root.Execute()
	return out.String(), errOut.String(), err
}

func TestVersionPrintsOneLine(t *testing.T) {
	out, errOut, err := run(t, "version")
	if err != nil {
		t.Fatalf("version: %v", err)
	}
	if errOut != "" {
		t.Errorf("version wrote to stderr: %q", errOut)
	}
	if want := version.Get().String() + "\n"; out != want {
		t.Fatalf("version output = %q, want %q", out, want)
	}
}

func TestVersionJSONMatchesBuildInfo(t *testing.T) {
	out, _, err := run(t, "version", "--json")
	if err != nil {
		t.Fatalf("version --json: %v", err)
	}
	var got version.Info
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out)
	}
	if got != version.Get() {
		t.Fatalf("version --json = %+v, want %+v", got, version.Get())
	}
}

func TestVersionRejectsArguments(t *testing.T) {
	if _, _, err := run(t, "version", "extra"); err == nil {
		t.Fatal("version extra: want an error, got nil")
	}
}

func TestUnknownCommandFails(t *testing.T) {
	_, _, err := run(t, "no-such-command")
	if err == nil || !strings.Contains(err.Error(), "unknown command") {
		t.Fatalf("unknown command: err = %v, want 'unknown command'", err)
	}
}

func TestHelpDescribesTheTool(t *testing.T) {
	out, _, err := run(t, "--help")
	if err != nil {
		t.Fatalf("--help: %v", err)
	}
	for _, want := range []string{"decoy", "version"} {
		if !strings.Contains(out, want) {
			t.Errorf("--help output missing %q:\n%s", want, out)
		}
	}
}
