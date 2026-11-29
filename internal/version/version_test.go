package version

import (
	"runtime"
	"strings"
	"testing"
)

func TestGetReportsLinkTimeVariables(t *testing.T) {
	restore := setVars(t, "v1.2.3", "abc1234", "2026-11-29T00:00:00Z")
	defer restore()

	got := Get()
	want := Info{
		Version:   "v1.2.3",
		Commit:    "abc1234",
		Date:      "2026-11-29T00:00:00Z",
		GoVersion: runtime.Version(),
		Platform:  runtime.GOOS + "/" + runtime.GOARCH,
	}
	if got != want {
		t.Fatalf("Get() = %+v, want %+v", got, want)
	}
}

func TestStringIncludesEveryField(t *testing.T) {
	restore := setVars(t, "v1.2.3", "abc1234", "2026-11-29T00:00:00Z")
	defer restore()

	s := Get().String()
	for _, part := range []string{"trapline v1.2.3", "abc1234", "2026-11-29T00:00:00Z", runtime.Version(), runtime.GOOS + "/" + runtime.GOARCH} {
		if !strings.Contains(s, part) {
			t.Errorf("String() = %q, missing %q", s, part)
		}
	}
}

func TestDefaultsIdentifyADevBuild(t *testing.T) {
	if Version != "dev" {
		t.Skip("binary built with -ldflags; defaults don't apply")
	}
	if got := Get().Version; got != "dev" {
		t.Fatalf("default Version = %q, want dev", got)
	}
}

func setVars(t *testing.T, v, c, d string) func() {
	t.Helper()
	oldV, oldC, oldD := Version, Commit, Date
	Version, Commit, Date = v, c, d
	return func() { Version, Commit, Date = oldV, oldC, oldD }
}
