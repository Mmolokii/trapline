//go:build darwin && cgo

package darwin

import (
	"strings"
	"testing"
)

// Safari ships with every macOS, including GitHub's runner images.
func TestFindsSafari(t *testing.T) {
	paths, err := AppsWithBundleID("com.apple.Safari")
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatal("Launch Services found no Safari")
	}
	for _, p := range paths {
		if !strings.HasSuffix(p, "/Safari.app") || !strings.HasPrefix(p, "/") {
			t.Errorf("unexpected Safari path %q", p)
		}
	}
}

func TestUnknownBundleIDIsNotAnError(t *testing.T) {
	paths, err := AppsWithBundleID("invalid.example.no-such-app-7f3c9a")
	if err != nil || len(paths) != 0 {
		t.Errorf("got %v, %v; want nothing and no error", paths, err)
	}
}

func TestInvalidBundleID(t *testing.T) {
	for _, id := range []string{"", "a\x00b"} {
		if _, err := AppsWithBundleID(id); err == nil {
			t.Errorf("bundle ID %q accepted", id)
		}
	}
}
