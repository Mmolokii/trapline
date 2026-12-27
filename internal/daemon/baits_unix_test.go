//go:build unix

package daemon

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Mmolokii/trapline/internal/bait"
)

func TestManifestFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "manifest.json")
	f := &ManifestFile{Path: path, Owner: os.Getuid()}
	load := func(want int, changed bool) {
		t.Helper()
		got, ch, err := f.Load()
		if err != nil || ch != changed || len(got) != want {
			t.Errorf("Load() = %v, %v, %v; want %d, %v", got, ch, err, want, changed)
		}
	}
	load(0, true) // nothing is planted
	load(0, false)

	m := bait.Manifest{V: 1, Home: t.TempDir(), UID: os.Getuid()}
	plant := func(decoy string, paths ...string) {
		p := bait.Planted{Decoy: decoy, Category: "wallet", Severity: bait.SeverityFreeze}
		for _, x := range paths {
			p.Entries = append(p.Entries, bait.Entry{Path: x})
		}
		m.Baits = append(m.Baits, p)
		if err := m.Save(path); err != nil {
			t.Fatal(err)
		}
	}
	plant("exodus", "a", "b")
	load(2, true)
	load(0, false)
	plant("electrum", "c")
	load(3, true)

	// Not trusted: reported every time, until it's right again.
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	plant("dotenv", "d")
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, _, err := f.Load(); err == nil {
			t.Error("a manifest others can write was accepted")
		}
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	load(4, true)

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	load(0, true)
}
