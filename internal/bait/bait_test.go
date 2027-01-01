package bait

import (
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/config"
)

func TestCatalogMatchesConfigCategories(t *testing.T) {
	var got []config.Category
	for _, c := range Catalog() {
		got = append(got, c.Name)
	}
	if !slices.Equal(got, config.Categories()) {
		t.Errorf("catalog categories %v, config knows %v", got, config.Categories())
	}
}

func TestCatalogMetadata(t *testing.T) {
	names := map[string]bool{}
	for _, c := range Catalog() {
		if c.Summary == "" {
			t.Errorf("%s: no summary", c.Name)
		}
		if c.Severity != SeverityAlert && c.Severity != SeverityFreeze {
			t.Errorf("%s: severity %q", c.Name, c.Severity)
		}
		if c.Pick != PickAll && c.Pick != PickOne {
			t.Errorf("%s: pick %d", c.Name, c.Pick)
		}
		if len(c.Decoys) == 0 {
			t.Errorf("%s: no decoys", c.Name)
		}
		for _, d := range c.Decoys {
			if d.Name == "" || names[d.Name] {
				t.Errorf("%s: decoy name %q empty or repeated", c.Name, d.Name)
			}
			names[d.Name] = true
			if strings.Contains(strings.ToLower(d.Name), "trapline") {
				t.Errorf("%s: decoy name contains the project name", d.Name)
			}
			if d.DirMode&^0o777 != 0 || (d.DirMode != 0 && d.DirMode&0o700 != 0o700) || d.DirMode&0o022 != 0 {
				t.Errorf("%s: dir mode %v must be owner-rwx and not group- or world-writable", d.Name, d.DirMode)
			}
			if len(d.Roots) == 0 {
				t.Errorf("%s: no roots", d.Name)
			}
			for _, r := range d.Roots {
				if r == "" || path.IsAbs(r) || path.Clean(r) != r || r == "." || strings.HasPrefix(r, "..") {
					t.Errorf("%s: root %q must be relative to home, clean and inside it", d.Name, r)
				}
			}
			if d.App != nil {
				// An app decoy lives in the app's data directory: one place,
				// planted only if it doesn't exist (ADR 0007 rule 3).
				if len(d.Roots) != 1 || d.RootMustExist {
					t.Errorf("%s: an app decoy has exactly one root, which must not already exist", d.Name)
				}
				if d.App.Name == "" || len(d.App.Bundles) == 0 {
					t.Errorf("%s: app needs a name and at least one .app bundle name", d.Name)
				}
				for _, b := range d.App.Bundles {
					if !strings.HasSuffix(b, ".app") || strings.Contains(b, "/") {
						t.Errorf("%s: bundle %q must be a bare .app name", d.Name, b)
					}
				}
			}
		}
	}
	// App categories must imitate apps; credential categories must not.
	for _, c := range Catalog() {
		for _, d := range c.Decoys {
			wantApp := c.Name == config.CategoryWallet || c.Name == config.CategoryBrowser || c.Name == config.CategoryFirefox || c.Name == config.CategoryMessenger
			if (d.App != nil) != wantApp {
				t.Errorf("%s/%s: App set = %v, want %v", c.Name, d.Name, d.App != nil, wantApp)
			}
		}
	}
}

func TestCatalogReturnsFreshCopies(t *testing.T) {
	a := Catalog()
	a[0].Decoys[0].Roots[0] = "changed"
	a[0].Decoys[0].App.Name = "changed"
	b := Catalog()
	if b[0].Decoys[0].Roots[0] == "changed" || b[0].Decoys[0].App.Name == "changed" {
		t.Error("Catalog() shares state between calls")
	}
}

func TestBackdate(t *testing.T) {
	r := NewSeededRand([32]byte{1})
	for range 10000 {
		got := Backdate(r, testNow, MinAge, MaxAge)
		if age := testNow.Sub(got); age < MinAge || age >= MaxAge {
			t.Fatalf("age %v outside [%v, %v)", age, MinAge, MaxAge)
		}
	}
	// A degenerate range still back-dates by at least minAge, with a
	// sub-second part.
	got := Backdate(r, testNow, MinAge, MinAge)
	if age := testNow.Sub(got); age <= MinAge || age > MinAge+time.Second {
		t.Errorf("degenerate range: age %v", age)
	}
}

func TestRandSources(t *testing.T) {
	a, b := NewSeededRand([32]byte{7}), NewSeededRand([32]byte{7})
	if a.Uint64() != b.Uint64() {
		t.Error("seeded sources with one seed differ")
	}
	p, q := NewRand(), NewRand()
	same := 0
	for range 4 {
		if p.Uint64() == q.Uint64() {
			same++
		}
	}
	if same == 4 {
		t.Error("two production sources produced the same values")
	}
}

// TestCatalogBundleIDsSeenOnARealMac pins the bundle IDs macOS itself named
// for these apps' data folders: tccd logged them when it guarded the folders
// on macOS 27 (#80).
func TestCatalogBundleIDsSeenOnARealMac(t *testing.T) {
	want := map[string]string{"exodus": "com.electron.exodus", "brave": "com.brave.Browser", "edge": "com.microsoft.edgemac"}
	for _, c := range Catalog() {
		for _, d := range c.Decoys {
			id, ok := want[d.Name]
			if !ok {
				continue
			}
			delete(want, d.Name)
			if d.App == nil || !slices.Contains(d.App.BundleIDs, id) {
				t.Errorf("%s: bundle IDs %v, want %s", d.Name, d.App.BundleIDs, id)
			}
		}
	}
	if len(want) > 0 {
		t.Errorf("not in the catalog: %v", want)
	}
}
