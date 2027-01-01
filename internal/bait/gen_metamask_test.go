package bait

import (
	"encoding/base64"
	"encoding/json"
	"path"
	"slices"
	"strings"
	"testing"
	"time"
)

const metaMaskDir = "Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn"

// strict decodes JSON and fails on a field the type doesn't have.
func strict(t *testing.T, s string, v any) {
	t.Helper()
	d := json.NewDecoder(strings.NewReader(s))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		t.Fatalf("%v: %.200s", err, s)
	}
}

type metaMaskState struct {
	AppMetadataController struct {
		CurrentAppVersion, PreviousAppVersion             string
		CurrentMigrationVersion, PreviousMigrationVersion float64
	}
	KeyringController struct{ Vault string }
}

// TestMetaMaskVault reads the decoy as a stealer does, and checks it against
// MetaMask's extension-store.ts and browser-passworder.
func TestMetaMaskVault(t *testing.T) {
	split, whole := 0, 0
	for range 60 {
		_, files := generatedProfile(t)
		var used time.Time
		for p, f := range files {
			if path.Dir(p) != metaMaskDir {
				continue
			}
			if f.Mode != 0o600 {
				t.Errorf("%s has mode %o", p, f.Mode)
			}
			if age := testNow.Sub(f.ModTime); age < MinAge || age > MaxAge {
				t.Errorf("%s is %v old", p, age)
			}
			if path.Ext(p) == ".log" {
				used = f.ModTime
			}
		}
		db := levelDB(t, files, metaMaskDir)
		var keys []string
		for k := range db {
			keys = append(keys, k)
		}
		slices.Sort(keys)

		var state metaMaskState
		var meta struct {
			Version     float64
			StorageKind string
		}
		strict(t, db["meta"], &meta)
		if _, ok := db["manifest"]; ok {
			split++
			if used.Before(metaMaskReleased(t, "13.15.0")) {
				t.Errorf("split storage in %v", used)
			}
			var manifest []string
			strict(t, db["manifest"], &manifest)
			if want := []string{"AppMetadataController", "KeyringController", "manifest", "meta"}; !slices.Equal(keys, want) {
				t.Errorf("keys %v", keys)
			}
			if want := []string{"AppMetadataController", "KeyringController", "meta"}; !slices.Equal(manifest, want) {
				t.Errorf("manifest %v", manifest)
			}
			if meta.StorageKind != "split" {
				t.Errorf("meta says %q", meta.StorageKind)
			}
			strict(t, db["AppMetadataController"], &state.AppMetadataController)
			strict(t, db["KeyringController"], &state.KeyringController)
		} else {
			whole++
			if !used.Before(metaMaskReleased(t, "13.15.0").AddDate(0, 0, 1)) {
				t.Errorf("one record in %v", used)
			}
			if !slices.Equal(keys, []string{"data", "meta"}) || meta.StorageKind != "" {
				t.Errorf("keys %v, kind %q", keys, meta.StorageKind)
			}
			strict(t, db["data"], &state)
		}

		app := state.AppMetadataController
		if released := metaMaskReleased(t, app.CurrentAppVersion); released.After(used) {
			t.Errorf("version %s, released %v, used %v", app.CurrentAppVersion, released, used)
		}
		if !metaMaskReleased(t, app.PreviousAppVersion).Before(metaMaskReleased(t, app.CurrentAppVersion)) {
			t.Errorf("updated from %s to %s", app.PreviousAppVersion, app.CurrentAppVersion)
		}
		if app.CurrentMigrationVersion != meta.Version || app.PreviousMigrationVersion >= meta.Version {
			t.Errorf("state versions %v, %v and %v", app.PreviousMigrationVersion, app.CurrentMigrationVersion, meta.Version)
		}

		vault := state.KeyringController.Vault
		// The order JSON.stringify gives them.
		if !strings.HasPrefix(vault, `{"data":"`) || !strings.Contains(vault, `","iv":"`) || !strings.Contains(vault, `","keyMetadata":{"algorithm":"PBKDF2","params":{"iterations":600000}},"salt":"`) {
			t.Errorf("vault %s", vault)
		}
		var v struct {
			Data, IV, Salt string
			KeyMetadata    struct {
				Algorithm string
				Params    struct{ Iterations int }
			}
		}
		strict(t, vault, &v)
		size := func(s string) int {
			b, err := base64.StdEncoding.DecodeString(s)
			if err != nil {
				t.Fatal(err)
			}
			return len(b)
		}
		// One keyring with 12 words, as numbers, and GCM's 16-byte tag.
		if n := size(v.Data); n < 400 || n > 560 {
			t.Errorf("%d bytes encrypted", n)
		}
		if size(v.IV) != 16 || size(v.Salt) != 32 {
			t.Errorf("IV of %d bytes, salt of %d", size(v.IV), size(v.Salt))
		}
	}
	if split == 0 || whole == 0 {
		t.Errorf("%d split, %d whole: both layouts should occur", split, whole)
	}
}

func metaMaskReleased(t *testing.T, version string) time.Time {
	t.Helper()
	for _, v := range metaMaskVersions {
		if v.app == version {
			at, err := time.Parse(time.DateOnly, v.released)
			if err != nil {
				t.Fatal(err)
			}
			return at
		}
	}
	t.Fatalf("no version %q", version)
	return time.Time{}
}

func TestMetaMaskVersions(t *testing.T) {
	for i, v := range metaMaskVersions[1:] {
		if before := metaMaskVersions[i]; v.released <= before.released || v.state <= before.state {
			t.Errorf("%v isn't after %v", v, before)
		}
	}
	// The oldest files need a version, and one before it.
	if second := metaMaskReleased(t, metaMaskVersions[1].app); testNow.Sub(second) < MaxAge {
		t.Errorf("no version for the oldest files: the second is of %v", second)
	}
}
