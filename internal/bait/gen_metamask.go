package bait

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"time"
)

// metaMaskVersions are some of the MetaMask extension's releases, with
// GitHub's release dates and the number of the newest state migration each has.
var metaMaskVersions = []struct {
	app, released string
	state         float64
	split         bool // one record per key, not one for everything
}{
	{"12.4.0", "2024-10-08", 126, false},
	{"12.6.0", "2024-11-01", 131, false},
	{"12.9.0", "2024-12-10", 133, false},
	{"12.10.1", "2025-01-16", 134, false},
	{"12.12.0", "2025-02-17", 142, false},
	{"12.14.0", "2025-03-14", 146, false},
	{"12.16.0", "2025-04-12", 150, false},
	{"12.18.0", "2025-05-16", 156.1, false},
	{"12.20.0", "2025-06-13", 161.1, false},
	{"12.22.0", "2025-07-04", 168, false},
	{"13.0.0", "2025-07-31", 172, false},
	{"13.3.0", "2025-09-11", 173, false},
	{"13.6.0", "2025-10-24", 181, false},
	{"13.10.0", "2025-11-20", 182, false},
	{"13.13.0", "2025-12-13", 184, false},
	{"13.15.0", "2026-01-23", 187, true},
	{"13.18.0", "2026-02-12", 192, true},
	{"13.22.0", "2026-03-12", 197, true},
	{"13.26.0", "2026-04-10", 202, true},
	{"13.33.0", "2026-05-29", 211, true},
	{"13.37.0", "2026-06-26", 215, true},
	{"13.42.0", "2026-07-31", 219, true},
	{"13.46.0", "2026-08-28", 223, true},
	{"13.49.0", "2026-09-17", 226, true},
	{"13.52.0", "2026-10-14", 230, true},
	{"13.56.0", "2026-11-06", 234, true},
	{"13.59.0", "2026-11-26", 235, true},
	{"13.61.1", "2026-12-18", 241, true},
}

// metaMaskStorage produces the MetaMask extension's storage in a browser
// profile last used at used: a LevelDB with the wallet's encrypted vault. The
// vault is random, so no password opens it.
//
// Known gaps: only two of MetaMask's controllers have state here, the profile
// doesn't list the extension as installed, and LevelDB's LOCK and LOG files
// are missing, as in GenerateDiscordSession.
func metaMaskStorage(r *rand.Rand, used time.Time) ([]File, error) {
	// The newest listed release on that day, and the one before it.
	n := 1
	for i, v := range metaMaskVersions[1:] {
		if v.released < used.UTC().Format(time.DateOnly) {
			n = i + 1
		}
	}
	version, previous := metaMaskVersions[n], metaMaskVersions[n-1]

	// browser-passworder's result, in its order: AES-GCM over one keyring
	// with 12 words written as numbers, then the 16-byte tag.
	b64 := base64.StdEncoding.EncodeToString
	vault := fmt.Sprintf(`{"data":%q,"iv":%q,"keyMetadata":{"algorithm":"PBKDF2","params":{"iterations":600000}},"salt":%q}`,
		b64(randBytes(r, 420+r.IntN(70)+16)), b64(randBytes(r, 16)), b64(randBytes(r, 32)))
	state := map[string]any{
		"AppMetadataController": map[string]any{
			"currentAppVersion":        version.app,
			"currentMigrationVersion":  version.state,
			"previousAppVersion":       previous.app,
			"previousMigrationVersion": previous.state,
		},
		"KeyringController": map[string]any{"vault": vault},
	}

	meta := map[string]any{"version": version.state}
	keys, values := []string{"data", "meta"}, map[string]any{"data": state, "meta": meta}
	if version.split {
		meta["storageKind"] = "split"
		state["manifest"] = []string{"AppMetadataController", "KeyringController", "meta"}
		state["meta"] = meta
		keys, values = []string{"AppMetadataController", "KeyringController", "manifest", "meta"}, state
	}
	// Chrome sorts keys, and so does json.Marshal.
	var entries [][2]string
	for _, k := range keys {
		b, err := json.Marshal(values[k])
		if err != nil {
			return nil, err
		}
		entries = append(entries, [2]string{k, string(b)})
	}
	opened := used.Add(-time.Minute - time.Duration(r.Int64N(int64(50*time.Minute))))
	// The folder is the extension's ID in the Chrome Web Store.
	return levelFiles(r, "Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn/", opened, used, entries), nil
}
