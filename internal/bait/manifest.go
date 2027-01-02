package bait

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/Mmolokii/trapline/internal/config"
)

// DefaultManifestPath is where the root-only manifest lives (ADR 0006).
const DefaultManifestPath = "/Library/Application Support/Trapline/manifest.json"

// manifestMaxSize bounds what Load reads.
const manifestMaxSize = 16 << 20

// ErrUntrustedManifest is returned when the manifest file could have been
// written by someone other than its owner (root in production).
var ErrUntrustedManifest = errors.New("manifest is not safe to trust")

// Manifest records every bait planted and every file and directory created
// for it, so remove can delete exactly that (ADR 0007 rule 5). It is root
// 0600: an unprivileged process can't read where the baits are (threat model
// T2) or edit what remove will delete.
type Manifest struct {
	V int `json:"v"`
	// Home and UID are the user the baits were planted for.
	Home  string    `json:"home,omitempty"`
	UID   int       `json:"uid"`
	Baits []Planted `json:"baits"`
}

// Planted is one decoy that was planted.
type Planted struct {
	Category  config.Category `json:"category"`
	Decoy     string          `json:"decoy"`
	Severity  Severity        `json:"severity"`
	Root      string          `json:"root"`
	PlantedAt time.Time       `json:"planted_at"`
	// Entries are the directories and files created, in creation order.
	Entries []Entry `json:"entries"`
	// Incomplete means planting failed and Entries are what its rollback
	// couldn't remove (#79). remove deletes them like any other entry.
	Incomplete bool `json:"incomplete,omitempty"`
}

// LoadManifest reads the manifest at path. A missing file is an empty
// manifest. The file must be a regular file (not a symlink) owned by
// ownerUID and readable by nobody else.
func LoadManifest(path string, ownerUID int) (Manifest, error) {
	f, err := openTrustedFile(path, ownerUID)
	if errors.Is(err, fs.ErrNotExist) {
		return Manifest{V: 1}, nil
	}
	if err != nil {
		return Manifest{}, err
	}
	defer func() { _ = f.Close() }()
	var m Manifest
	if err := decodeTrusted(f, path, manifestMaxSize, &m); err != nil {
		return Manifest{}, err
	}
	if m.V != 1 {
		return Manifest{}, fmt.Errorf("%s: unknown manifest version %d", path, m.V)
	}
	return m, nil
}

// decodeTrusted reads the JSON in f, which is the file at path, into v.
func decodeTrusted(f io.Reader, path string, limit int64, v any) error {
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}
	if int64(len(b)) > limit {
		return fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// Save writes the manifest atomically: a new temporary file in the same
// directory (0600), fsync, rename over the old one, fsync the directory. A
// crash leaves either the old manifest or the new one, never a mix.
func (m Manifest) Save(path string) error {
	m.V = 1
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return writeTrustedFile(path, b)
}

// writeTrustedFile replaces path with b, readable only by its owner. See Save.
func writeTrustedFile(path string, b []byte) error {
	dir := filepath.Dir(path)
	// 0755: the directory also holds config.yaml, which users may read; the
	// manifest itself is 0600.
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301, see above
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	d, err := os.Open(dir) //nolint:gosec // G304: the manifest's own directory, opened to fsync it
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

// Has reports whether decoy is planted.
func (m Manifest) Has(decoy string) bool {
	for _, p := range m.Baits {
		if p.Decoy == decoy {
			return true
		}
	}
	return false
}

// Entries returns every entry of every bait, in planting order.
func (m Manifest) Entries() []Entry {
	var out []Entry
	for _, p := range m.Baits {
		out = append(out, p.Entries...)
	}
	return out
}
