package bait

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
)

// DefaultCopiesPath holds the copies of baits that the daemon watches, so
// they stay watched after a restart. Only root can read it, like the manifest.
const DefaultCopiesPath = "/Library/Application Support/Trapline/copies.json"

// copiesMaxSize has room for twice detect.MaxDerivatives of the longest paths,
// with every byte escaped.
const copiesMaxSize = 64 << 20

// Copy is a file that was made from a bait, or a bait under a new name.
type Copy struct {
	// Path and Origin, the bait it came from, are absolute.
	Path   string `json:"path"`
	Origin string `json:"origin"`
	// Inode and Birth identify it, as in Entry.
	Inode uint64 `json:"inode"`
	Birth int64  `json:"birth"`
	// Dev is the volume's number now. It changes across restarts (#91).
	Dev uint64 `json:"-"`
}

type copiesFile struct {
	V      int    `json:"v"`
	Copies []Copy `json:"copies"`
}

// LoadCopies reads the copies at path, which must be safe to trust, like the
// manifest. No file means none.
func LoadCopies(path string, ownerUID int) ([]Copy, error) {
	f, err := openTrustedFile(path, ownerUID)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var c copiesFile
	if err := decodeTrusted(f, path, copiesMaxSize, &c); err != nil {
		return nil, err
	}
	if c.V != 1 {
		return nil, fmt.Errorf("%s: unknown version %d", path, c.V)
	}
	return c.Copies, nil
}

// SaveCopies replaces the copies at path, as Manifest.Save does.
func SaveCopies(path string, copies []Copy) error {
	b, err := json.MarshalIndent(copiesFile{V: 1, Copies: copies}, "", "  ")
	if err != nil {
		return err
	}
	return writeTrustedFile(path, b)
}
