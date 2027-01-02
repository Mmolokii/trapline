package daemon

import (
	"errors"
	"io/fs"
	"os"
	"time"

	"github.com/Mmolokii/trapline/internal/bait"
	"github.com/Mmolokii/trapline/internal/detect"
)

// ManifestFile reads the baits from the manifest `trapline baits` writes.
type ManifestFile struct {
	Path  string
	Owner int // the uid it must belong to
	// PathOf finds a decoy that was moved (bait.Writer.Locate).
	PathOf func(folder string, inode uint64) (string, error)

	last   stamp
	loaded bool
}

// stamp tells one version of the file from the next. Every save makes a new
// file.
type stamp struct {
	file fs.FileInfo
	size int64
	mod  time.Time
}

func (s stamp) same(t stamp) bool {
	if s.file == nil || t.file == nil {
		return s.file == nil && t.file == nil
	}
	return os.SameFile(s.file, t.file) && s.size == t.size && s.mod.Equal(t.mod)
}

// Load implements Baits. No manifest means that nothing is planted.
func (f *ManifestFile) Load() ([]detect.Bait, bool, error) {
	var now stamp // taken first: a change while loading is seen next time
	switch fi, err := os.Lstat(f.Path); {
	case err == nil:
		now = stamp{fi, fi.Size(), fi.ModTime()}
	case !errors.Is(err, fs.ErrNotExist):
		return nil, false, err
	}
	if f.loaded && now.same(f.last) {
		return nil, false, nil
	}
	m, err := bait.LoadManifest(f.Path, f.Owner)
	if err != nil {
		return nil, false, err
	}
	var entries []bait.Entry
	for _, p := range m.Baits {
		entries = append(entries, p.Entries...)
	}
	w := bait.Writer{Home: m.Home, UID: m.UID}
	f.last, f.loaded = now, true
	checks := w.Check(entries)
	if f.PathOf != nil {
		w.Locate(checks, f.PathOf)
	}
	return detect.FromManifest(m, checks), true, nil
}
