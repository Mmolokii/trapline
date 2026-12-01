package detect

import (
	"path"

	"github.com/Mmolokii/trapline/internal/bait"
)

// FromManifest returns the files the manifest records, as baits to watch.
// Directories aren't watched: listing a decoy's folder isn't touching a
// bait, and Spotlight and Finder do it constantly. Leftovers of a failed
// plant (#79) are still Trapline's files, so their files are watched too.
func FromManifest(m bait.Manifest) []Bait {
	var out []Bait
	for _, p := range m.Baits {
		for _, e := range p.Entries {
			if e.Dir || m.Home == "" {
				continue
			}
			out = append(out, Bait{
				Path:     path.Join(m.Home, e.Path),
				Dev:      e.Dev,
				Inode:    e.Inode,
				Category: string(p.Category),
				Decoy:    p.Decoy,
				Severity: string(p.Severity),
			})
		}
	}
	return out
}
