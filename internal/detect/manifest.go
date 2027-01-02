package detect

import (
	"path"

	"github.com/Mmolokii/trapline/internal/bait"
)

// FromManifest returns the files the manifest records, as baits to watch.
// Directories aren't watched: listing a decoy's folder isn't touching a
// bait, and Spotlight and Finder do it constantly. Leftovers of a failed
// plant (#79) are still Trapline's files, so their files are watched too.
//
// checks is a fresh bait.Writer.Check of the manifest's entries. A bait is
// indexed by inode only if its check verified it as Trapline's, and with the
// device number the check found: macOS renumbers volumes across restarts, so
// the recorded one may name another volume now (#91). Any other bait is
// watched by path only.
//
// A file that was moved is watched where bait.Writer.Locate found it, and at
// its old path.
func FromManifest(m bait.Manifest, checks []bait.CheckResult) []Bait {
	now := make(map[bait.Entry]bait.CheckResult, len(checks))
	for _, c := range checks {
		now[c.Entry] = c
	}
	var out []Bait
	for _, p := range m.Baits {
		for _, e := range p.Entries {
			if e.Dir || m.Home == "" {
				continue
			}
			b := Bait{
				Path:     path.Join(m.Home, e.Path),
				Category: string(p.Category),
				Decoy:    p.Decoy,
				Severity: string(p.Severity),
			}
			switch c, ok := now[e]; {
			case !ok:
			case c.State.Ours():
				b.Dev, b.Inode = c.Dev, e.Inode
			case c.Moved != "":
				b.Dev, b.Inode, b.Gone, b.Now = c.Dev, e.Inode, true, c.Moved
			case c.State == bait.Absent, c.State == bait.Replaced:
				b.Gone = true
			}
			out = append(out, b)
		}
	}
	return out
}
