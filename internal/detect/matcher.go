// Package detect decides whether an event touches a bait (BUILD_PROMPT §0.6)
// and groups the touches into incidents. It is platform-neutral: it sees
// only event.Event values.
package detect

import (
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/Mmolokii/trapline/internal/event"
)

// Bait is a file Trapline watches: a planted decoy, or a derivative of one
// (a copy, hard link or new name made from it).
type Bait struct {
	// Path is the canonical absolute path (event.CanonicalPath).
	Path string
	// Dev and Inode identify a planted bait's file, encoded like
	// event.File. Zero for most derivatives: an event doesn't say what the
	// inode of a new copy is. If it is known, only that file counts.
	Dev, Inode uint64
	Category   string
	Decoy      string
	Severity   string
	// Origin is the planted bait a derivative came from; empty for a
	// planted bait.
	Origin string
	// Gone means that a planted bait isn't at its path any more, and Now is
	// where it was found instead, if it was.
	Gone bool
	Now  string
}

// Root is the planted bait this one is, or derives from.
func (b Bait) Root() string {
	if b.Origin != "" {
		return b.Origin
	}
	return b.Path
}

// Kind is what an event did to a bait.
type Kind uint8

// Kinds of touch.
const (
	KindRead      Kind = iota + 1 // opened, without writing
	KindWrite                     // opened for writing, truncated, or modified
	KindRemove                    // unlinked
	KindMove                      // renamed away
	KindCopy                      // hard-linked, cloned or copied
	KindReplace                   // swapped (exchangedata) or overwritten by a rename, link or copy onto it
	KindUnfreeze                  // tried to wake a process Trapline froze; no file was touched
	KindStopAgent                 // tried to stop Trapline's alerts; no file was touched
)

func (k Kind) String() string {
	switch k {
	case KindRead:
		return "read"
	case KindWrite:
		return "write"
	case KindRemove:
		return "remove"
	case KindMove:
		return "move"
	case KindCopy:
		return "copy"
	case KindReplace:
		return "replace"
	case KindUnfreeze:
		return "unfreeze"
	case KindStopAgent:
		return "stop-agent"
	}
	return fmt.Sprintf("Kind(%d)", uint8(k))
}

// Hit is one event touching one bait.
type Hit struct {
	Bait  Bait
	Kind  Kind
	Event event.Event
	// Added lists paths that became tracked derivatives because of this
	// event, and Folders the folders those are in. The caller adds both to
	// the prefilter's needles.
	Added, Folders []string
	// Untracked means the event made a derivative that isn't tracked,
	// because MaxDerivatives was reached. The hit itself still counts.
	Untracked bool
	// Related is the incident the woken process was frozen for, for
	// KindUnfreeze.
	Related string
}

// MaxDerivatives bounds how many derivatives are tracked, so a process that
// copies a bait over and over can't grow the daemon's memory without limit.
// Past the limit, a new copy or the new path of a moved bait isn't watched,
// though making it is itself reported. A moved bait is still known by inode.
const MaxDerivatives = 4096

type devIno struct{ dev, ino uint64 }

// Matcher holds the bait indexes. It is safe for concurrent use.
type Matcher struct {
	mu             sync.Mutex
	byPath         map[string]Bait
	byInode        map[devIno]Bait
	gone           map[string]bool // planted baits that aren't at their path now
	derivatives    int
	changes        uint64 // how often the derivatives changed
	maxDerivatives int
}

// New indexes the planted baits by path and by (dev, inode). Baits without
// an absolute path are skipped; a bait without an inode is indexed by path
// only.
func New(baits []Bait) *Matcher {
	m := &Matcher{maxDerivatives: MaxDerivatives}
	m.Replace(baits)
	return m
}

// Replace changes the planted baits to these. Copies made of baits that are
// still planted stay tracked.
func (m *Matcher) Replace(baits []Bait) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.changes++
	old, oldGone := m.byPath, m.gone
	m.byPath, m.byInode, m.gone, m.derivatives = map[string]Bait{}, map[devIno]Bait{}, map[string]bool{}, 0
	moved := map[string]Bait{}
	for _, b := range baits {
		b.Path = event.CanonicalPath(b.Path)
		if b.Path == "" {
			continue
		}
		if now := event.CanonicalPath(b.Now); now != "" {
			moved[now] = b
		}
		// A move that only the check has seen so far still has an event to
		// come, and that one must be a hit.
		if _, known := old[b.Path]; b.Gone && (!known || oldGone[b.Path]) {
			m.gone[b.Path] = true
		}
		b.Origin, b.Gone, b.Now = "", false, ""
		m.byPath[b.Path] = b
		if b.Inode != 0 {
			m.byInode[devIno{b.Dev, b.Inode}] = b
		}
	}
	for now, b := range moved {
		b.Origin, b.Gone, b.Now = "", false, ""
		m.track(b, now)
	}
	for p, b := range old {
		if b.Origin == "" {
			continue
		}
		_, planted := m.byPath[p]
		if origin, ok := m.byPath[b.Origin]; ok && origin.Origin == "" && !planted {
			m.byPath[p] = b
			m.derivatives++
		}
	}
}

// Needles returns every tracked path and the folders they are in, sorted: the
// prefilter's needle set.
func (m *Matcher) Needles() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.byPath))
	for p := range m.byPath {
		out = append(append(out, p), folders(p)...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// folders returns the folders p is in whose rename or clone is looked at: all
// but the top level, like /Users, which is the system's.
func folders(p string) []string {
	var out []string
	for depth, i := 0, 1; i < len(p); i++ {
		if p[i] != '/' {
			continue
		}
		if depth++; depth >= 2 {
			out = append(out, p[:i])
		}
	}
	return out
}

// Copies returns the derivatives, in order of path, and a number that changes
// whenever they do.
func (m *Matcher) Copies() ([]Bait, uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Bait, 0, m.derivatives)
	for _, b := range m.byPath {
		if b.Origin != "" {
			out = append(out, b)
		}
	}
	slices.SortFunc(out, func(a, b Bait) int { return strings.Compare(a.Path, b.Path) })
	return out, m.changes
}

// Restore tracks a derivative that an earlier daemon knew, if the bait it came
// from is still planted.
func (m *Matcher) Restore(origin string, f event.File) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.byPath[origin]
	if !ok || b.Origin != "" {
		return false
	}
	f.Path = event.CanonicalPath(f.Path)
	added, _ := m.trackFile(b, f)
	return len(added) > 0
}

// Derivatives is how many derivatives are tracked.
func (m *Matcher) Derivatives() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.derivatives
}

// lookup finds the bait an event's file is: by path, else by (dev, inode),
// which catches another spelling of the same file on a case-insensitive
// volume and hard links made before Trapline started.
func (m *Matcher) lookup(path string, f event.File) (Bait, bool) {
	if b, ok := m.byPath[path]; ok {
		if b.Origin == "" || b.Inode == 0 || f.Inode == 0 || (b.Dev == f.Dev && b.Inode == f.Inode) {
			return b, true
		}
		m.forget(b, path) // another file has that name now
	}
	if f.Inode != 0 {
		b, ok := m.byInode[devIno{f.Dev, f.Inode}]
		return b, ok
	}
	return Bait{}, false
}

// track makes dst a derivative of b. It reports the added path, or that the
// limit was reached.
func (m *Matcher) track(b Bait, dst string) (added []string, untracked bool) {
	return m.trackFile(b, event.File{Path: dst})
}

// trackFile is track for a derivative whose inode is known.
func (m *Matcher) trackFile(b Bait, f event.File) (added []string, untracked bool) {
	dst := f.Path
	if dst == "" {
		return nil, false
	}
	if old, ok := m.byPath[dst]; ok && old.Origin == "" {
		delete(m.gone, dst)
		return nil, false // a planted bait's path is already watched
	} else if !ok {
		if m.derivatives >= m.maxDerivatives {
			return nil, true
		}
		m.derivatives++
	}
	d := b
	d.Path, d.Dev, d.Inode, d.Origin = dst, f.Dev, f.Inode, b.Root()
	m.changes++
	m.byPath[dst] = d
	return []string{dst}, false
}

// forget stops tracking a derivative. Planted baits stay watched: something
// may be put back at their path. from is the path the file was removed from,
// which is another one if the bait was recognised by its inode.
func (m *Matcher) forget(b Bait, from string) {
	if b.Origin == "" {
		if strings.EqualFold(from, b.Path) {
			m.gone[b.Path] = true
		}
		return
	}
	if _, ok := m.byPath[b.Path]; ok {
		delete(m.byPath, b.Path)
		m.derivatives--
		m.changes++
	}
}

// Match returns the hits for one event: none, one, or two when an operation
// both reads from a bait and lands on another. It updates the derivative
// index as files are copied, moved and removed.
func (m *Matcher) Match(e event.Event) []Hit {
	if e.Op.TargetsProcess() {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	src := event.CanonicalPath(e.File.Path)
	dst := ""
	if e.Op.HasDest() {
		dst = event.CanonicalPath(e.DestPath)
	}
	// Look the destination up before the source updates the index: a copy
	// of a bait makes its destination a derivative, and that must not read
	// as something landing on a bait.
	landed, onBait := Bait{}, false
	was := event.File{Path: dst, Dev: e.DestDev, Inode: e.DestInode}
	itself := was.Inode != 0 && was.Dev == e.File.Dev && was.Inode == e.File.Inode // only the name's case changes
	if dst != "" && dst != src && !itself {
		landed, onBait = m.lookup(dst, was)
	}
	var hits []Hit
	if b, ok := m.lookup(src, e.File); ok {
		if h, ok := m.sourceHit(b, e, dst); ok {
			hits = append(hits, h)
		}
	} else if dst != "" && (e.Op == event.OpRename || e.Op == event.OpClone) {
		hits = m.folderHits(e, src, dst)
	}
	if onBait {
		delete(m.gone, landed.Path)
		h := Hit{Bait: landed, Kind: KindReplace, Event: e}
		switch e.Op {
		case event.OpRename:
			// Overwritten, or swapped (renamex_np)? The event is the same.
			// If swapped, the bait is at src now, with the inode it had.
			h.Added, h.Untracked = m.trackFile(landed, event.File{Path: src, Dev: was.Dev, Inode: was.Inode})
		case event.OpExchangeData:
			h.Added, h.Untracked = m.track(landed, src)
		}
		hits = append(hits, h)
	}
	for i := range hits {
		for _, p := range hits[i].Added {
			hits[i].Folders = append(hits[i].Folders, folders(p)...)
		}
		slices.Sort(hits[i].Folders)
		hits[i].Folders = slices.Compact(hits[i].Folders)
	}
	return hits
}

func (m *Matcher) sourceHit(b Bait, e event.Event, dst string) (Hit, bool) {
	h := Hit{Bait: b, Event: e}
	switch e.Op {
	case event.OpOpen:
		if event.CanonicalPath(e.File.Path) == b.Path {
			delete(m.gone, b.Path) // something was put back
		}
		h.Kind = KindRead
		if e.Access.Writes() {
			h.Kind = KindWrite
		}
	case event.OpClose:
		if !e.Modified {
			return Hit{}, false // the open was already a hit
		}
		h.Kind = KindWrite
	case event.OpTruncate:
		h.Kind = KindWrite
	case event.OpUnlink:
		h.Kind = KindRemove
		m.forget(b, event.CanonicalPath(e.File.Path))
	case event.OpRename:
		h.Kind = KindMove
		h.Added, h.Untracked = m.track(b, dst)
		m.forget(b, event.CanonicalPath(e.File.Path))
	case event.OpLink, event.OpClone, event.OpCopyFile:
		h.Kind = KindCopy
		h.Added, h.Untracked = m.track(b, dst)
	case event.OpExchangeData:
		h.Kind = KindReplace
		h.Added, h.Untracked = m.track(b, dst)
	default:
		return Hit{}, false
	}
	return h, true
}

// folderHits is for the rename or clone of a folder, which macOS reports as
// one event about the folder, whatever is in it (#178).
func (m *Matcher) folderHits(e event.Event, src, dst string) []Hit {
	kind := KindMove
	files, swapped := m.inside(src), []Bait(nil)
	if e.Op == event.OpClone {
		kind = KindCopy
	} else {
		// A folder with files in it can't be renamed onto, only swapped
		// (renamex_np), so what was in dst is in src now. Unless it is there
		// because a reload found it before this event.
		arrives := make(map[string]string, len(files))
		for _, b := range files {
			arrives[dst+b.Path[len(src):]] = b.Root()
		}
		if !strings.EqualFold(src, dst) { // not only a change of case
			swapped = slices.DeleteFunc(m.inside(dst), func(d Bait) bool { return arrives[d.Path] == d.Root() })
		}
		// Both sides are forgotten before either is tracked: they can hold
		// files of the same names.
		for _, b := range slices.Concat(files, swapped) {
			m.forget(b, b.Path)
		}
	}
	hits := m.relocate(e, kind, files, src, dst)
	return append(hits, m.relocate(e, KindReplace, swapped, dst, src)...)
}

// inside returns the tracked files in folder, at any depth, in order of path.
// Case is ignored: on most volumes it is the same folder.
func (m *Matcher) inside(folder string) []Bait {
	var out []Bait
	for p, b := range m.byPath {
		if len(p) > len(folder) && p[len(folder)] == '/' && strings.EqualFold(p[:len(folder)], folder) && !m.gone[p] {
			out = append(out, b)
		}
	}
	slices.SortFunc(out, func(a, b Bait) int { return strings.Compare(a.Path, b.Path) })
	return out
}

// relocate tracks files whose folder went from one path to another, or was
// copied there. It returns one hit per decoy, on its first file.
func (m *Matcher) relocate(e event.Event, kind Kind, files []Bait, from, to string) []Hit {
	var hits []Hit
	for _, b := range files {
		i := slices.IndexFunc(hits, func(h Hit) bool { return h.Bait.Decoy == b.Decoy && h.Bait.Category == b.Category })
		now := to + b.Path[len(from):]
		if i < 0 {
			i = len(hits)
			h := Hit{Bait: b, Kind: kind, Event: e}
			h.Event.DestPath = now // this file's, not its folder's
			hits = append(hits, h)
		}
		added, untracked := m.track(b, now)
		hits[i].Added = append(hits[i].Added, added...)
		hits[i].Untracked = hits[i].Untracked || untracked
	}
	return hits
}
