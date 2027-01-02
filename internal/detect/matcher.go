// Package detect decides whether an event touches a bait (BUILD_PROMPT §0.6)
// and groups the touches into incidents. It is platform-neutral: it sees
// only event.Event values.
package detect

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Mmolokii/trapline/internal/event"
)

// Bait is a file Trapline watches: a planted decoy, or a derivative of one
// (a copy, hard link or new name made from it).
type Bait struct {
	// Path is the canonical absolute path (event.CanonicalPath).
	Path string
	// Dev and Inode identify a planted bait's file, encoded like
	// event.File. Zero for derivatives: an event doesn't say what the inode
	// of a new copy is.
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

type paths struct{ src, dst string }

// half is what the second event of a swap must look like. macOS reports one
// swap (renamex_np) as two renames, a onto b and b onto a, and both say which
// files were where before it. So the second is no new swap, and proves that
// the first was one. Swapping them back gives other inodes at those paths.
type half struct {
	file, dest  devIno
	pid         int
	pidver      uint32
	at          time.Time
	overwritten *Bait // the bait that the first seemed to overwrite with another file
}

// halfWindow is how far apart the two can be. One system call makes both.
const halfWindow = time.Second

// Matcher holds the bait indexes. It is safe for concurrent use.
type Matcher struct {
	mu          sync.Mutex
	byPath      map[string]Bait
	byInode     map[devIno]Bait
	gone        map[string]bool // planted baits that aren't at their path now
	derivatives int
	changes     uint64 // how often the derivatives or swapped changed
	// swapped are baits that a file was renamed onto. If the two were
	// swapped, the bait is now at Path, where that file was. If it was
	// overwritten, no file has its inode any more. The event is the same, so
	// these count only once their inode is seen. order is oldest first.
	swapped map[devIno]Bait
	order   []devIno
	// halves are the renames whose mirror image may follow (half).
	halves         map[paths]half
	halfOrder      []paths
	maxDerivatives int
}

// New indexes the planted baits by path and by (dev, inode). Baits without
// an absolute path are skipped; a bait without an inode is indexed by path
// only.
func New(baits []Bait) *Matcher {
	m := &Matcher{maxDerivatives: MaxDerivatives, halves: map[paths]half{}}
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
	swapped := m.swapped
	m.swapped = map[devIno]Bait{}
	for k, b := range swapped {
		if origin, ok := m.byPath[b.Origin]; ok && origin.Origin == "" {
			m.swapped[k] = b
		}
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
	for _, b := range m.swapped {
		out = append(append(out, b.Path), folders(b.Path)...)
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
// whenever they do. One with an inode may have been swapped with a bait: it
// counts only if that file is at its path (Confirm).
func (m *Matcher) Copies() ([]Bait, uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Bait, 0, m.derivatives+len(m.swapped))
	for _, b := range m.byPath {
		if b.Origin != "" {
			out = append(out, b)
		}
	}
	for _, b := range m.swapped {
		out = append(out, b)
	}
	slices.SortFunc(out, func(a, b Bait) int {
		return cmp.Or(strings.Compare(a.Path, b.Path), cmp.Compare(a.Inode, b.Inode))
	})
	return out, m.changes
}

// Confirm says that the file b, from Copies, is at its path. It returns what
// to add to the prefilter's needles.
func (m *Matcher) Confirm(b Bait) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if now, ok := m.swapped[devIno{b.Dev, b.Inode}]; !ok || now.Path != b.Path {
		return nil // an event said more meanwhile
	}
	m.settle(b)
	return append(folders(b.Path), b.Path)
}

// Restore tracks the derivative at path that an earlier daemon knew, if the
// bait it came from is still planted. It returns what to add to the
// prefilter's needles.
func (m *Matcher) Restore(origin, path string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.byPath[origin]
	if !ok || b.Origin != "" {
		return nil
	}
	path = event.CanonicalPath(path)
	if _, known := m.byPath[path]; known {
		return nil // found by its inode, which says which bait it really is
	}
	added, _ := m.track(b, path)
	for _, p := range added {
		added = append(added, folders(p)...)
	}
	return added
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
		return b, true
	}
	if b, ok := m.swapped[devIno{f.Dev, f.Inode}]; ok {
		b.Path = path
		return m.settle(b), true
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
	d.Path, d.Dev, d.Inode, d.Origin = dst, 0, 0, b.Root()
	m.changes++
	m.byPath[dst] = d
	return []string{dst}, false
}

// maybeSwapped remembers that b may be at path now, as the file it was.
func (m *Matcher) maybeSwapped(b Bait, path string, was devIno) {
	for len(m.swapped) >= m.maxDerivatives && len(m.order) > 0 {
		delete(m.swapped, m.order[0])
		m.order = m.order[1:]
	}
	if len(m.order) >= 2*m.maxDerivatives { // most have been settled
		m.order = slices.DeleteFunc(m.order, func(k devIno) bool { _, ok := m.swapped[k]; return !ok })
	}
	b.Path, b.Dev, b.Inode, b.Origin = path, was.dev, was.ino, b.Root()
	m.swapped[was] = b
	m.order = append(m.order, was)
	m.changes++
}

// settle makes a swapped bait, which was seen at b.Path, a derivative, unless
// that is a planted bait's path, which is then not gone.
func (m *Matcher) settle(b Bait) Bait {
	origin, ok := m.byPath[b.Origin]
	if !ok {
		origin = b
	}
	if _, untracked := m.track(origin, b.Path); !untracked {
		delete(m.swapped, devIno{b.Dev, b.Inode})
	}
	b.Dev, b.Inode = 0, 0
	return b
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
	if e.Op == event.OpRename && m.secondHalf(e, src, dst) {
		return nil
	}
	// Look the destination up before the source updates the index: a copy
	// of a bait makes its destination a derivative, and that must not read
	// as something landing on a bait.
	landed, onBait := Bait{}, false
	was := event.File{Path: dst, Dev: e.DestDev, Inode: e.DestInode}
	itself := was.Inode != 0 && was.Dev == e.File.Dev && was.Inode == e.File.Inode && strings.EqualFold(src, dst) // only the name's case changes
	if dst != "" && dst != src && !itself {
		landed, onBait = m.lookup(dst, was)
	}
	var hits []Hit
	var overwritten *Bait
	if b, ok := m.lookup(src, e.File); ok {
		if h, ok := m.sourceHit(b, e, dst); ok {
			hits = append(hits, h)
		}
	} else if dst != "" && (e.Op == event.OpRename || e.Op == event.OpClone) {
		hits = m.folderHits(e, src, dst)
	}
	if onBait && len(hits) == 0 {
		overwritten = &landed
	}
	if onBait {
		delete(m.gone, landed.Path)
		h := Hit{Bait: landed, Kind: KindReplace, Event: e}
		switch e.Op {
		case event.OpRename:
			// It can be a swap (renamex_np) only if a file was there, and
			// that file must be the bait, if its inode is known.
			k := devIno{was.Dev, was.Inode}
			if was.Inode != 0 && (landed.Inode == 0 || k == devIno{landed.Dev, landed.Inode}) {
				m.maybeSwapped(landed, src, k)
				h.Added = []string{src}
			}
		case event.OpExchangeData:
			h.Added, h.Untracked = m.track(landed, src)
		}
		hits = append(hits, h)
	}
	if e.Op == event.OpRename && len(hits) > 0 && e.File.Inode != 0 && was.Inode != 0 && !itself {
		m.expectHalf(paths{dst, src}, half{
			file: devIno{was.Dev, was.Inode}, dest: devIno{e.File.Dev, e.File.Inode},
			pid: e.Process.PID, pidver: e.Process.PIDVersion, at: e.Time, overwritten: overwritten,
		})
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

func (m *Matcher) expectHalf(p paths, h half) {
	if _, ok := m.halves[p]; !ok {
		for len(m.halfOrder) >= m.maxDerivatives {
			delete(m.halves, m.halfOrder[0])
			m.halfOrder = m.halfOrder[1:]
		}
		m.halfOrder = append(m.halfOrder, p)
	}
	m.halves[p] = h
}

// secondHalf reports whether e is the second event of a swap. The first has
// raised the incident and added the needles.
func (m *Matcher) secondHalf(e event.Event, src, dst string) bool {
	p := paths{src, dst}
	h, ok := m.halves[p]
	if !ok {
		return false
	}
	delete(m.halves, p) // whatever e is, a later one isn't the second half
	m.halfOrder = slices.DeleteFunc(m.halfOrder, func(o paths) bool { return o == p })
	if h.file != (devIno{e.File.Dev, e.File.Inode}) || h.dest != (devIno{e.DestDev, e.DestInode}) ||
		h.pid != e.Process.PID || h.pidver != e.Process.PIDVersion || e.Time.Sub(h.at).Abs() > halfWindow {
		return false
	}
	if b, ok := m.swapped[h.file]; ok && b.Path == dst {
		m.settle(b)
	}
	if h.overwritten != nil {
		m.forget(*h.overwritten, h.overwritten.Path) // the other file is there now
	}
	return true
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
	if kind == KindMove {
		for k, b := range m.swapped {
			switch {
			case within(b.Path, src):
				b.Path = dst + b.Path[len(src):]
			case within(b.Path, dst):
				b.Path = src + b.Path[len(dst):]
			default:
				continue
			}
			m.swapped[k] = b
			m.changes++
		}
	}
	hits := m.relocate(e, kind, files, src, dst)
	return append(hits, m.relocate(e, KindReplace, swapped, dst, src)...)
}

// within reports whether p is in folder, at any depth. Case is ignored: on
// most volumes it is the same folder.
func within(p, folder string) bool {
	return len(p) > len(folder) && p[len(folder)] == '/' && strings.EqualFold(p[:len(folder)], folder)
}

// inside returns the tracked files in folder, in order of path.
func (m *Matcher) inside(folder string) []Bait {
	var out []Bait
	for p, b := range m.byPath {
		if within(p, folder) && !m.gone[p] {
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
