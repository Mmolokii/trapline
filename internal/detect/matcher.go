// Package detect decides whether an event touches a bait (BUILD_PROMPT §0.6)
// and groups the touches into incidents. It is platform-neutral: it sees
// only event.Event values.
package detect

import (
	"fmt"
	"slices"
	"sync"

	"github.com/Mmolokii/trapline/internal/event"
)

// Bait is a file Trapline watches: a planted decoy, or a derivative of one
// (a copy, hard link or new name made from it).
type Bait struct {
	// Path is the canonical absolute path (event.CanonicalPath).
	Path string
	// Dev and Inode identify a planted bait's file, encoded like
	// event.File. Zero for derivatives, whose inode isn't known.
	Dev, Inode uint64
	Category   string
	Decoy      string
	Severity   string
	// Origin is the planted bait a derivative came from; empty for a
	// planted bait.
	Origin string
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
	// event; the caller adds them to the prefilter's needles.
	Added []string
	// Untracked means the event made a derivative that isn't tracked,
	// because MaxDerivatives was reached. The hit itself still counts.
	Untracked bool
	// Related is the incident the woken process was frozen for, for
	// KindUnfreeze.
	Related string
}

// MaxDerivatives bounds how many derivatives are tracked, so a process that
// copies a bait over and over can't grow the daemon's memory without limit.
// Touching the planted baits is always detected; only copies of copies past
// the limit go unwatched (and each such copy is itself reported).
const MaxDerivatives = 4096

type devIno struct{ dev, ino uint64 }

// Matcher holds the bait indexes. It is safe for concurrent use.
type Matcher struct {
	mu             sync.Mutex
	byPath         map[string]Bait
	byInode        map[devIno]Bait
	derivatives    int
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
	old := m.byPath
	m.byPath, m.byInode, m.derivatives = map[string]Bait{}, map[devIno]Bait{}, 0
	for _, b := range baits {
		b.Path = event.CanonicalPath(b.Path)
		if b.Path == "" {
			continue
		}
		b.Origin = ""
		m.byPath[b.Path] = b
		if b.Inode != 0 {
			m.byInode[devIno{b.Dev, b.Inode}] = b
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

// Needles returns every tracked path, sorted: the prefilter's needle set.
func (m *Matcher) Needles() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.byPath))
	for p := range m.byPath {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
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
		return nil, false // a planted bait's path is already watched
	} else if !ok {
		if m.derivatives >= m.maxDerivatives {
			return nil, true
		}
		m.derivatives++
	}
	d := b
	d.Path, d.Dev, d.Inode, d.Origin = dst, 0, 0, b.Root()
	m.byPath[dst] = d
	return []string{dst}, false
}

// forget stops tracking a derivative at path. Planted baits stay watched:
// something may be put back at their path.
func (m *Matcher) forget(b Bait) {
	if b.Origin == "" {
		return
	}
	if _, ok := m.byPath[b.Path]; ok {
		delete(m.byPath, b.Path)
		m.derivatives--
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
	if dst != "" && dst != src {
		landed, onBait = m.byPath[dst]
	}
	var hits []Hit
	if b, ok := m.lookup(src, e.File); ok {
		if h, ok := m.sourceHit(b, e, dst); ok {
			hits = append(hits, h)
		}
	}
	if onBait {
		hits = append(hits, Hit{Bait: landed, Kind: KindReplace, Event: e})
	}
	return hits
}

func (m *Matcher) sourceHit(b Bait, e event.Event, dst string) (Hit, bool) {
	h := Hit{Bait: b, Event: e}
	switch e.Op {
	case event.OpOpen:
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
		m.forget(b)
	case event.OpRename:
		h.Kind = KindMove
		h.Added, h.Untracked = m.track(b, dst)
		m.forget(b)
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
