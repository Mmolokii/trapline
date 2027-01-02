package detect

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/event"
)

// TestAgainstAFileSystem plays random file operations on a made-up file
// system and tells the matcher about them the way macOS does. Afterwards every
// decoy and every copy of one must be noticed where it is now, and no other
// file, except at the path where the decoy was planted.
func TestAgainstAFileSystem(t *testing.T) {
	failed := map[string][]string{} // the shortest history of each kind
	for s := range uint64(60_000) {
		w := newWorld(s)
		for range 1 + w.r.IntN(14) {
			w.step()
			n := 0
			for _, b := range w.m.byPath {
				if b.Origin != "" {
					n++
				}
			}
			if n != w.m.derivatives {
				t.Fatalf("counted %d derivatives, there are %d:\n%s", w.m.derivatives, n, strings.Join(w.log, "\n"))
			}
		}
		for _, p := range slices.Sorted(maps.Keys(w.files)) {
			hits, what := w.m.Match(ev(event.OpOpen, p, inode(1, w.files[p]))), ""
			switch decoy := w.decoys[w.files[p]]; {
			case decoy && len(hits) == 0:
				what = "missed"
			case !decoy && len(hits) > 0 && !w.reused:
				what = "false"
			}
			if old, ok := failed[what]; what != "" && (!ok || len(w.log) < len(old)) {
				failed[what] = append(slices.Clone(w.log), "open "+p)
			}
		}
	}
	for what, log := range failed {
		t.Errorf("%s:\n%s", what, strings.Join(log, "\n"))
	}
}

const planted = "/Users/u/d0/a"

type world struct {
	r       *rand.Rand
	m       *Matcher
	files   map[string]uint64 // path → inode
	folders map[string]uint64
	decoys  map[uint64]bool // inodes of the decoy and its copies
	next    uint64
	at      time.Time
	reused  bool // another file was at the planted path, and counts as the decoy
	log     []string
}

func newWorld(seed uint64) *world {
	return &world{
		r:       rand.New(rand.NewPCG(seed, 0)), //nolint:gosec // G404: repeatable on purpose
		m:       New([]Bait{{Path: planted, Dev: 1, Inode: 100, Category: "wallet", Decoy: "exodus"}}),
		files:   map[string]uint64{planted: 100},
		folders: map[string]uint64{"/Users/u/d0": 10, "/Users/u/d1": 11, "/Users/u/d2": 12},
		decoys:  map[uint64]bool{100: true},
		next:    1000, at: t0,
	}
}

func (w *world) send(e event.Event) {
	w.at = w.at.Add(time.Microsecond)
	e.Time = w.at
	w.m.Match(e)
}

// swapped sends both events of a swap, in either order, and sometimes lets
// the daemon look at the files between them.
func (w *world) swapped(a string, ia uint64, b string, ib uint64) {
	x := ev(event.OpRename, a, inode(1, ia), dest(b), lands(1, ib))
	y := ev(event.OpRename, b, inode(1, ib), dest(a), lands(1, ia))
	if w.r.IntN(2) == 0 {
		x, y = y, x
	}
	w.send(x)
	if w.r.IntN(3) == 0 {
		w.confirm()
	}
	w.send(y)
}

func (w *world) confirm() {
	w.log = append(w.log, "confirm")
	copies, _ := w.m.Copies()
	for _, c := range copies {
		if c.Inode != 0 && w.files[c.Path] == c.Inode {
			w.m.Confirm(c)
		}
	}
}

func (w *world) step() {
	path := func() string { return fmt.Sprintf("/Users/u/d%d/%c", w.r.IntN(3), 'a'+rune(w.r.IntN(3))) }
	a, b := path(), path()
	ia, ib := w.files[a], w.files[b]
	if a == b {
		return
	}
	say := func(what string) { w.log = append(w.log, what+" "+a+" "+b) }
	switch w.r.IntN(9) {
	case 0:
		if ia == 0 {
			say("create")
			w.next++
			w.files[a] = w.next
		}
	case 1, 2:
		if ia != 0 && ib != 0 && ia != ib {
			say("swap")
			w.files[a], w.files[b] = ib, ia
			w.swapped(a, ia, b, ib)
		}
	case 3:
		if ia != 0 && ia != ib {
			say("move")
			w.files[b] = ia
			delete(w.files, a)
			e := ev(event.OpRename, a, inode(1, ia), dest(b))
			if ib != 0 {
				lands(1, ib)(&e)
			}
			w.send(e)
		}
	case 4:
		if ia != 0 && ib == 0 {
			say("clone")
			w.next++
			w.files[b], w.decoys[w.next] = w.next, w.decoys[ia]
			w.send(ev(event.OpClone, a, inode(1, ia), dest(b)))
		}
	case 5:
		if ia != 0 && ib == 0 {
			say("link")
			w.files[b] = ia
			w.send(ev(event.OpLink, a, inode(1, ia), dest(b)))
		}
	case 6:
		if ia != 0 {
			say("remove")
			delete(w.files, a)
			w.send(ev(event.OpUnlink, a, inode(1, ia)))
		}
	case 7:
		if a, b := a[:len(a)-2], b[:len(b)-2]; a != b {
			say("swap the folders of")
			now := map[string]uint64{}
			for p, i := range w.files {
				switch {
				case within(p, a):
					p = b + p[len(a):]
				case within(p, b):
					p = a + p[len(b):]
				}
				now[p] = i
			}
			w.files = now
			ia, ib := w.folders[a], w.folders[b]
			w.folders[a], w.folders[b] = ib, ia
			w.swapped(a, ia, b, ib)
		}
	case 8:
		w.confirm()
	}
	if i := w.files[planted]; i != 0 && !w.decoys[i] {
		w.reused = true
	}
}
