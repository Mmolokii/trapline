package detect

import (
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Mmolokii/trapline/internal/event"
)

const note = "/Users/u/note.txt"

func lands(dev, ino uint64) func(*event.Event) {
	return func(e *event.Event) { e.DestDev, e.DestInode = dev, ino }
}

// A harmless file is swapped with a decoy: the event is that of a rename
// onto it, and the decoy has the harmless file's name from then on.
func TestSwappingAFileWithADecoy(t *testing.T) {
	m := New(testBaits())
	hits := m.Match(ev(event.OpRename, note, inode(1, 7), dest(seed), lands(1, 100)))
	wantHits(t, "swap", hits, KindReplace)
	if h := hits[0]; len(h.Added) != 1 || h.Added[0] != note {
		t.Fatalf("its new name isn't watched: %+v", h)
	}
	wantHits(t, "read", m.Match(ev(event.OpOpen, note, inode(1, 100))), KindRead)
	wantHits(t, "moved", m.Match(ev(event.OpRename, note, inode(1, 100), dest("/private/tmp/stage/x"), lands(0, 0))), KindMove)
	wantHits(t, "read there", m.Match(ev(event.OpOpen, "/private/tmp/stage/x", inode(1, 100))), KindRead)
}

func TestOverwritingADecoyLeavesNoFalseCopy(t *testing.T) {
	// It was no swap: another file gets that name later.
	for what, other := range map[string]func(*event.Event){"another file": inode(1, 8), "on another volume": inode(2, 100)} {
		m := New(testBaits())
		m.Match(ev(event.OpRename, note, inode(1, 7), dest(seed), lands(1, 100)))
		wantHits(t, what, m.Match(ev(event.OpOpen, note, other)))
		wantHits(t, what+": lands there", m.Match(ev(event.OpRename, "/Users/u/foo", inode(1, 9), dest(note))))
		wantHits(t, what+": is copied there", m.Match(ev(event.OpClone, "/Users/u/foo", inode(1, 9), dest(note))))
		if m.Derivatives() != 0 {
			t.Errorf("%s: %d derivatives", what, m.Derivatives())
		}
		wantHits(t, what+": whatever is at a decoy's own path counts", m.Match(ev(event.OpOpen, seed, other)), KindRead)
	}
}

func TestSwappingAFileWithACopy(t *testing.T) {
	m := New(testBaits())
	m.Match(ev(event.OpClone, seed, dest("/Users/u/copy")))
	wantHits(t, "swap", m.Match(ev(event.OpRename, note, inode(1, 7), dest("/Users/u/copy"), lands(1, 300))), KindReplace)
	h := m.Match(ev(event.OpOpen, note, inode(1, 300)))
	wantHits(t, "read", h, KindRead)
	if h[0].Bait.Origin != seed {
		t.Errorf("%+v", h[0].Bait)
	}
}

func TestLandingOnADecoyKnownByInode(t *testing.T) {
	m := New(testBaits())
	wantHits(t, "another spelling", m.Match(ev(event.OpRename, note, inode(1, 7), dest("/Users/u/SEED"), lands(1, 100))), KindReplace)
	// Renaming a decoy to another case of its own name lands on itself.
	m = New(testBaits())
	wantHits(t, "itself", m.Match(ev(event.OpRename, seed, inode(1, 100), dest(seed[:len(seed)-4]+"SECO"), lands(1, 100))), KindMove)
}

func TestExchangeDataWithADecoy(t *testing.T) {
	m := New(testBaits())
	m.Match(ev(event.OpExchangeData, note, inode(1, 7), dest(seed)))
	wantHits(t, "the content moved, the inode didn't", m.Match(ev(event.OpOpen, note, inode(1, 7))), KindRead)
}

func TestCopiesAcrossARestart(t *testing.T) {
	m := New(testBaits())
	_, before := m.Copies()
	m.Match(ev(event.OpOpen, seed))
	if got, n := m.Copies(); len(got) != 0 || n != before {
		t.Errorf("reading changed the copies: %v, %d", got, n-before)
	}
	m.Match(ev(event.OpClone, seed, dest("/Users/u/b")))
	m.Match(ev(event.OpClone, seed, dest("/Users/u/a")))
	got, n := m.Copies()
	if len(got) != 2 || got[0].Path != "/Users/u/a" || got[1].Path != "/Users/u/b" || got[0].Origin != seed || n == before {
		t.Fatalf("%+v, %d", got, n-before)
	}
	m.Match(ev(event.OpUnlink, "/Users/u/b"))
	if got, after := m.Copies(); len(got) != 1 || after == n {
		t.Errorf("after deleting one: %+v, %d", got, after-n)
	}

	m = New(testBaits())
	if got := m.Restore(seed, "/tmp/x/a"); !slices.Equal(got, []string{"/private/tmp/x/a", "/private/tmp", "/private/tmp/x"}) {
		t.Fatalf("needles %v", got)
	}
	if m.Restore("/Users/u/gone", "/tmp/b") != nil || m.Restore("/private/tmp/x/a", "/tmp/c") != nil || m.Restore(seed, login) != nil {
		t.Error("restored a copy of something that isn't planted, or over a bait")
	}
	h := m.Match(ev(event.OpOpen, "/private/tmp/x/a", inode(1, 9)))
	wantHits(t, "read", h, KindRead)
	if h[0].Bait.Origin != seed || h[0].Bait.Decoy != "exodus" {
		t.Errorf("%+v", h[0].Bait)
	}
}

func TestPuttingADecoyBackLeavesNoFalseCopy(t *testing.T) {
	m := New(testBaits())
	m.Match(ev(event.OpRename, seed, inode(1, 100), dest("/Users/u/bak")))
	m.Match(ev(event.OpRename, "/Users/u/bak", inode(1, 100), dest(seed)))
	wantHits(t, "another file", m.Match(ev(event.OpOpen, "/Users/u/bak", inode(1, 8))))
}

func TestAFolderWithAnOverwritingFilesOldName(t *testing.T) {
	const d, e = "/Users/u/d", "/Users/u/e"
	m := New(testBaits())
	m.Match(ev(event.OpRename, d+"/x", inode(1, 7), dest(seed), lands(1, 100)))
	wantHits(t, "its folder moves", m.Match(ev(event.OpRename, d, dest(e))))
	wantHits(t, "another file", m.Match(ev(event.OpOpen, e+"/x", inode(1, 8))))
	// Had it been a swap, the decoy went along.
	if !slices.Contains(m.Needles(), e+"/x") {
		t.Errorf("needles %v", m.Needles())
	}
	m.Match(ev(event.OpRename, "/Users/u/f", dest(e))) // a swap of folders
	if !slices.Contains(m.Needles(), "/Users/u/f/x") {
		t.Errorf("after a swap of folders: %v", m.Needles())
	}
	got, _ := m.Copies()
	if len(got) != 1 || got[0].Path != "/Users/u/f/x" || got[0].Inode != 100 {
		t.Fatalf("%+v", got)
	}
	stale := got[0]
	stale.Path = e + "/x"
	if m.Confirm(stale) != nil {
		t.Error("confirmed where it was before")
	}
	if n := m.Confirm(got[0]); !slices.Contains(n, "/Users/u/f") || !slices.Contains(n, "/Users/u/f/x") {
		t.Errorf("needles %v", n)
	}
	wantHits(t, "confirmed: its folder moves", m.Match(ev(event.OpRename, "/Users/u/f", dest(d))), KindMove)
	if m.Confirm(got[0]) != nil {
		t.Error("confirmed twice")
	}
}

func TestALateEventDoesntHideASwap(t *testing.T) {
	m := New(testBaits())
	m.Match(ev(event.OpClone, seed, dest("/Users/u/copy")))
	m.Match(ev(event.OpRename, note, inode(1, 7), dest("/Users/u/copy"), lands(1, 300)))
	wantHits(t, "the harmless file, before the swap", m.Match(ev(event.OpOpen, note, inode(1, 7))))
	wantHits(t, "the copy", m.Match(ev(event.OpOpen, note, inode(1, 300))), KindRead)
}

func TestOnlyADecoyCanBeSwappedAway(t *testing.T) {
	m := New(testBaits())
	// Another file is at the decoy's path by now.
	wantHits(t, "lands", m.Match(ev(event.OpRename, note, inode(1, 7), dest(seed), lands(1, 55))), KindReplace)
	wantHits(t, "that file", m.Match(ev(event.OpOpen, note, inode(1, 55))))
	// Two names of one file, which isn't a change of case.
	wantHits(t, "a hard link", m.Match(ev(event.OpRename, note, inode(1, 100), dest(seed), lands(1, 100))), KindMove, KindReplace)
}

func TestReplaceKeepsPossibleSwaps(t *testing.T) {
	m := New(testBaits())
	m.Match(ev(event.OpRename, note, inode(1, 7), dest(seed), lands(1, 100)))
	m.Match(ev(event.OpRename, note+"2", inode(1, 8), dest(login), lands(1, 200)))
	m.Replace(testBaits()[:1])
	got, _ := m.Copies()
	if len(got) != 1 || got[0].Path != note {
		t.Errorf("%+v", got)
	}
}

func TestPossibleSwapsAreBounded(t *testing.T) {
	m := New(testBaits())
	m.maxDerivatives = 3
	for i := range uint64(50) {
		m.Match(ev(event.OpClone, seed, dest("/Users/u/copy")))
		m.Match(ev(event.OpRename, fmt.Sprintf("%s%d", note, i), inode(1, 1000+i), dest("/Users/u/copy"), lands(1, 2000+i)))
		if i%2 == 0 {
			m.Match(ev(event.OpOpen, note, inode(1, 2000+i))) // it was one
			m.Match(ev(event.OpUnlink, note))
		}
	}
	if len(m.swapped.m) > 3 || len(m.swapped.order) > 7 || m.Derivatives() != 0 {
		t.Errorf("%d possible swaps, %d in order, %d derivatives", len(m.swapped.m), len(m.swapped.order), m.Derivatives())
	}
	// The newest are kept.
	wantHits(t, "newest", m.Match(ev(event.OpOpen, note+"49", inode(1, 2049))), KindRead)
}

func TestWhatIsNoPossibleSwap(t *testing.T) {
	m := New(testBaits())
	// Nothing is known about a file at the copy's path.
	m.Match(ev(event.OpClone, seed, dest("/Users/u/copy")))
	if h := m.Match(ev(event.OpRename, note, dest("/Users/u/copy"))); len(h) != 1 || len(h[0].Added) != 0 {
		t.Errorf("no inode: %+v", h)
	}
	if got, _ := m.Copies(); len(got) != 1 {
		t.Errorf("%+v", got)
	}
}

func TestSwappingTwoDecoys(t *testing.T) {
	m := New(testBaits())
	wantHits(t, "swap", m.Match(ev(event.OpRename, seed, inode(1, 100), dest(login), lands(1, 200))), KindMove, KindReplace)
	got, _ := m.Copies()
	if len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	m.Confirm(got[0])
	if got, _ := m.Copies(); len(got) != 0 {
		t.Errorf("a planted path became a copy: %+v", got)
	}
	wantHits(t, "the first one's folder", m.Match(ev(event.OpRename, exodus, dest("/private/tmp/stage/x"))), KindMove)
}

func TestSettledSwapsAreForgotten(t *testing.T) {
	m := New(testBaits())
	m.maxDerivatives = 3
	for i := range uint64(50) {
		m.Match(ev(event.OpClone, seed, dest("/Users/u/copy")))
		m.Match(ev(event.OpRename, note, inode(1, 1000+i), dest("/Users/u/copy"), lands(1, 2000+i)))
		m.Match(ev(event.OpOpen, note, inode(1, 2000+i)))
		m.Match(ev(event.OpUnlink, note))
	}
	if len(m.swapped.m) != 0 || len(m.swapped.order) > 7 {
		t.Errorf("%d possible swaps, %d in order", len(m.swapped.m), len(m.swapped.order))
	}
}

// With no room for another copy, a swapped one still counts each time.
func TestASwapAtTheLimit(t *testing.T) {
	m := New(testBaits())
	m.maxDerivatives = 1
	m.Match(ev(event.OpClone, seed, dest("/Users/u/copy")))
	m.Match(ev(event.OpRename, note, inode(1, 7), dest("/Users/u/copy"), lands(1, 300)))
	m.Match(ev(event.OpClone, seed, dest("/Users/u/another"))) // the last one there is room for
	for range 2 {
		wantHits(t, "read", m.Match(ev(event.OpOpen, note, inode(1, 300))), KindRead)
	}
}

// Where a moved decoy is was found out by its inode, which the saved list
// doesn't overrule: it has the decoy that was planted at the path before.
func TestRestoreKeepsWhatIsKnown(t *testing.T) {
	baits := testBaits()
	baits[0].Gone, baits[0].Now = true, "/Users/u/five/seed.seco"
	m := New(baits)
	if got := m.Restore(login, "/Users/u/five/seed.seco"); got != nil {
		t.Errorf("needles %v", got)
	}
	h := m.Match(ev(event.OpOpen, "/Users/u/five/seed.seco"))
	if len(h) != 1 || h[0].Bait.Decoy != "exodus" || h[0].Bait.Origin != seed {
		t.Errorf("%+v", h)
	}
}

// macOS reports a swap as two renames, seen in either order. Afterwards each
// file must be known where it is, and the two are one incident.
func TestBothHalvesOfASwap(t *testing.T) {
	const other = "/Users/u/copy/x"
	for _, order := range []string{"ab", "ba"} {
		for _, path := range []string{seed, other} {
			for _, confirmed := range []bool{false, true} { // by the daemon, between the two
				what := fmt.Sprintf("%s %s %v", order, path, confirmed)
				m := New(testBaits())
				ino := uint64(100)
				if path == other {
					ino = 300
					m.Match(ev(event.OpClone, seed, dest(other)))
				}
				a := ev(event.OpRename, note, inode(1, 7), dest(path), lands(1, ino))
				b := ev(event.OpRename, path, inode(1, ino), dest(note), lands(1, 7))
				if order == "ba" {
					a, b = b, a
				}
				if h := m.Match(a); len(h) != 1 {
					t.Errorf("%s: first half: %+v", what, h)
				}
				if c, _ := m.Copies(); confirmed {
					for _, b := range c {
						m.Confirm(b)
					}
				}
				wantHits(t, what+": second half", m.Match(b))
				if c, _ := m.Copies(); len(c) != 1 || c[0].Path != note || c[0].Inode != 0 {
					t.Errorf("%s: copies: %+v", what, c)
				}
				wantHits(t, what+": the decoy", m.Match(ev(event.OpOpen, note, inode(1, ino))), KindRead)
				if path == other {
					wantHits(t, what+": the harmless file", m.Match(ev(event.OpOpen, path, inode(1, 7))))
				}
				wantHits(t, what+": its folder", m.Match(ev(event.OpRename, filepath.Dir(path), dest("/private/tmp/q"))))
				wantHits(t, what+": the decoy moves", m.Match(ev(event.OpRename, note, inode(1, ino), dest("/private/tmp/r"))), KindMove)

				// A swap back isn't the second half of anything.
				m = New(testBaits())
				m.Match(ev(event.OpClone, seed, dest(other)))
				if path == seed {
					continue
				}
				m.Match(a)
				m.Match(b)
				if h := m.Match(ev(event.OpRename, note, inode(1, ino), dest(path), lands(1, 7))); len(h) != 1 {
					t.Errorf("%s: back: %+v", what, h)
				}
				wantHits(t, what+": back, second half", m.Match(ev(event.OpRename, path, inode(1, 7), dest(note), lands(1, ino))))
				wantHits(t, what+": back, the decoy", m.Match(ev(event.OpOpen, path, inode(1, ino))), KindRead)
				wantHits(t, what+": back, the harmless file", m.Match(ev(event.OpOpen, note, inode(1, 7))))
			}
		}
	}
}

func TestBothHalvesOfAFolderSwap(t *testing.T) {
	const plain = "/Users/u/plain"
	for _, order := range []string{"ab", "ba"} {
		m := New(testBaits())
		a := ev(event.OpRename, exodus, inode(1, 50), dest(plain), lands(1, 51))
		b := ev(event.OpRename, plain, inode(1, 51), dest(exodus), lands(1, 50))
		if order == "ba" {
			a, b = b, a
		}
		if h := m.Match(a); len(h) != 1 {
			t.Errorf("%s: %+v", order, h)
		}
		wantHits(t, order+": second half", m.Match(b))
		wantHits(t, order+": the decoy's folder moves", m.Match(ev(event.OpRename, plain, dest("/Users/u/q"))), KindMove)
		wantHits(t, order+": the other one does", m.Match(ev(event.OpRename, exodus, dest("/Users/u/r"))))
	}
}

func TestBothHalvesOfSwappingTwoDecoys(t *testing.T) {
	m := New(testBaits())
	wantHits(t, "first", m.Match(ev(event.OpRename, seed, inode(1, 100), dest(login), lands(1, 200))), KindMove, KindReplace)
	wantHits(t, "second", m.Match(ev(event.OpRename, login, inode(1, 200), dest(seed), lands(1, 100))))
	wantHits(t, "one's folder", m.Match(ev(event.OpRename, filepath.Dir(seed), dest("/private/tmp/a"))), KindMove)
	wantHits(t, "the other's", m.Match(ev(event.OpRename, filepath.Dir(login), dest("/private/tmp/b"))), KindMove)
}

func TestWhatIsNoSecondHalf(t *testing.T) {
	first := ev(event.OpRename, seed, inode(1, 100), dest(note), lands(1, 7))
	second := func() event.Event { return ev(event.OpRename, note, inode(1, 7), dest(seed), lands(1, 100)) }
	for what, change := range map[string]func(*event.Event){
		"another file":        func(e *event.Event) { e.File.Inode = 8 },
		"onto another file":   func(e *event.Event) { e.DestInode = 101 },
		"another process":     func(e *event.Event) { e.Process.PID++ },
		"a reused process ID": func(e *event.Event) { e.Process.PIDVersion++ },
		"much later":          func(e *event.Event) { e.Time = e.Time.Add(halfWindow + 1) },
		"much earlier":        func(e *event.Event) { e.Time = e.Time.Add(-halfWindow - 1) },
	} {
		m := New(testBaits())
		m.Match(first)
		e := second()
		change(&e)
		if h := m.Match(e); len(h) == 0 {
			t.Errorf("%s: ignored", what)
		}
		if len(m.halves.m) != 1 { // only its own
			t.Errorf("%s: %d expected", what, len(m.halves.m))
		}
	}
	m := New(testBaits())
	m.Match(first)
	wantHits(t, "second", m.Match(second()))
	if h := m.Match(second()); len(h) == 0 {
		t.Error("a third was ignored")
	}
}

func TestExpectedHalvesAreBounded(t *testing.T) {
	m := New(testBaits())
	m.maxDerivatives = 3
	for i := range uint64(20) {
		m.Match(ev(event.OpRename, fmt.Sprintf("%s%d", note, i), inode(1, 1000+i), dest(seed), lands(1, 100)))
	}
	if len(m.halves.m) != 3 || len(m.halves.order) > 6 {
		t.Errorf("%d expected, %d in order", len(m.halves.m), len(m.halves.order))
	}
}

// An overwritten copy is gone: the file there now isn't one, and must not be
// saved as one.
func TestAnOverwrittenCopyIsForgotten(t *testing.T) {
	m := New(testBaits())
	m.Match(ev(event.OpClone, seed, dest("/Users/u/copy")))
	wantHits(t, "overwrite", m.Match(ev(event.OpRename, note, inode(1, 7), dest("/Users/u/copy"), lands(1, 300))), KindReplace)
	wantHits(t, "the other file", m.Match(ev(event.OpOpen, "/Users/u/copy", inode(1, 7))))
	wantHits(t, "it moves", m.Match(ev(event.OpRename, "/Users/u/copy", inode(1, 7), dest("/Users/u/work.txt"))))
	for _, c := range func() []Bait { c, _ := m.Copies(); return c }() {
		if c.Inode != 300 {
			t.Errorf("still a copy: %+v", c)
		}
	}
}

// What the second half shows counts, even if the first one's inode was
// unknown, or the file has been seen under another spelling since.
func TestTheSecondHalfAlwaysTracks(t *testing.T) {
	m := New(testBaits())
	m.Match(ev(event.OpRename, "/Users/u/tmp", inode(1, 55), dest(seed), lands(1, 100))) // saved anew
	first := m.Match(ev(event.OpRename, note, inode(1, 7), dest(seed), lands(1, 55)))
	if len(first) != 1 || !slices.Contains(first[0].Added, note) {
		t.Errorf("first half: %+v", first)
	}
	if !slices.Contains(m.Needles(), note) {
		t.Error("a reload between the two would forget to look for it")
	}
	m.Match(ev(event.OpRename, seed, inode(1, 55), dest(note), lands(1, 7)))
	wantHits(t, "rewritten decoy", m.Match(ev(event.OpOpen, note, inode(1, 55))), KindRead)

	m = New(testBaits())
	m.Match(ev(event.OpClone, seed, dest("/Users/u/copy")))
	m.Match(ev(event.OpRename, note, inode(1, 7), dest("/Users/u/copy"), lands(1, 300)))
	m.Match(ev(event.OpOpen, "/Users/u/NOTE", inode(1, 300)))
	m.Match(ev(event.OpRename, "/Users/u/copy", inode(1, 300), dest(note), lands(1, 7)))
	wantHits(t, "after another spelling", m.Match(ev(event.OpOpen, note, inode(1, 300))), KindRead)
}

func TestSwappingFoldersWithCopiesOfOneDecoy(t *testing.T) {
	m := New(testBaits())
	m.Match(ev(event.OpClone, filepath.Dir(seed), inode(1, 50), dest("/Users/u/p")))
	m.Match(ev(event.OpClone, filepath.Dir(seed), inode(1, 50), dest("/Users/u/q")))
	m.Match(ev(event.OpRename, "/Users/u/p", inode(1, 51), dest("/Users/u/q"), lands(1, 52)))
	for _, f := range []string{"/Users/u/p/", "/Users/u/q/"} {
		wantHits(t, f, m.Match(ev(event.OpOpen, f+filepath.Base(seed))), KindRead)
	}
}

func TestTheSameSwapOverAndOverTakesNoMemory(t *testing.T) {
	m := New(testBaits())
	m.maxDerivatives = 3
	for range 1000 {
		m.Match(ev(event.OpLink, seed, inode(1, 100), dest("/Users/u/h")))
		m.Match(ev(event.OpRename, note, inode(1, 7), dest("/Users/u/h"), lands(1, 100)))
		m.Match(ev(event.OpUnlink, "/Users/u/h", inode(1, 7)))
	}
	if len(m.swapped.order) > 6 || len(m.halves.order) > 6 {
		t.Errorf("%d and %d in order", len(m.swapped.order), len(m.halves.order))
	}
}

// The swapped decoy isn't confirmed yet, so moving its folder is no hit. Its
// place must still be right after both halves.
func TestAFolderSwapWithAnUnconfirmedDecoy(t *testing.T) {
	const p, q = "/Users/u/p", "/Users/u/q"
	m := New(testBaits())
	m.Match(ev(event.OpRename, p+"/x", inode(1, 7), dest(seed), lands(1, 100)))
	wantHits(t, "first half", m.Match(ev(event.OpRename, p, inode(1, 50), dest(q), lands(1, 51))))
	wantHits(t, "second half", m.Match(ev(event.OpRename, q, inode(1, 51), dest(p), lands(1, 50))))
	if c, _ := m.Copies(); len(c) != 1 || c[0].Path != q+"/x" {
		t.Errorf("%+v", c)
	}
}
