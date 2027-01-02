package detect

import (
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
	if !m.Restore(seed, event.File{Path: "/tmp/a", Dev: 1, Inode: 9}) {
		t.Fatal("not restored")
	}
	if m.Restore("/Users/u/gone", event.File{Path: "/tmp/b"}) || m.Restore("/private/tmp/a", event.File{Path: "/tmp/c"}) || m.Restore(seed, event.File{Path: login}) {
		t.Error("restored a copy of something that isn't planted, or over a bait")
	}
	h := m.Match(ev(event.OpOpen, "/private/tmp/a", inode(1, 9)))
	wantHits(t, "read", h, KindRead)
	if h[0].Bait.Origin != seed || h[0].Bait.Decoy != "exodus" {
		t.Errorf("%+v", h[0].Bait)
	}
}
