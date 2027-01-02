package detect

import (
	"slices"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/event"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

const (
	seed  = "/Users/u/Library/Application Support/Exodus/exodus.wallet/seed.seco"
	login = "/Users/u/Library/Application Support/Vivaldi/Default/Login Data"
)

func testBaits() []Bait {
	return []Bait{
		{Path: seed, Dev: 1, Inode: 100, Category: "wallet", Decoy: "exodus", Severity: "freeze"},
		{Path: login, Dev: 1, Inode: 200, Category: "browser", Decoy: "vivaldi", Severity: "freeze"},
	}
}

var stealer = event.Process{PID: 4242, PIDVersion: 17, Executable: "/usr/bin/osascript", PlatformBinary: true}

func ev(op event.Op, path string, mod ...func(*event.Event)) event.Event {
	e := event.Event{Time: t0, Seq: 1, Op: op, File: event.File{Path: path}, Process: stealer}
	if op == event.OpOpen {
		e.Access = event.AccessRead
	}
	for _, m := range mod {
		m(&e)
	}
	return e
}

func dest(p string) func(*event.Event) { return func(e *event.Event) { e.DestPath = p } }
func inode(dev, ino uint64) func(*event.Event) {
	return func(e *event.Event) { e.File.Dev, e.File.Inode = dev, ino }
}

func kinds(hits []Hit) []Kind {
	out := make([]Kind, len(hits))
	for i, h := range hits {
		out[i] = h.Kind
	}
	return out
}

func TestMatchOperationsOnABait(t *testing.T) {
	cases := []struct {
		name string
		e    event.Event
		want []Kind
	}{
		{"read", ev(event.OpOpen, seed), []Kind{KindRead}},
		{"open for write", ev(event.OpOpen, seed, func(e *event.Event) { e.Access = event.AccessWrite }), []Kind{KindWrite}},
		{"truncate", ev(event.OpTruncate, seed), []Kind{KindWrite}},
		{"close after modifying", ev(event.OpClose, seed, func(e *event.Event) { e.Modified = true }), []Kind{KindWrite}},
		{"close without modifying", ev(event.OpClose, seed), nil},
		{"unlink", ev(event.OpUnlink, seed), []Kind{KindRemove}},
		{"rename away", ev(event.OpRename, seed, dest("/private/tmp/x")), []Kind{KindMove}},
		{"hard link", ev(event.OpLink, seed, dest("/private/tmp/x")), []Kind{KindCopy}},
		{"clone (Finder copy)", ev(event.OpClone, seed, dest("/private/tmp/x")), []Kind{KindCopy}},
		{"copyfile", ev(event.OpCopyFile, seed, dest("/private/tmp/x")), []Kind{KindCopy}},
		{"exchangedata", ev(event.OpExchangeData, seed, dest("/private/tmp/x")), []Kind{KindReplace}},
		{"rename onto a bait", ev(event.OpRename, "/private/tmp/x", dest(seed)), []Kind{KindReplace}},
		{"clone onto a bait", ev(event.OpClone, "/private/tmp/x", dest(seed)), []Kind{KindReplace}},
		{"exchangedata with a bait as destination", ev(event.OpExchangeData, "/private/tmp/x", dest(seed)), []Kind{KindReplace}},
		{"unrelated open", ev(event.OpOpen, "/private/tmp/x"), nil},
		{"same name, other folder", ev(event.OpOpen, "/Users/u/seed.seco"), nil},
		{"signal", event.Event{Time: t0, Op: event.OpSignal, Process: stealer, Target: &stealer, Signal: 19}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := New(testBaits())
			hits := m.Match(c.e)
			if got := kinds(hits); !slices.Equal(got, c.want) {
				t.Fatalf("kinds %v, want %v", got, c.want)
			}
			for _, h := range hits {
				if h.Bait.Path != seed || h.Bait.Decoy != "exodus" || h.Event.Process.PID != 4242 {
					t.Errorf("hit %+v", h)
				}
			}
		})
	}
}

func TestMatchByInodeCatchesOtherSpellings(t *testing.T) {
	m := New(testBaits())
	// APFS is case-insensitive: the same file under another case, or a hard
	// link made before Trapline started, has another path but the same inode.
	for _, p := range []string{"/Users/u/Library/Application Support/Exodus/exodus.wallet/SEED.seco", "/Users/u/old-link"} {
		hits := m.Match(ev(event.OpOpen, p, inode(1, 100)))
		if len(hits) != 1 || hits[0].Bait.Path != seed {
			t.Errorf("%s: %+v", p, hits)
		}
	}
	if hits := m.Match(ev(event.OpOpen, "/private/tmp/x", inode(2, 100))); len(hits) != 0 {
		t.Errorf("same inode on another device matched: %+v", hits)
	}
	if hits := m.Match(ev(event.OpOpen, "/private/tmp/x", inode(0, 0))); len(hits) != 0 {
		t.Errorf("an event without an inode matched: %+v", hits)
	}
}

func TestDerivativesAreTrackedAndMatched(t *testing.T) {
	m := New(testBaits())
	// Finder copies the wallet to the Desktop...
	hits := m.Match(ev(event.OpClone, seed, dest("/Users/u/Desktop/seed.seco")))
	if len(hits) != 1 || !slices.Equal(hits[0].Added, []string{"/Users/u/Desktop/seed.seco"}) {
		t.Fatalf("clone: %+v", hits)
	}
	// ...then the copy is renamed and zipped by another process.
	hits = m.Match(ev(event.OpRename, "/Users/u/Desktop/seed.seco", dest("/private/tmp/stage/a.bin")))
	if len(hits) != 1 || hits[0].Kind != KindMove || !slices.Equal(hits[0].Added, []string{"/private/tmp/stage/a.bin"}) {
		t.Fatalf("rename of the copy: %+v", hits)
	}
	hits = m.Match(ev(event.OpOpen, "/private/tmp/stage/a.bin"))
	if len(hits) != 1 {
		t.Fatalf("open of the renamed copy: %+v", hits)
	}
	d := hits[0].Bait
	if d.Origin != seed || d.Decoy != "exodus" || d.Severity != "freeze" || d.Path != "/private/tmp/stage/a.bin" {
		t.Errorf("derivative %+v should carry its origin and the bait's details", d)
	}
	// The old name no longer matches; the new one is a needle.
	if hits := m.Match(ev(event.OpOpen, "/Users/u/Desktop/seed.seco")); len(hits) != 0 {
		t.Errorf("old name of a renamed copy still matches: %+v", hits)
	}
	needles := m.Needles()
	if !slices.Contains(needles, "/private/tmp/stage/a.bin") || slices.Contains(needles, "/Users/u/Desktop/seed.seco") {
		t.Errorf("needles %v", needles)
	}
	// Deleting the copy stops tracking it; the planted bait stays.
	m.Match(ev(event.OpUnlink, "/private/tmp/stage/a.bin"))
	if hits := m.Match(ev(event.OpOpen, "/private/tmp/stage/a.bin")); len(hits) != 0 {
		t.Errorf("deleted copy still matches: %+v", hits)
	}
	m.Match(ev(event.OpUnlink, seed))
	if hits := m.Match(ev(event.OpOpen, seed)); len(hits) != 1 {
		t.Errorf("a planted bait must stay watched after an unlink (it may be put back): %+v", hits)
	}
}

func TestHardLinkSharesTheInode(t *testing.T) {
	m := New(testBaits())
	m.Match(ev(event.OpLink, seed, dest("/Users/u/x")))
	// The link is tracked by path, and as a hard link it has the bait's inode.
	if hits := m.Match(ev(event.OpOpen, "/Users/u/x")); len(hits) != 1 || hits[0].Bait.Origin != seed {
		t.Errorf("open of a hard link: %+v", hits)
	}
}

func TestMovingAPlantedBaitKeepsWatchingIt(t *testing.T) {
	m := New(testBaits())
	m.Match(ev(event.OpRename, seed, dest("/private/tmp/stolen.seco")))
	hits := m.Match(ev(event.OpOpen, "/private/tmp/stolen.seco"))
	if len(hits) != 1 || hits[0].Bait.Decoy != "exodus" {
		t.Fatalf("moved bait: %+v", hits)
	}
	// Its original path still matches too: something may be put back there.
	if hits := m.Match(ev(event.OpOpen, seed)); len(hits) != 1 {
		t.Errorf("original path of a moved bait: %+v", hits)
	}
}

func TestExchangeDataSwapsTracking(t *testing.T) {
	m := New(testBaits())
	hits := m.Match(ev(event.OpExchangeData, seed, dest("/private/tmp/x")))
	if len(hits) != 1 || !slices.Equal(hits[0].Added, []string{"/private/tmp/x"}) {
		t.Fatalf("exchangedata: %+v", hits)
	}
	if hits := m.Match(ev(event.OpOpen, "/private/tmp/x")); len(hits) != 1 {
		t.Errorf("the bait's content now lives at the destination: %+v", hits)
	}
}

func TestDerivativeCapBoundsMemory(t *testing.T) {
	m := New(testBaits())
	m.maxDerivatives = 3
	var untracked int
	for i := range 5 {
		hits := m.Match(ev(event.OpCopyFile, seed, dest("/private/tmp/c"+string(rune('a'+i)))))
		if len(hits) != 1 {
			t.Fatalf("copy %d: the source is a bait, so it must still be a hit: %+v", i, hits)
		}
		if hits[0].Untracked {
			untracked++
		}
	}
	if untracked != 2 || m.Derivatives() != 3 {
		t.Errorf("untracked %d, derivatives %d; want 2 and 3", untracked, m.Derivatives())
	}
}

func TestNeedlesAndPathsAreCanonical(t *testing.T) {
	m := New([]Bait{{Path: "/tmp/x/../bait", Dev: 1, Inode: 5}})
	if got := m.Needles(); !slices.Equal(got, []string{"/private/tmp", "/private/tmp/bait"}) {
		t.Errorf("needles %v", got)
	}
	if hits := m.Match(ev(event.OpOpen, "/private/tmp/bait")); len(hits) != 1 {
		t.Errorf("canonical path didn't match: %+v", hits)
	}
}

func TestNewSkipsUnusableBaits(t *testing.T) {
	m := New([]Bait{{Path: "relative/bait"}, {Path: ""}})
	if len(m.Needles()) != 0 {
		t.Errorf("needles %v", m.Needles())
	}
}

func TestKindString(t *testing.T) {
	for k, want := range map[Kind]string{KindRead: "read", KindWrite: "write", KindRemove: "remove", KindMove: "move", KindCopy: "copy", KindReplace: "replace", Kind(99): "Kind(99)"} {
		if k.String() != want {
			t.Errorf("%d: %q, want %q", k, k.String(), want)
		}
	}
}

func TestReplaceKeepsCopiesOfBaitsStillPlanted(t *testing.T) {
	kept, gone, fresh := Bait{Path: "/h/kept", Dev: 1, Inode: 1}, Bait{Path: "/h/gone", Dev: 1, Inode: 2}, Bait{Path: "/h/new", Dev: 1, Inode: 3}
	m := New([]Bait{kept, gone})
	for _, b := range []Bait{gone, kept} {
		for _, dst := range []string{b.Path + "-copy", "/h/new"} {
			m.Match(event.Event{Op: event.OpClone, File: event.File{Path: b.Path}, DestPath: dst})
		}
	}
	m.Replace([]Bait{kept, fresh})
	if got := m.Needles(); !slices.Equal(got, []string{"/h/kept", "/h/kept-copy", "/h/new"}) || m.Derivatives() != 1 {
		t.Errorf("needles %v, %d derivatives", got, m.Derivatives())
	}
	open := func(path string, ino uint64) []Hit {
		return m.Match(event.Event{Op: event.OpOpen, File: event.File{Path: path, Dev: 1, Inode: ino}})
	}
	if h := open("/h/new", 0); len(h) != 1 || h[0].Bait.Origin != "" {
		t.Errorf("a path that is a bait now still counts as a copy: %+v", h)
	}
	if len(open("/h/kept-copy", 0)) != 1 || len(open("/x", 3)) != 1 || len(open("/x", 2)) != 0 {
		t.Error("the wrong files are watched")
	}
}
