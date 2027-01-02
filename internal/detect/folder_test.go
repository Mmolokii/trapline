package detect

import (
	"slices"
	"testing"

	"github.com/Mmolokii/trapline/internal/bait"
	"github.com/Mmolokii/trapline/internal/event"
)

const (
	exodus = "/Users/u/Library/Application Support/Exodus"
	info   = exodus + "/exodus.wallet/info.seco"
)

// A decoy with two files, and another decoy in another folder (#178).
func folderBaits() []Bait {
	return append(testBaits(), Bait{Path: info, Dev: 1, Inode: 101, Category: "wallet", Decoy: "exodus", Severity: "freeze"})
}

func wantHits(t *testing.T, what string, hits []Hit, want ...Kind) {
	t.Helper()
	if !slices.Equal(kinds(hits), want) {
		t.Errorf("%s: got %v, want %v: %+v", what, kinds(hits), want, hits)
	}
}

func TestMovingAFolderIsATouchOfTheDecoysInIt(t *testing.T) {
	for _, folder := range []string{exodus, exodus + "/exodus.wallet", "/users/u/library/application support/EXODUS"} {
		m := New(folderBaits())
		to := "/private/tmp/stage/x"
		hits := m.Match(ev(event.OpRename, folder, dest(to)))
		wantHits(t, folder, hits, KindMove)
		rest := info[len(folder):]
		if h := hits[0]; h.Bait.Path != info || h.Event.DestPath != to+rest || len(h.Added) != 2 || !slices.Contains(h.Folders, to) {
			t.Errorf("%s: %+v", folder, h)
		}
		wantHits(t, "read at the new path", m.Match(ev(event.OpOpen, to+rest)), KindRead)
		// Moved again: the files went, so the old folder's name means nothing.
		again := m.Match(ev(event.OpRename, to, dest("/private/tmp/stage/y")))
		wantHits(t, "second move", again, KindMove)
		if again[0].Bait.Origin != info {
			t.Errorf("second move: %+v", again[0].Bait)
		}
		wantHits(t, "the first new path", m.Match(ev(event.OpOpen, to+rest)))
		wantHits(t, "read after two moves", m.Match(ev(event.OpOpen, "/private/tmp/stage/y"+rest)), KindRead)
		wantHits(t, "a folder whose decoys are gone", m.Match(ev(event.OpRename, folder, dest("/private/tmp/z"))))
	}
}

func TestMovingAFolderWithSeveralDecoysHitsEach(t *testing.T) {
	m := New(folderBaits())
	hits := m.Match(ev(event.OpRename, "/Users/u/Library/Application Support", dest("/Users/u/Library/Old")))
	wantHits(t, "the folder above", hits, KindMove, KindMove)
	if hits[0].Bait.Decoy != "exodus" || hits[1].Bait.Decoy != "vivaldi" {
		t.Errorf("%+v", hits)
	}
}

func TestMovingAFolderBackWatchesItAgain(t *testing.T) {
	m := New(folderBaits())
	m.Match(ev(event.OpRename, exodus, dest("/private/tmp/stage/x")))
	wantHits(t, "back", m.Match(ev(event.OpRename, "/private/tmp/stage/x", dest(exodus))), KindMove)
	if m.Derivatives() != 0 {
		t.Errorf("%d derivatives left", m.Derivatives())
	}
	wantHits(t, "away again", m.Match(ev(event.OpRename, exodus, dest("/private/tmp/stage/x"))), KindMove)
}

func TestCloningAFolderCopiesItsDecoys(t *testing.T) {
	m := New(folderBaits())
	wantHits(t, "clone", m.Match(ev(event.OpClone, exodus, dest("/private/tmp/stage/x"))), KindCopy)
	wantHits(t, "read of the copy", m.Match(ev(event.OpOpen, "/private/tmp/stage/x/exodus.wallet/seed.seco")), KindRead)
	wantHits(t, "the original is still there", m.Match(ev(event.OpRename, exodus, dest("/private/tmp/stage/y"))), KindMove)
	wantHits(t, "so is the copy", m.Match(ev(event.OpRename, "/private/tmp/stage/x", dest("/private/tmp/stage/z"))), KindMove)
}

func TestSwappingTwoFolders(t *testing.T) {
	m := New(folderBaits())
	vivaldi := "/Users/u/Library/Application Support/Vivaldi"
	wantHits(t, "swap", m.Match(ev(event.OpRename, exodus, dest(vivaldi))), KindMove, KindReplace)
	wantHits(t, "first", m.Match(ev(event.OpOpen, vivaldi+"/exodus.wallet/seed.seco")), KindRead)
	wantHits(t, "second", m.Match(ev(event.OpOpen, exodus+"/Default/Login Data")), KindRead)
	wantHits(t, "only what is in it now moves", m.Match(ev(event.OpRename, vivaldi, dest("/private/tmp/stage/x"))), KindMove)
	// Only the case of the name changes: nothing is swapped.
	m = New(folderBaits())
	wantHits(t, "case", m.Match(ev(event.OpRename, exodus, dest("/Users/u/Library/Application Support/EXODUS"))), KindMove)
	wantHits(t, "after it", m.Match(ev(event.OpRename, exodus, dest("/private/tmp/stage/x"))), KindMove)
}

// Both folders hold a file of the same name.
func TestSwappingTwoFoldersAlike(t *testing.T) {
	const a, b = "/Users/u/a", "/Users/u/b"
	baits := []Bait{{Path: a + "/in/seed", Decoy: "a"}, {Path: b + "/in/seed", Decoy: "b"}}
	c, d := "/Users/u/c", "/Users/u/d"
	for name, pair := range map[string][2]string{"planted": {a, b}, "copies": {c, d}, "a copy and a planted one": {d, a}, "the other way round": {a, d}} {
		m := New(baits)
		m.Match(ev(event.OpClone, a, dest(c)))
		m.Match(ev(event.OpClone, b, dest(d)))
		wantHits(t, name+": swap", m.Match(ev(event.OpRename, pair[0], dest(pair[1]))), KindMove, KindReplace)
		if m.Derivatives() != 2 {
			t.Errorf("%s: %d derivatives, want 2", name, m.Derivatives())
		}
		for i, f := range pair {
			wantHits(t, name+": read "+f, m.Match(ev(event.OpOpen, f+"/in/seed")), KindRead)
			to := "/private/tmp/stage" + string(rune('0'+i))
			wantHits(t, name+": move "+f, m.Match(ev(event.OpRename, f, dest(to))), KindMove)
			wantHits(t, name+": read "+to, m.Match(ev(event.OpOpen, to+"/in/seed")), KindRead)
		}
	}
}

func TestCloningTheHomeFolder(t *testing.T) {
	m := New(folderBaits())
	wantHits(t, "clone", m.Match(ev(event.OpClone, "/Users/u", dest("/Users/Shared/x"))), KindCopy, KindCopy)
	wantHits(t, "read", m.Match(ev(event.OpOpen, "/Users/Shared/x"+seed[len("/Users/u"):])), KindRead)
}

func TestFoldersThatArentTouched(t *testing.T) {
	m := New(folderBaits())
	for _, e := range []event.Event{
		ev(event.OpOpen, exodus),
		ev(event.OpRename, exodus+"2", dest("/private/tmp/stage/x")),
		ev(event.OpRename, "/Users/u/Library/Application Support/Exo", dest("/private/tmp/stage/x")),
		ev(event.OpRename, "/private/tmp/stage/other", dest("/private/tmp/stage/x")),
		ev(event.OpUnlink, exodus),
	} {
		wantHits(t, e.Op.String()+" "+e.File.Path, m.Match(e))
	}
}

func TestADecoyThatIsGoneDoesntMoveWithItsFolder(t *testing.T) {
	away := exodus + "/exodus.wallet"
	for name, c := range map[string]struct {
		before []event.Event
		want   []Kind
	}{
		"deleted":            {[]event.Event{ev(event.OpUnlink, seed)}, nil},
		"deleted by inode":   {[]event.Event{ev(event.OpUnlink, "/Users/u/Library/Application Support/Exodus/exodus.wallet/SEED.seco", inode(1, 100))}, nil},
		"moved away":         {[]event.Event{ev(event.OpRename, seed, dest("/private/tmp/x"))}, nil},
		"moved, then read":   {[]event.Event{ev(event.OpRename, seed, dest("/private/tmp/x")), ev(event.OpOpen, "/private/tmp/X", inode(1, 100))}, nil},
		"hard link deleted":  {[]event.Event{ev(event.OpUnlink, "/private/tmp/link", inode(1, 100))}, []Kind{KindMove}},
		"put back by a move": {[]event.Event{ev(event.OpUnlink, seed), ev(event.OpRename, "/private/tmp/x", dest(seed))}, []Kind{KindMove}},
		"written again":      {[]event.Event{ev(event.OpUnlink, seed), ev(event.OpOpen, seed)}, []Kind{KindMove}},
	} {
		m := New(testBaits())
		for _, e := range c.before {
			m.Match(e)
		}
		wantHits(t, name, m.Match(ev(event.OpRename, away, dest("/private/tmp/stage/x"))), c.want...)
	}
}

func TestFolderMovesKeepTheDerivativeLimit(t *testing.T) {
	m := New(folderBaits())
	m.maxDerivatives = 1
	hits := m.Match(ev(event.OpClone, exodus, dest("/private/tmp/stage/x")))
	wantHits(t, "clone", hits, KindCopy)
	if !hits[0].Untracked || m.Derivatives() != 1 {
		t.Errorf("untracked %v, %d derivatives", hits[0].Untracked, m.Derivatives())
	}
}

func TestNeedlesIncludeFoldersThatCanBeMoved(t *testing.T) {
	m := New([]Bait{{Path: "/Users/u/.aws/old/credentials.bak"}, {Path: "/Users/u/.env"}})
	want := []string{"/Users/u", "/Users/u/.aws", "/Users/u/.aws/old", "/Users/u/.aws/old/credentials.bak", "/Users/u/.env"}
	if got := m.Needles(); !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// A reload or a restart finds a decoy that was moved (bait.Writer.Locate).
func TestReloadAfterAMove(t *testing.T) {
	now := "/Users/u/Downloads/x/exodus.wallet/seed.seco"
	checks := []bait.CheckResult{
		{Entry: exodusDir, State: bait.Absent},
		{Entry: exodusSeed, State: bait.Absent, Dev: 2, Moved: now},
		{Entry: dotenv, State: bait.Absent},
	}
	baits := FromManifest(testM, checks)
	if len(baits) != 2 || baits[0].Dev != 2 || baits[0].Inode != 11 || !baits[0].Gone || baits[0].Now != now || !baits[1].Gone || baits[1].Inode != 0 {
		t.Fatalf("%+v", baits)
	}
	m := New(baits)
	if !slices.Contains(m.Needles(), now) || !slices.Contains(m.Needles(), "/Users/u/Downloads/x") {
		t.Errorf("needles %v", m.Needles())
	}
	wantHits(t, "the old folder", m.Match(ev(event.OpRename, exodus, dest("/private/tmp/stage/x"))))
	wantHits(t, "by inode", m.Match(ev(event.OpOpen, "/somewhere/else", inode(2, 11))), KindRead)
	h := m.Match(ev(event.OpOpen, now))
	wantHits(t, "at the new path", h, KindRead)
	if h[0].Bait.Origin != seed || h[0].Bait.Gone || h[0].Bait.Now != "" {
		t.Errorf("%+v", h[0].Bait)
	}
	wantHits(t, "the new folder", m.Match(ev(event.OpRename, "/Users/u/Downloads", dest("/private/tmp/stage/x"))), KindMove)

	// A reload that sees the move before its event arrives.
	m = New(testBaits()[:1])
	m.Replace(baits[:1])
	wantHits(t, "the move's own event", m.Match(ev(event.OpRename, exodus, dest("/Users/u/Downloads/x"))), KindMove)
	m.Replace(baits[:1])
	wantHits(t, "no second one", m.Match(ev(event.OpRename, exodus, dest("/private/tmp/stage/x"))))
}
