package detect

import (
	"testing"

	"github.com/Mmolokii/trapline/internal/bait"
	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/event"
)

var (
	exodusDir  = bait.Entry{Path: "Library/Application Support/Exodus", Dir: true, Dev: 1, Inode: 10, Birth: 100}
	exodusSeed = bait.Entry{Path: "Library/Application Support/Exodus/exodus.wallet/seed.seco", Dev: 1, Inode: 11, Birth: 101}
	dotenv     = bait.Entry{Path: "Developer/billing-api/.env", Dev: 1, Inode: 12, Birth: 102}
	testM      = bait.Manifest{V: 1, Home: "/Users/u", UID: 501, Baits: []bait.Planted{
		{Category: config.CategoryWallet, Decoy: "exodus", Severity: bait.SeverityFreeze, Entries: []bait.Entry{exodusDir, exodusSeed}},
		{Category: config.CategoryEnv, Decoy: "dotenv", Severity: bait.SeverityAlert, Entries: []bait.Entry{dotenv}},
	}}
)

func TestFromManifestWatchesFilesNotFolders(t *testing.T) {
	checks := []bait.CheckResult{
		{Entry: exodusDir, State: bait.Intact, Dev: 1},
		{Entry: exodusSeed, State: bait.Intact, Dev: 1},
		{Entry: dotenv, State: bait.Intact, Dev: 1},
	}
	baits := FromManifest(testM, checks)
	if len(baits) != 2 {
		t.Fatalf("baits %+v", baits)
	}
	want := Bait{Path: "/Users/u/Library/Application Support/Exodus/exodus.wallet/seed.seco", Dev: 1, Inode: 11, Category: "wallet", Decoy: "exodus", Severity: "freeze"}
	if baits[0] != want {
		t.Errorf("got %+v, want %+v", baits[0], want)
	}
	if baits[1].Severity != "alert" || baits[1].Path != "/Users/u/Developer/billing-api/.env" {
		t.Errorf("dotenv %+v", baits[1])
	}
	mt := New(baits)
	if hits := mt.Match(ev(event.OpOpen, "/Users/u/Library/Application Support/Exodus")); len(hits) != 0 {
		t.Errorf("listing a decoy's folder matched: %+v", hits)
	}
	if got := FromManifest(bait.Manifest{V: 1}, nil); len(got) != 0 {
		t.Errorf("empty manifest: %+v", got)
	}
}

// After a restart the volume has another device number (#91). The matcher
// indexes the number a fresh check found, so an event on another spelling of
// the bait still matches by inode; a bait the check couldn't verify is
// watched by path only, never by a stale or unverified inode.
func TestFromManifestUsesTheCurrentDeviceNumber(t *testing.T) {
	checks := []bait.CheckResult{
		{Entry: exodusSeed, State: bait.Modified, Dev: 2},
		{Entry: dotenv, State: bait.Replaced},
	}
	baits := FromManifest(testM, checks)
	if len(baits) != 2 || baits[0].Dev != 2 || baits[0].Inode != 11 {
		t.Fatalf("seed %+v", baits)
	}
	if baits[1].Dev != 0 || baits[1].Inode != 0 {
		t.Errorf("unverified bait indexed by inode: %+v", baits[1])
	}
	mt := New(baits)
	other := ev(event.OpOpen, "/Users/u/library/application support/exodus/EXODUS.wallet/seed.seco", inode(2, 11))
	if hits := mt.Match(other); len(hits) != 1 || hits[0].Bait.Decoy != "exodus" {
		t.Errorf("other spelling on the current device: %+v", hits)
	}
	stale := ev(event.OpOpen, "/Volumes/x/seed.seco", inode(1, 11))
	if hits := mt.Match(stale); len(hits) != 0 {
		t.Errorf("the recorded device number matched: %+v", hits)
	}
}
