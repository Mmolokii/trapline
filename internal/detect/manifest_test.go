package detect

import (
	"testing"

	"github.com/Mmolokii/trapline/internal/bait"
	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/event"
)

func TestFromManifestWatchesFilesNotFolders(t *testing.T) {
	m := bait.Manifest{V: 1, Home: "/Users/u", UID: 501, Baits: []bait.Planted{
		{Category: config.CategoryWallet, Decoy: "exodus", Severity: bait.SeverityFreeze, Entries: []bait.Entry{
			{Path: "Library/Application Support/Exodus", Dir: true, Dev: 1, Inode: 10},
			{Path: "Library/Application Support/Exodus/exodus.wallet/seed.seco", Dev: 1, Inode: 11},
		}},
		{Category: config.CategoryEnv, Decoy: "dotenv", Severity: bait.SeverityAlert, Entries: []bait.Entry{
			{Path: "Developer/billing-api/.env", Dev: 1, Inode: 12},
		}},
	}}
	baits := FromManifest(m)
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
	if got := FromManifest(bait.Manifest{V: 1}); len(got) != 0 {
		t.Errorf("empty manifest: %+v", got)
	}
}
