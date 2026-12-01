package detect

import (
	"errors"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/event"
)

// fakeProcs is a process table.
type fakeProcs map[int]ProcInfo

func (f fakeProcs) Lookup(pid int) (ProcInfo, error) {
	if pid == 666 {
		return ProcInfo{}, errors.New("sysctl: permission denied")
	}
	p, ok := f[pid]
	if !ok {
		return ProcInfo{}, ErrNoProcess
	}
	return p, nil
}

var boot = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)

// The common stealer shape (BUILD_PROMPT §0.8): an unsigned app runs
// osascript, which reads the bait.
func stealerTable() fakeProcs {
	return fakeProcs{
		1:    {PID: 1, PPID: 0, Name: "launchd", Executable: "/sbin/launchd", Start: boot},
		400:  {PID: 400, PPID: 1, Name: "Free VPN", Executable: "/Applications/Free VPN.app/Contents/MacOS/Free VPN", UID: 501, Start: boot.Add(time.Hour)},
		4242: {PID: 4242, PPID: 400, Name: "osascript", Executable: "/usr/bin/osascript", UID: 501, Start: boot.Add(2 * time.Hour)},
	}
}

func pids(as []Ancestor) []int {
	out := make([]int, len(as))
	for i, a := range as {
		out[i] = a.PID
	}
	return out
}

func TestAncestryWalksUpToLaunchd(t *testing.T) {
	en := Enricher{Lookup: stealerTable()}
	got := en.Ancestry(event.Process{PID: 4242, PPID: 400})
	if len(got) != 2 || got[0].PID != 400 || got[1].PID != 1 {
		t.Fatalf("ancestry %v", pids(got))
	}
	if got[0].Executable != "/Applications/Free VPN.app/Contents/MacOS/Free VPN" || got[0].Exited || got[0].UID != 501 {
		t.Errorf("parent %+v", got[0])
	}
}

func TestAncestryRecordsAnExitedParent(t *testing.T) {
	procs := stealerTable()
	delete(procs, 400) // the dropper exited after starting osascript
	got := Enricher{Lookup: procs}.Ancestry(event.Process{PID: 4242, PPID: 400})
	if len(got) != 1 || got[0].PID != 400 || !got[0].Exited {
		t.Fatalf("ancestry %+v", got)
	}
}

func TestAncestryDoesNotBlameAReusedPID(t *testing.T) {
	procs := stealerTable()
	// The real parent exited and its PID went to a process started later,
	// which can't be the parent of something older than itself.
	procs[400] = ProcInfo{PID: 400, PPID: 1, Name: "innocent", Executable: "/usr/bin/innocent", Start: boot.Add(3 * time.Hour)}
	got := Enricher{Lookup: procs}.Ancestry(event.Process{PID: 4242, PPID: 400})
	if len(got) != 1 || !got[0].Exited || got[0].Executable != "" || got[0].Note == "" {
		t.Fatalf("ancestry %+v: a newer process with the parent's PID was taken for the parent", got)
	}
}

func TestAncestryStopsOnCyclesDepthAndErrors(t *testing.T) {
	cycle := fakeProcs{
		10: {PID: 10, PPID: 11, Start: boot},
		11: {PID: 11, PPID: 10, Start: boot},
	}
	if got := (Enricher{Lookup: cycle}).Ancestry(event.Process{PID: 9, PPID: 10}); len(got) != 2 {
		t.Errorf("cycle: %v", pids(got))
	}
	deep := fakeProcs{}
	for i := 100; i < 200; i++ {
		deep[i] = ProcInfo{PID: i, PPID: i + 1, Start: boot}
	}
	if got := (Enricher{Lookup: deep, MaxDepth: 5}).Ancestry(event.Process{PID: 99, PPID: 100}); len(got) != 5 {
		t.Errorf("depth cap: %d ancestors", len(got))
	}
	if got := (Enricher{Lookup: deep}).Ancestry(event.Process{PID: 99, PPID: 100}); len(got) != DefaultMaxDepth {
		t.Errorf("default depth cap: %d ancestors", len(got))
	}
	failing := fakeProcs{}
	got := Enricher{Lookup: failing}.Ancestry(event.Process{PID: 1, PPID: 666})
	if len(got) != 1 || got[0].Exited || got[0].Note == "" {
		t.Errorf("lookup error: %+v", got)
	}
	if got := (Enricher{Lookup: failing}).Ancestry(event.Process{PID: 1, PPID: 0}); len(got) != 0 {
		t.Errorf("no parent: %+v", got)
	}
	if got := (Enricher{}).Ancestry(event.Process{PID: 4242, PPID: 400}); len(got) != 0 {
		t.Errorf("no lookup: %+v", got)
	}
}

func TestEnrichBuildsTheIncident(t *testing.T) {
	procs := stealerTable()
	procs[300] = ProcInfo{PID: 300, PPID: 1, Name: "Terminal", Executable: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", Start: boot}
	ids := 0
	en := Enricher{Lookup: procs, NewID: func() string { ids++; return "inc-" + string(rune('0'+ids)) }}
	p := event.Process{PID: 4242, PIDVersion: 17, PPID: 400, ResponsiblePID: 300, Executable: "/usr/bin/osascript", SigningID: "com.apple.osascript", PlatformBinary: true, CDHash: "ab", UID: 501, TTY: "/dev/ttys003"}
	b := Bait{Path: "/private/tmp/stage/a.bin", Origin: seed, Category: "wallet", Decoy: "exodus", Severity: "freeze"}
	h := Hit{Bait: b, Kind: KindCopy, Event: event.Event{Time: t0, Op: event.OpClone, File: event.File{Path: b.Path}, DestPath: "/private/tmp/stage/b.bin", Process: p}}

	inc := en.Enrich(h)
	if inc.V != 1 || inc.ID != "inc-1" || !inc.Time.Equal(t0) || inc.Kind != "copy" || inc.Op != "clone" {
		t.Errorf("header %+v", inc)
	}
	if inc.Category != "wallet" || inc.Decoy != "exodus" || inc.Severity != "freeze" || inc.Bait != b.Path || inc.Origin != seed || inc.DestPath != "/private/tmp/stage/b.bin" {
		t.Errorf("bait fields %+v", inc)
	}
	if inc.Process != p {
		t.Errorf("process %+v", inc.Process)
	}
	if inc.Responsible == nil || inc.Responsible.PID != 300 || inc.Responsible.Name != "Terminal" {
		t.Errorf("responsible %+v", inc.Responsible)
	}
	if got := pids(inc.Ancestry); len(got) != 2 || got[0] != 400 {
		t.Errorf("ancestry %v", got)
	}
	if en.Enrich(h).ID == inc.ID {
		t.Error("two incidents got the same ID")
	}

	// Responsible process is itself, or gone.
	p.ResponsiblePID = 4242
	if inc := en.Enrich(Hit{Bait: b, Kind: KindRead, Event: event.Event{Time: t0, Op: event.OpOpen, Process: p}}); inc.Responsible != nil {
		t.Errorf("self-responsible: %+v", inc.Responsible)
	}
	p.ResponsiblePID = 777
	if inc := en.Enrich(Hit{Bait: b, Kind: KindRead, Event: event.Event{Time: t0, Op: event.OpOpen, Process: p}}); inc.Responsible == nil || !inc.Responsible.Exited {
		t.Errorf("exited responsible: %+v", inc.Responsible)
	}
	// A planted bait has no origin; the default ID is random.
	inc = Enricher{}.Enrich(Hit{Bait: testBaits()[0], Kind: KindRead, Event: event.Event{Time: t0, Op: event.OpOpen, Process: p}})
	if inc.Origin != "" || len(inc.ID) != 32 {
		t.Errorf("planted bait incident %+v", inc)
	}
}
