package learning

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/audit"
	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/policy"
	"github.com/Mmolokii/trapline/internal/respond"
)

var t0 = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

const (
	hash1 = "1111111111111111111111111111111111111111"
	hash2 = "2222222222222222222222222222222222222222"
)

type fakeLog struct {
	recs    []audit.Record
	skipped int
	err     error
}

func (l fakeLog) Read(visit func(audit.Record, []byte) error) (int, error) {
	for _, r := range l.recs {
		if err := visit(r, nil); err != nil {
			return l.skipped, err
		}
	}
	return l.skipped, l.err
}

// touch is a detection as the daemon records it in learning mode.
func touch(min int, p event.Process, decoy, kind string, n policy.Notarization) audit.Record {
	p.PID = min + 100
	inc := detect.Incident{Time: t0.Add(time.Duration(min) * time.Minute), Category: "wallet", Decoy: decoy, Kind: kind, Process: p}
	return audit.NewDetection(inc, policy.Decide(policy.Subject{Process: p, Severity: policy.SeverityFreeze, Notarization: n}, config.ModeLearning, policy.DefaultAllowlist()))
}

func signed(id string) event.Process {
	return event.Process{SigningID: id, TeamID: "EXAMPLE123", CDHash: hash1, SignatureValid: true, Executable: "/Applications/" + id}
}

func platform(id string) event.Process {
	return event.Process{SigningID: id, PlatformBinary: true, CDHash: hash1, SignatureValid: true, Executable: "/usr/bin/" + id}
}

func adhoc(id, hash string) event.Process {
	return event.Process{SigningID: id, CDHash: hash, SignatureValid: true, Executable: "/tmp/" + id}
}

func build(t *testing.T, recs ...audit.Record) Report {
	t.Helper()
	r, err := Build(fakeLog{recs: recs}, time.Time{}, policy.DefaultAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestBuildCounts(t *testing.T) {
	backup := signed("com.example.backup")
	moved := backup
	moved.Executable, moved.CDHash = "/Applications/New.app/x", hash2 // updated and moved: still the same program
	freeze := audit.NewAction(detect.Incident{Time: t0, Category: "wallet", Decoy: "exodus"}, respond.Outcome{Action: "freeze", Process: backup, At: t0})
	r := build(t,
		touch(5, backup, "exodus", "read", policy.Notarized),
		freeze,
		touch(9, moved, "electrum", "copy", policy.Notarized),
		touch(1, backup, "exodus", "read", policy.Notarized), // out of order
		touch(2, platform("com.apple.mds"), "exodus", "read", policy.Notarized),
	)
	if len(r.Programs) != 1 || r.Allowed != 1 {
		t.Fatalf("report = %+v", r)
	}
	p := r.Programs[0]
	if p.Touches != 3 || p.Kinds["read"] != 2 || p.Kinds["copy"] != 1 || p.Decoys["wallet/exodus"] != 2 || p.Freezes != 0 {
		t.Errorf("counts = %+v", p)
	}
	if got := strings.Join(p.DecoyNames(), " ") + "|" + strings.Join(p.KindNames(), " "); got != "wallet/electrum wallet/exodus|copy read" {
		t.Errorf("names = %q", got)
	}
	if !p.First.Equal(t0.Add(time.Minute)) || !p.Last.Equal(t0.Add(9*time.Minute)) || p.Executable != moved.Executable {
		t.Errorf("first %v, last %v, path %s", p.First, p.Last, p.Executable)
	}
	if p.CDHash != "" {
		t.Error("shows a hash that isn't part of the program's identity")
	}
}

func TestBuildTellsProgramsApart(t *testing.T) {
	real := signed("com.example.b")
	otherTeam, claimed, changed := real, real, real
	otherTeam.TeamID = "OTHER45678"
	claimed.TeamID = ""
	changed.SignatureValid = false
	unsigned1, unsigned2 := event.Process{Executable: "/tmp/a"}, event.Process{Executable: "/tmp/b"}
	ps := []event.Process{real, otherTeam, claimed, changed, platform("com.example.b"), adhoc("t", hash1), adhoc("t", hash2), unsigned1, unsigned2}
	var recs []audit.Record
	for i, p := range ps {
		recs = append(recs, touch(i, p, "exodus", "read", policy.Notarized))
	}
	if r := build(t, recs...); len(r.Programs) != len(ps) {
		t.Errorf("%d programs, want %d: %+v", len(r.Programs), len(ps), r.Programs)
	}
}

func TestAdvice(t *testing.T) {
	broken := signed("com.example.broken")
	broken.SignatureValid = false
	fakeSpotlight := adhoc("com.apple.mds", hash1)
	noHash := signed("com.example.nohash")
	noHash.CDHash = ""
	for name, tc := range map[string]struct {
		p    event.Process
		n    policy.Notarization
		want Advice
		says string
	}{
		"signed and notarized":   {signed("com.example.b"), policy.Notarized, Review, "doesn't make it safe"},
		"notarization unknown":   {signed("com.example.b"), policy.NotarizationUnknown, Review, "doesn't make it safe"},
		"Apple's":                {platform("com.apple.x"), policy.Notarized, Review, "doesn't make it safe"},
		"not notarized":          {signed("com.example.b"), policy.NotNotarized, Investigate, "notarized"},
		"unsigned":               {event.Process{Executable: "/tmp/mds"}, policy.Notarized, Investigate, "isn't signed"},
		"ad-hoc":                 {adhoc("tool", hash1), policy.Notarized, Investigate, "exact build"},
		"claims to be Spotlight": {fakeSpotlight, policy.Notarized, Investigate, "exact build"},
		"changed while running":  {broken, policy.Notarized, Investigate, "no longer matched"},
		"no code hash":           {noHash, policy.Notarized, Investigate, "can't be allowed"},
		"Apple's shell":          {platform("com.apple.zsh"), policy.Notarized, Interpreter, "script"},
		"another interpreter":    {adhoc("python3.12", hash1), policy.Notarized, Interpreter, "script"},
	} {
		t.Run(name, func(t *testing.T) {
			r := build(t, touch(0, tc.p, "exodus", "read", tc.n))
			if len(r.Programs) != 1 {
				t.Fatalf("report = %+v", r)
			}
			if p := r.Programs[0]; p.Advice != tc.want || !strings.Contains(p.Reason, tc.says) {
				t.Errorf("advice = %s: %s", p.Advice, p.Reason)
			}
		})
	}
}

// Even a program that is allowed isn't expected to wake a frozen process.
func TestTamperingIsNeverHidden(t *testing.T) {
	for _, p := range []event.Process{platform("com.apple.mds"), signed("com.example.b")} {
		inc := detect.Incident{Time: t0, Category: respond.CategoryTamper, Decoy: "frozen-process", Kind: "unfreeze", Process: p}
		r := build(t, touch(1, signed("com.example.b"), "exodus", "read", policy.Notarized), audit.NewDetection(inc, policy.Decision{Action: policy.ActionAlert}))
		got := r.Programs[0]
		if r.Allowed != 0 || got.SigningID != p.SigningID || got.Advice != Investigate || got.Tampered != 1 || got.Decoys["tamper/frozen-process"] != 0 {
			t.Errorf("report = %+v", r)
		}
	}
}

// A freeze in enforcing mode says nothing about the program.
func TestEnforcingFreezeIsNotDistrust(t *testing.T) {
	rec := touch(0, signed("com.example.b"), "exodus", "read", policy.Notarized)
	rec.Decision = &policy.Decision{Action: policy.ActionFreeze, Mode: config.ModeEnforcing}
	if p := build(t, rec).Programs[0]; p.Advice != Review || p.Freezes != 1 {
		t.Errorf("program = %+v", p)
	}
}

func TestOrder(t *testing.T) {
	a, b := signed("a"), signed("b")
	r := build(t,
		touch(0, a, "exodus", "read", policy.Notarized),
		touch(1, b, "exodus", "read", policy.Notarized), touch(2, b, "exodus", "read", policy.Notarized),
		touch(3, platform("com.apple.zsh"), "exodus", "read", policy.Notarized),
		touch(4, adhoc("evil", hash1), "exodus", "read", policy.Notarized),
	)
	var got []string
	for _, p := range r.Programs {
		got = append(got, p.SigningID)
	}
	if strings.Join(got, " ") != "evil com.apple.zsh b a" {
		t.Errorf("order = %v", got)
	}
}

func TestBuildSince(t *testing.T) {
	log := fakeLog{skipped: 2, recs: []audit.Record{
		touch(0, signed("old"), "exodus", "read", policy.Notarized),
		touch(1, signed("new"), "exodus", "read", policy.Notarized),
	}}
	r, err := Build(log, t0.Add(time.Minute), policy.DefaultAllowlist())
	if err != nil || len(r.Programs) != 1 || r.Programs[0].SigningID != "new" || r.Skipped != 2 {
		t.Errorf("report = %+v, err %v", r, err)
	}
	log.err = errors.New("broken")
	if r, err := Build(log, time.Time{}, policy.DefaultAllowlist()); !errors.Is(err, log.err) || len(r.Programs) != 0 {
		t.Errorf("a log that can't be read gave a report: %+v, %v", r, err)
	}
}
