package policy

import (
	"testing"

	"github.com/Mmolokii/trapline/internal/event"
)

func TestSelfByPIDAndPIDVersion(t *testing.T) {
	s := NewSelf(Identity{})
	s.Add(100, 7)
	if !s.Is(event.Process{PID: 100, PIDVersion: 7}) {
		t.Error("own process not recognised")
	}
	if s.Is(event.Process{PID: 100, PIDVersion: 8}) {
		t.Error("a reused PID (new pidversion) was taken for Trapline (ADR 0003)")
	}
	s.Remove(100)
	if s.Is(event.Process{PID: 100, PIDVersion: 7}) {
		t.Error("removed process still recognised")
	}
}

func TestSelfBySigningIdentity(t *testing.T) {
	signed := NewSelf(Identity{SigningID: "com.trapline.trapline", TeamID: "ABCDE12345"})
	if !signed.Is(event.Process{PID: 9, SigningID: "com.trapline.trapline", TeamID: "ABCDE12345", SignatureValid: true}) {
		t.Error("signed build (a helper or CLI run) not recognised")
	}
	if signed.Is(event.Process{SigningID: "com.trapline.trapline", SignatureValid: true}) {
		t.Error("an ad-hoc binary claiming Trapline's signing ID was taken for Trapline")
	}
	if signed.Is(event.Process{SigningID: "com.trapline.trapline", TeamID: "OTHERTEAM1", SignatureValid: true}) {
		t.Error("another team's binary was taken for Trapline")
	}

	// Until M7, builds are ad-hoc signed: only the exact binary (cdhash) is
	// Trapline, never anything that merely carries its identifier.
	adhoc := NewSelf(Identity{SigningID: "trapline", CDHash: "1111111111111111111111111111111111111111"})
	if !adhoc.Is(event.Process{SigningID: "trapline", CDHash: "1111111111111111111111111111111111111111", SignatureValid: true}) {
		t.Error("the same ad-hoc binary not recognised")
	}
	if adhoc.Is(event.Process{SigningID: "trapline", CDHash: "2222222222222222222222222222222222222222", SignatureValid: true}) {
		t.Error("another ad-hoc binary named trapline was taken for Trapline")
	}
	if adhoc.Is(event.Process{SigningID: "trapline", SignatureValid: true}) {
		t.Error("a process without a cdhash was taken for Trapline")
	}
	if NewSelf(Identity{}).Is(event.Process{}) {
		t.Error("an empty identity matched an empty process")
	}
}

// TestSelfRefusesAnInvalidSignature: code injected into one of Trapline's
// processes must not get to read baits unseen, however it is recognised.
func TestSelfRefusesAnInvalidSignature(t *testing.T) {
	const hash = "1111111111111111111111111111111111111111"
	p := event.Process{PID: 100, PIDVersion: 7, SigningID: "com.trapline.trapline", TeamID: "ABCDE12345", CDHash: hash}
	byPID := NewSelf(Identity{})
	byPID.Add(100, 7)
	for name, s := range map[string]*Self{
		"registered PID": byPID,
		"team identity":  NewSelf(Identity{SigningID: "com.trapline.trapline", TeamID: "ABCDE12345"}),
		"cdhash":         NewSelf(Identity{CDHash: hash}),
	} {
		valid := p
		valid.SignatureValid = true
		if !s.Is(valid) {
			t.Errorf("%s: intact process not recognised", name)
		}
		if s.Is(p) {
			t.Errorf("%s: a process with an invalid signature was taken for Trapline", name)
		}
	}
	if NewSelf(Identity{CDHash: hash}).Is(event.Process{CDHash: hash}) {
		t.Error("a cdhash without a valid signature or a signing ID was taken for Trapline")
	}
	// An unsigned build (possible on Intel) never had a signature to lose.
	// Its registered processes are still ours, or Trapline would freeze itself.
	if !byPID.Is(event.Process{PID: 100, PIDVersion: 7}) {
		t.Error("registered process of an unsigned build not recognised")
	}
}
