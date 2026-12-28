package policy

import (
	"errors"

	"github.com/Mmolokii/trapline/internal/event"
)

// ErrNoIdentity means a process has no signing identity a rule could name.
var ErrNoIdentity = errors.New("it has no valid signing identity")

// RuleFor returns the narrowest rule that allows p's program: its signing ID
// with its team ID or as a platform binary, or the cdhash of an ad-hoc signed
// build. It fails for a program no rule can allow.
func RuleFor(p event.Process, why string) (Rule, error) {
	if !identified(p) || !p.SignatureValid {
		return Rule{}, ErrNoIdentity
	}
	if IsInterpreter(p.SigningID) { // Validate can't tell for a cdhash rule
		return Rule{}, ErrInterpreter
	}
	r := Rule{Name: p.SigningID, Why: why}
	switch {
	case p.PlatformBinary:
		r.SigningID, r.PlatformBinary = p.SigningID, true
	case p.TeamID != "":
		r.SigningID, r.TeamID = p.SigningID, p.TeamID
	default:
		r.CDHash = p.CDHash
	}
	return r, r.Validate()
}
