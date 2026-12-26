// Package policy decides what happens when a process touches a bait. This
// file holds the allowlist (ADR 0005): processes allowed to touch baits,
// matched by code-signing identity and never by path or name, which any
// process can fake.
package policy

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/Mmolokii/trapline/internal/event"
)

// Rule allows one program. Exactly one form is valid:
//
//   - {SigningID, PlatformBinary: true}: an Apple platform binary;
//   - {SigningID, TeamID}: software signed by a developer team;
//   - {CDHash}: one exact build (unsigned or ad-hoc signed code, which has
//     no identity to trust; it breaks when the program is updated).
type Rule struct {
	Name           string
	SigningID      string
	TeamID         string
	PlatformBinary bool
	CDHash         string
	// Why is shown to the user and in the audit log.
	Why string
}

// Validate reports whether r has exactly one of the valid forms.
func (r Rule) Validate() error {
	switch {
	case r.Name == "":
		return errors.New("allowlist rule has no name")
	case r.Why == "":
		return fmt.Errorf("allowlist rule %s: no reason given", r.Name)
	case r.CDHash != "":
		if r.SigningID != "" || r.TeamID != "" || r.PlatformBinary {
			return fmt.Errorf("allowlist rule %s: a cdhash rule can't also name a signing identity", r.Name)
		}
		if b, err := hex.DecodeString(r.CDHash); err != nil || len(b) != 20 {
			return fmt.Errorf("allowlist rule %s: cdhash %q isn't 40 hex digits", r.Name, r.CDHash)
		}
		if zeroHash(r.CDHash) {
			return fmt.Errorf("allowlist rule %s: an all-zero cdhash would allow every unsigned program", r.Name)
		}
	case r.SigningID == "":
		return fmt.Errorf("allowlist rule %s: needs a signing ID with a team ID or platform_binary, or a cdhash", r.Name)
	case r.PlatformBinary && r.TeamID != "":
		return fmt.Errorf("allowlist rule %s: platform binaries have no team ID", r.Name)
	case !r.PlatformBinary && r.TeamID == "":
		return fmt.Errorf("allowlist rule %s: a signing ID alone can be claimed by any ad-hoc signed binary; add a team ID or platform_binary", r.Name)
	case IsInterpreter(r.SigningID):
		return fmt.Errorf("allowlist rule %s: %s: %w", r.Name, r.SigningID, ErrInterpreter)
	}
	return nil
}

// Matches reports whether p is the program r allows. The executable path is
// never consulted, and a process whose signature is no longer valid matches
// nothing: its identity is that of the program before it was changed.
func (r Rule) Matches(p event.Process) bool {
	if !p.SignatureValid {
		return false
	}
	if r.CDHash != "" { // non-empty, so an unsigned process can't match
		return strings.EqualFold(p.CDHash, r.CDHash)
	}
	if r.SigningID == "" || p.SigningID != r.SigningID {
		return false
	}
	if r.PlatformBinary {
		return p.PlatformBinary
	}
	return r.TeamID != "" && p.TeamID == r.TeamID
}

// Allowlist is a set of rules.
type Allowlist struct{ rules []Rule }

// NewAllowlist validates rules.
func NewAllowlist(rules []Rule) (Allowlist, error) {
	for _, r := range rules {
		if err := r.Validate(); err != nil {
			return Allowlist{}, err
		}
	}
	return Allowlist{rules: append([]Rule(nil), rules...)}, nil
}

// Allowed returns the first rule that allows p. No rule allows a shell or an
// interpreter: Validate refuses one named by signing ID, and this check
// covers a cdhash rule, which doesn't say what program it is for.
func (a Allowlist) Allowed(p event.Process) (Rule, bool) {
	if IsInterpreter(p.SigningID) {
		return Rule{}, false
	}
	for _, r := range a.rules {
		if r.Matches(p) {
			return r, true
		}
	}
	return Rule{}, false
}

// Rules returns a copy of the rules.
func (a Allowlist) Rules() []Rule { return append([]Rule(nil), a.rules...) }
