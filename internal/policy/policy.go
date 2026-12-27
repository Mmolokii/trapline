package policy

import (
	"fmt"
	"strings"

	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/event"
)

// Action is what to do about a process that touched a bait.
type Action string

const (
	// ActionObserve records the touch; the process is allowed.
	ActionObserve Action = "observe"
	// ActionAlert tells the user and leaves the process running.
	ActionAlert Action = "alert"
	// ActionFreeze tells the user and freezes the process. Which of its
	// ancestors are frozen too is the responder's job (config freeze_scope).
	ActionFreeze Action = "freeze"
)

// Severity is the strongest response a bait's category asks for. The values
// are the bait catalog's (a test keeps them in step).
type Severity string

const (
	// SeverityAlert never freezes, in any mode.
	SeverityAlert Severity = "alert"
	// SeverityFreeze freezes.
	SeverityFreeze Severity = "freeze"
)

// Notarization says whether Apple vouches for a program: it notarized it, or
// distributed it through the App Store. Events don't carry it; DecideChecked
// looks it up.
type Notarization uint8

const (
	// NotarizationUnknown means it wasn't checked, or the check failed.
	NotarizationUnknown Notarization = iota
	// Notarized means it does.
	Notarized
	// NotNotarized means the check ran and it doesn't.
	NotNotarized
)

// Subject is the part of an incident the policy decides on.
type Subject struct {
	Process      event.Process
	Severity     Severity
	Notarization Notarization
}

// Decision is the policy's answer, with what it was based on for the audit
// log and the alert.
type Decision struct {
	Action   Action      `json:"action"`
	Mode     config.Mode `json:"mode"`
	Severity Severity    `json:"severity"`
	// Rule names the allowlist rule that allowed the process.
	Rule   string `json:"rule,omitempty"`
	Reason string `json:"reason"`
}

// Decide says what to do about s. It is a pure function of its arguments
// (BUILD_PROMPT §0.7):
//
//   - an allowed process is only observed;
//   - a category with alert severity never freezes;
//   - learning mode freezes untrusted code (unsigned, ad-hoc signed or not
//     notarized) and alerts on the rest;
//   - enforcing mode freezes.
//
// It fails closed: a process whose signing fields are missing, or whose
// signature is no longer valid, is neither allowed nor trusted, and a mode or severity it doesn't know freezes.
func Decide(s Subject, mode config.Mode, allow Allowlist) Decision {
	d := Decision{Mode: mode, Severity: s.Severity}
	p := s.Process
	if identified(p) {
		if r, ok := allow.Allowed(p); ok {
			d.Action, d.Rule, d.Reason = ActionObserve, r.Name, fmt.Sprintf("allowed: %s (%s)", r.Name, r.Why)
			return d
		}
	}
	if s.Severity == SeverityAlert {
		d.Action, d.Reason = ActionAlert, "alert only: this kind of incident never freezes anything"
		return d
	}
	if mode == config.ModeLearning {
		if why := untrusted(p, s.Notarization); why != "" {
			d.Action, d.Reason = ActionFreeze, "learning mode freezes untrusted code: "+why
			return d
		}
		if s.Severity == SeverityFreeze {
			d.Action, d.Reason = ActionAlert, "learning mode only alerts on signed software"
			if !p.PlatformBinary && s.Notarization == NotarizationUnknown {
				d.Reason += " (its notarization wasn't checked)"
			}
			return d
		}
	}
	d.Action = ActionFreeze
	switch {
	case s.Severity != SeverityFreeze:
		d.Reason = fmt.Sprintf("unknown severity %q, treated as freeze", s.Severity)
	case mode != config.ModeEnforcing:
		d.Reason = fmt.Sprintf("unknown mode %q, treated as enforcing", mode)
	default:
		d.Reason = "enforcing mode, and no allowlist rule matches"
		if identified(p) && !p.SignatureValid {
			d.Reason += " (" + invalidSignature + ")"
		}
	}
	return d
}

// invalidSignature is the reason given for a process whose running code
// doesn't match its signature.
const invalidSignature = "its code signature is no longer valid"

// identified reports whether the event carried a complete signing identity.
// All signed code, ad-hoc included, has a signing ID and a cdhash, so
// without both it is unsigned, or eslogger stopped reporting a field;
// neither may match an allowlist rule (ADR 0005).
func identified(p event.Process) bool {
	return p.SigningID != "" && !zeroHash(p.CDHash)
}

// untrusted says why p's code isn't trusted, or "" if it is.
func untrusted(p event.Process, n Notarization) string {
	switch {
	case !identified(p):
		return "it has no valid signing identity"
	case !p.SignatureValid:
		return invalidSignature
	case p.PlatformBinary:
		return ""
	case p.TeamID == "":
		return "it's ad-hoc signed, with no developer team"
	case n == NotNotarized:
		return "it's not notarized"
	}
	return ""
}

// zeroHash reports whether h is empty or all zeroes, which is an unset
// cdhash.
func zeroHash(h string) bool { return strings.Trim(h, "0") == "" }
