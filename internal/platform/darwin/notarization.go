package darwin

import (
	"context"
	"errors"
	"fmt"

	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/policy"
)

// Results of checkCode, from Security/CSCommon.h.
const (
	codeOK         = 0
	codeReqFailed  = -67050 // errSecCSReqFailed: valid, but not what was asked
	codeNoSuchCode = -67065 // errSecCSNoSuchCode: exited, or the PID was reused
)

// Notarization is a policy.NotarizationChecker. It asks macOS about the
// process itself, found by PID and pidversion, so neither a reused PID nor a
// file swapped in at its path can answer for it.
//
// The first question is offline. A "no" can only mean that this Mac hasn't
// seen the program's notarization ticket yet: apps carry theirs, but a bare
// command-line program can't. So on a "no", Apple's codesign fetches the
// ticket, if there is one, and the process is asked about again. That sends
// Apple the hash of the program's code, as Gatekeeper does.
//
// With no network a "no" stays a "no".
type Notarization struct {
	check func(pid int, pidversion uint32) (int, error)
	fetch func(ctx context.Context, path string) error
}

// NewNotarization returns a checker that uses Security.framework.
func NewNotarization() Notarization {
	return Notarization{check: checkCode, fetch: fetchTicket}
}

// CheckNotarization implements policy.NotarizationChecker.
func (n Notarization) CheckNotarization(ctx context.Context, p event.Process) (policy.Notarization, error) {
	got, err := n.ask(p)
	if err != nil || got == policy.Notarized {
		return got, err
	}
	// The path only says where to look for a ticket. If the file there is
	// no longer the program, the second question still gets a "no".
	if err := n.fetch(ctx, p.Executable); err != nil {
		return policy.NotarizationUnknown, fmt.Errorf("fetch the notarization ticket: %w", err)
	}
	return n.ask(p)
}

func (n Notarization) ask(p event.Process) (policy.Notarization, error) {
	st, err := n.check(p.PID, p.PIDVersion)
	switch {
	case err != nil:
		return policy.NotarizationUnknown, err
	case st == codeOK:
		return policy.Notarized, nil
	case st == codeReqFailed:
		return policy.NotNotarized, nil
	case st == codeNoSuchCode:
		return policy.NotarizationUnknown, errExited
	}
	return policy.NotarizationUnknown, fmt.Errorf("macOS couldn't check its signature (error %d)", st)
}

var errExited = errors.New("the process has exited")
