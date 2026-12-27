package policy

import (
	"context"
	"fmt"
	"time"

	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/event"
)

// NotarizationTimeout bounds how long a decision waits for a notarization
// check. The process keeps running meanwhile.
const NotarizationTimeout = 2 * time.Second

// NotarizationChecker finds out whether Apple vouches for a running process.
// It must answer for the process in the event (PID and pidversion), not for
// whatever file is at its path now.
type NotarizationChecker interface {
	CheckNotarization(ctx context.Context, p event.Process) (Notarization, error)
}

// DecideChecked is Decide with the notarization looked up by c, but only if
// the answer can change the action: the check takes time, and may ask Apple.
// A check that fails or takes longer than timeout leaves it unknown.
func DecideChecked(ctx context.Context, s Subject, mode config.Mode, allow Allowlist, c NotarizationChecker, timeout time.Duration) Decision {
	with := func(n Notarization) Decision {
		s.Notarization = n
		return Decide(s, mode, allow)
	}
	if c == nil || with(Notarized).Action == with(NotNotarized).Action {
		return with(NotarizationUnknown)
	}
	n, err := checkWithin(ctx, c, s.Process, timeout)
	if err != nil {
		d := with(NotarizationUnknown)
		d.Reason += ": " + err.Error()
		return d
	}
	return with(n)
}

// checkWithin runs the check, giving up after timeout even if the checker
// ignores its context (a system call can't be interrupted). The goroutine
// then ends whenever the call does.
func checkWithin(ctx context.Context, c NotarizationChecker, p event.Process, timeout time.Duration) (Notarization, error) {
	ctx, cancel := context.WithTimeoutCause(ctx, timeout, fmt.Errorf("the check took longer than %v", timeout))
	defer cancel()
	type answer struct {
		n   Notarization
		err error
	}
	done := make(chan answer, 1)
	go func() {
		n, err := c.CheckNotarization(ctx, p)
		done <- answer{n, err}
	}()
	select {
	case a := <-done:
		return a.n, a.err
	case <-ctx.Done():
		return NotarizationUnknown, context.Cause(ctx)
	}
}
