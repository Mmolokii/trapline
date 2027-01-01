package agent

import (
	"context"
	"errors"
	"time"

	"github.com/Mmolokii/trapline/internal/daemon"
	"github.com/Mmolokii/trapline/internal/ipc"
)

// holdFor is how long protection has to be gone, or back, before the user is
// told. Updates and restarts of eslogger take less.
const holdFor = time.Minute

// protection remembers what the user was last told, so that they are told
// once when protection stops and once when it's back.
type protection struct {
	lost  bool      // what they were told
	since time.Time // since when that has been wrong; zero if it's right
}

// protection tells the user if whyNot, which is empty while this Mac is
// protected, hasn't matched what they were last told for holdFor. The state
// at the start counts as protected.
func (a Agent) protection(ctx context.Context, p *protection, whyNot string) {
	lost := whyNot != ""
	if lost == p.lost {
		p.since = time.Time{}
		return
	}
	if p.since.IsZero() {
		p.since = time.Now()
	}
	if time.Since(p.since) < holdFor {
		return
	}
	title, body := "Trapline is protecting this Mac again", "It would notice a touch of a decoy now."
	if lost {
		title, body = "Trapline is NOT protecting this Mac", "Reason: "+whyNot+". To see how to fix it: trapline doctor"
	}
	ctx, cancel := context.WithTimeout(ctx, showWithin)
	defer cancel()
	if err := a.Show(ctx, title, body); err != nil {
		a.Log.Error("couldn't show whether this Mac is protected", "protected", !lost, "err", err)
		p.since = time.Time{} // unlike an alert, nothing else tells them: try again
		return
	}
	a.Log.Info("shown whether this Mac is protected", "protected", !lost, "reason", whyNot)
	*p = protection{lost: lost}
}

// unreachable is what a failed connection says about protection. known is
// false if the daemon did answer, but not to this user: they aren't at the
// screen now.
func unreachable(err error) (whyNot string, known bool) {
	var refused *ipc.Error
	switch {
	case errors.As(err, &refused):
		return "", false
	case errors.Is(err, ipc.ErrNotRunning):
		return daemon.WhyNotRunning, true
	default:
		return "the daemon doesn't answer", true
	}
}
