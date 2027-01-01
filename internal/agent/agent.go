// Package agent shows the daemon's alerts to the user who is logged in. The
// daemon is root and can't show anything in a user's session (ADR 0004).
package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/Mmolokii/trapline/internal/daemon"
	"github.com/Mmolokii/trapline/internal/ipc"
)

const (
	// Reconnecting waits firstRetry, then twice as long each time up to
	// maxRetry.
	firstRetry = 500 * time.Millisecond
	maxRetry   = 30 * time.Second
	// answerWithin is how long the daemon gets to answer. It waits for
	// AlertsWait if there is nothing to say.
	answerWithin = daemon.AlertsWait + 10*time.Second
	showWithin   = 10 * time.Second
)

// Conn is a connection to the daemon.
type Conn interface {
	Call(ctx context.Context, method string, params, result any) error
	Close() error
}

// Agent asks the daemon for alerts and shows them. It also says when this Mac
// stops being protected.
type Agent struct {
	Dial func(ctx context.Context) (Conn, error)
	// Show puts a notification on the screen.
	Show func(ctx context.Context, title, body string) error
	Log  *slog.Logger
}

// Run shows alerts until ctx ends, which is no error. It reconnects when the
// daemon goes away. It gives up only if the daemon says that this program
// isn't the one it expects: after an update launchd then starts the new one.
func (a Agent) Run(ctx context.Context) error {
	wait := firstRetry
	quiet := false // the problem has been logged
	var told protection
	for ctx.Err() == nil {
		worked, err := a.watch(ctx, &told)
		var refused *ipc.Error
		if errors.As(err, &refused) && refused.Code == ipc.CodeWrongProgram {
			return err
		}
		if ctx.Err() == nil {
			if whyNot, known := unreachable(err); known {
				a.protection(ctx, &told, whyNot)
			} else {
				told.since = time.Time{}
			}
		}
		if worked {
			wait, quiet = firstRetry, false
		}
		if !quiet && ctx.Err() == nil {
			a.Log.Warn("no connection to the daemon; trying again", "err", err)
			quiet = true
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
		}
		wait = min(2*wait, maxRetry)
	}
	return nil
}

// watch shows alerts until the connection fails. worked is true if the
// daemon answered at least once.
func (a Agent) watch(ctx context.Context, told *protection) (worked bool, err error) {
	c, err := a.Dial(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = c.Close() }()
	for p := (daemon.AlertsParams{}); ; {
		var got daemon.Alerts
		if err := ask(ctx, c, daemon.MethodAlerts, p, &got); err != nil {
			return worked, err
		}
		if !worked {
			worked = true
			a.Log.Info("connected to the daemon")
		}
		a.show(ctx, got)
		if ctx.Err() != nil {
			return worked, ctx.Err() // perhaps not shown, so don't say so
		}
		var st daemon.Status
		if err := ask(ctx, c, daemon.MethodStatus, nil, &st); err != nil {
			return worked, err
		}
		a.protection(ctx, told, st.WhyNot())
		p = daemon.AlertsParams{Key: got.Key, Shown: got.Last}
	}
}

func ask(ctx context.Context, c Conn, method string, params, got any) error {
	ctx, cancel := context.WithTimeout(ctx, answerWithin)
	defer cancel()
	return c.Call(ctx, method, params, got)
}

// show shows one batch. What can't be shown is logged, and not tried again:
// the audit log has it, and the next one may work.
func (a Agent) show(ctx context.Context, got daemon.Alerts) {
	one := func(id, title, body string) bool {
		ctx, cancel := context.WithTimeout(ctx, showWithin)
		defer cancel()
		if err := a.Show(ctx, title, body); err != nil {
			a.Log.Error("couldn't show an alert", "id", id, "err", err)
			return false
		}
		return true
	}
	for _, m := range got.Alerts {
		if one(m.ID, m.Title, m.Body) {
			a.Log.Info("shown", "id", m.ID, "after", time.Since(m.Time).Round(time.Millisecond))
		}
	}
	if got.More > 0 {
		one("", fmt.Sprintf("Trapline: %d more alerts", got.More), "To see them all: sudo trapline logs")
	}
}
