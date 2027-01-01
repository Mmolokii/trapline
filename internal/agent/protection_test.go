package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mmolokii/trapline/internal/daemon"
	"github.com/Mmolokii/trapline/internal/ipc"
	"github.com/Mmolokii/trapline/internal/source"
)

const again = "Trapline is protecting this Mac again|It would notice a touch of a decoy now."

func lost(why string) string {
	return "Trapline is NOT protecting this Mac|Reason: " + why + ". To see how to fix it: trapline doctor"
}

// phase is how the daemon does from a moment on.
type phase struct {
	from   time.Duration
	status daemon.Status
	err    error // instead of the status
	down   error // of Dial; an open connection breaks
}

// timeline is a daemon without alerts that goes through phases.
type timeline struct {
	begin   time.Time
	phases  []phase
	shown   []string
	at      []time.Duration
	failing int // how many notifications fail first
}

func (l *timeline) now() phase {
	var p phase
	for _, q := range l.phases {
		if time.Since(l.begin) >= q.from {
			p = q
		}
	}
	return p
}

func (l *timeline) Dial(context.Context) (Conn, error) {
	if err := l.now().down; err != nil {
		return nil, err
	}
	return l, nil
}

func (*timeline) Close() error { return nil }

func (l *timeline) Call(ctx context.Context, method string, params, result any) error {
	if method == daemon.MethodAlerts {
		if params.(daemon.AlertsParams).Key != "" {
			select {
			case <-time.After(daemon.AlertsWait):
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		result.(*daemon.Alerts).Key = "k"
	}
	p := l.now()
	if p.down != nil {
		return io.EOF
	}
	if method == daemon.MethodStatus {
		*result.(*daemon.Status) = p.status
		return p.err
	}
	return nil
}

func (l *timeline) Show(_ context.Context, title, body string) error {
	if l.failing > 0 {
		l.failing--
		return errGone
	}
	l.shown = append(l.shown, title+"|"+body)
	l.at = append(l.at, time.Since(l.begin))
	return nil
}

func TestProtectionLostAndBack(t *testing.T) {
	health := func(s source.State, r source.Reason) source.Health { return source.Health{State: s, Reason: r} }
	ok := daemon.Status{Protected: true, Baits: 1, Source: health(source.StateHealthy, "")}
	noAccess := daemon.Status{Baits: 1, Source: health(source.StateFailed, source.ReasonFDAMissing)}
	noDecoys := daemon.Status{Source: health(source.StateHealthy, "")}
	const fda = "Full Disk Access is missing"
	min, sec := time.Minute, time.Second

	for name, tc := range map[string]struct {
		phases  []phase
		failing int
		want    []string
	}{
		"always protected":      {phases: []phase{{status: ok}}},
		"never had access":      {phases: []phase{{status: noAccess}}, want: []string{lost(fda)}},
		"never had decoys":      {phases: []phase{{status: noDecoys}}, want: []string{lost("no decoys are planted")}},
		"access lost, and back": {phases: []phase{{status: ok}, {from: 5 * min, status: noAccess}, {from: 20 * min, status: ok}}, want: []string{lost(fda), again}},
		"twice": {
			phases: []phase{{status: noAccess}, {from: 5 * min, status: ok}, {from: 10 * min, status: noDecoys}},
			want:   []string{lost(fda), again, lost("no decoys are planted")},
		},
		"another reason is no news":   {phases: []phase{{status: noAccess}, {from: 5 * min, status: noDecoys}}, want: []string{lost(fda)}},
		"a short gap":                 {phases: []phase{{status: ok}, {from: 5 * min, status: noAccess}, {from: 5*min + 50*sec, status: ok}}},
		"two short gaps don't add up": {phases: []phase{{status: ok}, {from: 5 * min, status: noAccess}, {from: 5*min + 40*sec, status: ok}, {from: 6*min + 20*sec, status: noAccess}, {from: 7 * min, status: ok}}},
		"back for a moment only":      {phases: []phase{{status: noAccess}, {from: 5 * min, status: ok}, {from: 5*min + 40*sec, status: noAccess}}, want: []string{lost(fda)}},
		"the daemon stops, and starts": {
			phases: []phase{{status: ok}, {from: 5 * min, down: ipc.ErrNotRunning}, {from: 10 * min, status: ok}},
			want:   []string{lost(daemon.WhyNotRunning), again},
		},
		"the daemon restarts":     {phases: []phase{{status: ok}, {from: 5 * min, down: ipc.ErrNotRunning}, {from: 5*min + 15*sec, status: ok}}},
		"the daemon doesn't work": {phases: []phase{{status: ok}, {from: 5 * min, down: errGone}}, want: []string{lost("the daemon doesn't answer")}},
		// Somebody else is at the screen. The daemon is there all the same.
		"not at the screen": {phases: []phase{{status: ok}, {from: 5 * min, err: ipc.Errorf(ipc.CodeForbidden, "no")}}},
		"not known for a while doesn't count": {phases: []phase{
			{status: ok}, {from: 5 * min, status: noAccess}, {from: 5*min + 30*sec, err: ipc.Errorf(ipc.CodeForbidden, "no")}, {from: 9 * min, status: noAccess}, {from: 9*min + 40*sec, status: ok},
		}},
		"what couldn't be shown is tried again": {phases: []phase{{status: noAccess}}, failing: 2, want: []string{lost(fda)}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := &timeline{begin: time.Now(), phases: tc.phases, failing: tc.failing}
				ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
				defer cancel()
				if err := (Agent{Dial: l.Dial, Show: l.Show, Log: slog.New(slog.DiscardHandler)}).Run(ctx); err != nil {
					t.Error(err)
				}
				if !slices.Equal(l.shown, tc.want) {
					t.Errorf("shown %q at %v", l.shown, l.at)
				}
			})
		})
	}
}

// TestHowSoonProtectionIsReported: not before a minute, and not long after,
// whether the daemon answers or not.
func TestHowSoonProtectionIsReported(t *testing.T) {
	for name, p := range map[string]phase{
		"no access":  {status: daemon.Status{Source: source.Health{State: source.StateFailed, Reason: source.ReasonFDAMissing}}},
		"no daemon":  {down: ipc.ErrNotRunning},
		"no answers": {down: errors.New("broken")},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := &timeline{begin: time.Now(), phases: []phase{p}}
				ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
				defer cancel()
				_ = Agent{Dial: l.Dial, Show: l.Show, Log: slog.New(slog.DiscardHandler)}.Run(ctx)
				if len(l.at) != 1 || l.at[0] < holdFor || l.at[0] > holdFor+maxRetry {
					t.Errorf("shown at %v", l.at)
				}
			})
		})
	}
}
