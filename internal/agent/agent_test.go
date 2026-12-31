package agent

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mmolokii/trapline/internal/daemon"
	"github.com/Mmolokii/trapline/internal/ipc"
	"github.com/Mmolokii/trapline/internal/notify"
)

// step is one answer of the daemon.
type step struct {
	got  daemon.Alerts
	err  error
	hang bool
}

type fake struct {
	mu      sync.Mutex
	refuse  int // how many connections fail first
	dials   []time.Time
	steps   []step
	shownTo []uint64
	keys    []string
	open    int
	shown   []string
	showErr error
	// status answers the daemon's other method; nil means protected.
	status func() (daemon.Status, error)
}

var errGone = errors.New("gone")

func (f *fake) Dial(context.Context) (Conn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dials = append(f.dials, time.Now())
	if len(f.dials) <= f.refuse {
		return nil, ipc.ErrNotRunning
	}
	f.open++
	return f, nil
}

func (f *fake) Close() error { f.mu.Lock(); defer f.mu.Unlock(); f.open--; return nil }

func (f *fake) Call(ctx context.Context, method string, params, result any) error {
	if method == daemon.MethodStatus {
		st := daemon.Status{Protected: true}
		var err error
		if f.status != nil {
			st, err = f.status()
		}
		*result.(*daemon.Status) = st
		return err
	}
	f.mu.Lock()
	p := params.(daemon.AlertsParams)
	f.shownTo = append(f.shownTo, p.Shown)
	f.keys = append(f.keys, p.Key)
	s := step{hang: true}
	if len(f.steps) > 0 {
		s, f.steps = f.steps[0], f.steps[1:]
	}
	f.mu.Unlock()
	if method != daemon.MethodAlerts {
		return errors.New(method)
	}
	if s.hang {
		<-ctx.Done()
		return ctx.Err()
	}
	*result.(*daemon.Alerts) = s.got
	return s.err
}

func (f *fake) Show(_ context.Context, title, body string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.shown = append(f.shown, title+"|"+body)
	return f.showErr
}

func batch(last, more uint64, titles ...string) step {
	a := daemon.Alerts{Key: "k", Last: last, More: more}
	for _, s := range titles {
		a.Alerts = append(a.Alerts, notify.Message{ID: s, Title: s, Body: "b"})
	}
	return step{got: a}
}

// run lets an agent work for d and stops it.
func run(t *testing.T, f *fake, d time.Duration) (log string, err error) {
	t.Helper()
	var b bytes.Buffer
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- Agent{Dial: f.Dial, Show: f.Show, Log: slog.New(slog.NewTextHandler(&b, nil))}.Run(ctx)
	}()
	time.Sleep(d)
	cancel()
	err = <-done
	if f.open != 0 {
		t.Errorf("%d connections left open", f.open)
	}
	return b.String(), err
}

func TestShows(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fake{steps: []step{batch(0, 0), batch(1, 0, "one"), batch(9, 5, "two", "three", "four")}, showErr: errGone}
		log, err := run(t, f, time.Second)
		if err != nil {
			t.Error(err)
		}
		if want := []string{"one|b", "two|b", "three|b", "four|b", "Trapline: 5 more alerts|To see them all: sudo trapline logs"}; !slices.Equal(f.shown, want) {
			t.Errorf("shown: %q", f.shown)
		}
		if !slices.Equal(f.shownTo, []uint64{0, 0, 1, 9}) || len(f.dials) != 1 || !slices.Equal(f.keys, []string{"", "k", "k", "k"}) {
			t.Errorf("told the daemon %v over %d connections", f.shownTo, len(f.dials))
		}
		if strings.Count(log, "couldn't show") != 5 {
			t.Error(log)
		}
	})
}

func TestReconnects(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fake{refuse: 9, steps: []step{batch(4, 0, "one"), {err: errGone}, batch(1, 0, "two")}}
		log, err := run(t, f, 5*time.Minute)
		if err != nil {
			t.Error(err)
		}
		var waits []time.Duration
		for i := range 10 {
			waits = append(waits, f.dials[i+1].Sub(f.dials[i]))
		}
		s := time.Second
		if want := []time.Duration{s / 2, s, 2 * s, 4 * s, 8 * s, 16 * s, 30 * s, 30 * s, 30 * s, s / 2}; !slices.Equal(waits, want) {
			t.Errorf("waited %v", waits)
		}
		// A new connection starts from 0: the daemon may have restarted.
		if !slices.Equal(f.shownTo[:4], []uint64{0, 4, 0, 1}) || !slices.Equal(f.shown, []string{lost(daemon.WhyNotRunning), "one|b", "two|b"}) {
			t.Errorf("%v, shown %v", f.shownTo, f.shown)
		}
		if n := strings.Count(log, "trying again"); n < 2 || n > 4 {
			t.Errorf("logged %d times: %s", n, log)
		}
	})
}

func TestADaemonThatHangs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fake{}
		if _, err := run(t, f, answerWithin+2*firstRetry); err != nil || len(f.dials) != 2 {
			t.Errorf("%v, %d connections", err, len(f.dials))
		}
	})
}

// TestAnotherBuild: after an update the old agent ends, and launchd starts
// the new one.
func TestAnotherBuild(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fake{steps: []step{{err: ipc.Errorf(ipc.CodeForbidden, "not at the screen")}, {err: ipc.Errorf(ipc.CodeWrongProgram, "no")}}}
		_, err := run(t, f, time.Minute)
		var e *ipc.Error
		if !errors.As(err, &e) || e.Code != ipc.CodeWrongProgram || len(f.dials) != 2 {
			t.Errorf("%v after %d connections", err, len(f.dials))
		}
	})
}

// TestStoppedWhileShowing: what may not have been seen isn't reported as
// shown.
func TestStoppedWhileShowing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		f := &fake{steps: []step{batch(1, 0, "one")}}
		err := Agent{Dial: f.Dial, Log: slog.New(slog.DiscardHandler), Show: func(context.Context, string, string) error { cancel(); return errGone }}.Run(ctx)
		if err != nil || !slices.Equal(f.shownTo, []uint64{0}) {
			t.Errorf("%v, %v", err, f.shownTo)
		}
	})
}
