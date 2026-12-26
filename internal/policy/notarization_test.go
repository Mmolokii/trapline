package policy

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/event"
)

// fakeChecker answers after delay, ignoring its context as a stuck system
// call would.
type fakeChecker struct {
	n     Notarization
	err   error
	delay time.Duration
	calls int
	got   event.Process
}

func (f *fakeChecker) CheckNotarization(_ context.Context, p event.Process) (Notarization, error) {
	f.calls++
	f.got = p
	time.Sleep(f.delay)
	return f.n, f.err
}

func TestDecideCheckedUsesTheAnswer(t *testing.T) {
	cases := []struct {
		name   string
		c      fakeChecker
		want   Action
		reason string
	}{
		{"notarized", fakeChecker{n: Notarized}, ActionAlert, "learning mode only alerts"},
		{"not notarized", fakeChecker{n: NotNotarized}, ActionFreeze, "not notarized"},
		{"exited", fakeChecker{err: errors.New("process has exited")}, ActionAlert, "process has exited"},
		// An answer that comes with an error isn't an answer.
		{"error with a value", fakeChecker{n: NotNotarized, err: errors.New("boom")}, ActionAlert, "boom"},
		{"just in time", fakeChecker{n: NotNotarized, delay: time.Second}, ActionFreeze, "not notarized"},
		{"timed out", fakeChecker{n: NotNotarized, delay: time.Minute}, ActionAlert, "took longer than 2s"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := team("com.example.app")
				start := time.Now()
				d := DecideChecked(t.Context(), Subject{Process: p, Severity: SeverityFreeze}, config.ModeLearning, DefaultAllowlist(), &c.c, NotarizationTimeout)
				if took := time.Since(start); took > NotarizationTimeout {
					t.Errorf("decision took %v", took)
				}
				if d.Action != c.want || !strings.Contains(d.Reason, c.reason) {
					t.Errorf("got %s (%s), want %s with %q", d.Action, d.Reason, c.want, c.reason)
				}
				synctest.Wait()
				if c.c.calls != 1 || c.c.got != p {
					t.Errorf("%d checks, for %+v", c.c.calls, c.c.got)
				}
				time.Sleep(time.Hour) // let an abandoned check finish
			})
		})
	}
}

func TestDecideCheckedStopsWithItsContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		c := &fakeChecker{n: NotNotarized, delay: time.Minute}
		d := DecideChecked(ctx, Subject{Process: team("x"), Severity: SeverityFreeze}, config.ModeLearning, DefaultAllowlist(), c, NotarizationTimeout)
		if d.Action != ActionAlert || !strings.Contains(d.Reason, "canceled") {
			t.Errorf("%s (%s)", d.Action, d.Reason)
		}
		time.Sleep(time.Hour) // let the abandoned check finish
	})
}

// TestDecideCheckedOnlyChecksWhenItMatters covers every other combination:
// the checker isn't called, and the answer is Decide's.
func TestDecideCheckedOnlyChecksWhenItMatters(t *testing.T) {
	allow := mustAllow(t, Rule{Name: "Backup", SigningID: "com.example.backup", TeamID: "ABCDE12345", Why: "w"})
	cases := map[string]struct {
		s    Subject
		mode config.Mode
	}{
		"enforcing":      {Subject{Process: team("x"), Severity: SeverityFreeze}, config.ModeEnforcing},
		"unknown mode":   {Subject{Process: team("x"), Severity: SeverityFreeze}, "?"},
		"alert category": {Subject{Process: team("x"), Severity: SeverityAlert}, config.ModeLearning},
		"allowed":        {Subject{Process: team("com.example.backup"), Severity: SeverityFreeze}, config.ModeLearning},
		"platform":       {Subject{Process: platform("com.apple.cat"), Severity: SeverityFreeze}, config.ModeLearning},
		"ad-hoc":         {Subject{Process: adhoc("a.out"), Severity: SeverityFreeze}, config.ModeLearning},
		"unsigned":       {Subject{Process: event.Process{PID: 9}, Severity: SeverityFreeze}, config.ModeLearning},
		"tampered":       {Subject{Process: tampered(team("x")), Severity: SeverityFreeze}, config.ModeLearning},
	}
	for name, c := range cases {
		f := &fakeChecker{n: NotNotarized}
		got := DecideChecked(t.Context(), c.s, c.mode, allow, f, NotarizationTimeout)
		if f.calls != 0 {
			t.Errorf("%s: checked, though it can't change the action", name)
		}
		if want := Decide(c.s, c.mode, allow); got != want {
			t.Errorf("%s: %+v, want %+v", name, got, want)
		}
	}
	// Without a checker the answer is Decide's too.
	s := Subject{Process: team("x"), Severity: SeverityFreeze}
	if got, want := DecideChecked(t.Context(), s, config.ModeLearning, allow, nil, NotarizationTimeout), Decide(s, config.ModeLearning, allow); got != want {
		t.Errorf("no checker: %+v, want %+v", got, want)
	}
}
