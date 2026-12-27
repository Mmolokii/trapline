package darwin

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type reply struct {
	out  string
	exit int
	err  error
}

// scripted answers launchctl calls by their first word, the last answer
// again and again.
func scripted(replies map[string][]reply) (Launchd, *[]string) {
	var calls []string
	return Launchd{domain: "system", run: func(_ context.Context, args ...string) (string, int, error) {
		calls = append(calls, strings.Join(args, " "))
		q := replies[args[0]]
		if len(q) == 0 {
			return "", 0, nil
		}
		if len(q) > 1 {
			replies[args[0]] = q[1:]
		}
		return q[0].out, q[0].exit, q[0].err
	}}, &calls
}

func TestLaunchd(t *testing.T) {
	l, calls := scripted(nil)
	if err := l.Load("x", "/p"); err != nil || strings.Join(*calls, ",") != "enable system/x,bootstrap system /p" {
		t.Errorf("%v %v", err, *calls)
	}
	l, calls = scripted(nil)
	l.domain = NewUserLaunchd(501).domain
	if err := l.Load("x", "/p"); err != nil || strings.Join(*calls, ",") != "enable gui/501/x,bootstrap gui/501 /p" {
		t.Errorf("a user's: %v %v", err, *calls)
	}
	l, _ = scripted(map[string][]reply{"bootstrap": {{out: "no", exit: 5}}})
	if err := l.Load("x", "/p"); err == nil || !strings.Contains(err.Error(), "exit status 5: no") {
		t.Error(err)
	}
	l, _ = scripted(map[string][]reply{"enable": {{err: errors.New("gone")}}})
	if err := l.Load("x", "/p"); err == nil {
		t.Error("no error")
	}
	for _, tc := range []struct {
		r      reply
		loaded bool
		fails  bool
	}{{reply{}, true, false}, {reply{exit: noSuchJob}, false, false}, {reply{exit: 1}, false, true}, {reply{err: errors.New("x")}, false, true}} {
		l, _ := scripted(map[string][]reply{"print": {tc.r}})
		if got, err := l.Loaded("x"); got != tc.loaded || (err != nil) != tc.fails {
			t.Errorf("%+v: %v, %v", tc.r, got, err)
		}
	}
}

func TestUnloadWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		busy := reply{out: "Operation now in progress", exit: 36}
		l, calls := scripted(map[string][]reply{"bootout": {busy}, "print": {{}, {}, {exit: noSuchJob}}})
		if err := l.Unload("x"); err != nil || len(*calls) != 4 {
			t.Errorf("%v, %v", err, *calls)
		}
		l, _ = scripted(map[string][]reply{"bootout": {busy}})
		begin := time.Now()
		if err := l.Unload("x"); err == nil || !strings.Contains(err.Error(), "in progress") || time.Since(begin) < unloadTimeout {
			t.Errorf("a job that doesn't go: %v", err)
		}
		l, _ = scripted(map[string][]reply{"print": {{exit: 1}}})
		if err := l.Unload("x"); err == nil {
			t.Error("no error")
		}
	})
}

// The real launchctl, asked about a job that is there and one that isn't.
func TestLaunchdForReal(t *testing.T) {
	l := NewLaunchd()
	if ok, err := l.Loaded("com.apple.syslogd"); !ok || err != nil {
		t.Errorf("syslogd: %v, %v", ok, err)
	}
	if ok, err := l.Loaded("io.github.mmolokii.trapline.no-such-job"); ok || err != nil {
		t.Errorf("no such job: %v, %v", ok, err)
	}
}
