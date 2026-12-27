package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mmolokii/trapline/internal/audit"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/ipc"
	"github.com/Mmolokii/trapline/internal/policy"
	"github.com/Mmolokii/trapline/internal/respond"
)

func detection(id int) audit.Record {
	return audit.Record{ID: fmt.Sprint(id), Process: thief(id), Detection: &audit.Detection{Kind: "read"}, Decision: &policy.Decision{Action: policy.ActionAlert}}
}

func ids(a Alerts) string {
	var out []string
	for _, m := range a.Alerts {
		out = append(out, m.ID)
	}
	return fmt.Sprintf("%s +%d", strings.Join(out, ","), a.More)
}

func TestAlertsWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAlerts()
		begin := time.Now()
		if a.watched() {
			t.Error("watched before anyone asked")
		}
		if got := a.next(t.Context(), 0); ids(got) != " +0" || time.Since(begin) != AlertsWait {
			t.Errorf("%+v after %v", got, time.Since(begin))
		}
		if b, _ := json.Marshal(Alerts{Alerts: a.next(t.Context(), 0).Alerts}); !strings.Contains(string(b), `"alerts":[]`) {
			t.Errorf("%s", b)
		}
		go func() { time.Sleep(3 * time.Second); a.add(detection(1), nil) }()
		begin = time.Now()
		got := a.next(t.Context(), 0)
		if ids(got) != "1 +0" || time.Since(begin) != 3*time.Second { // at once, not at the next poll
			t.Errorf("%+v after %v", got, time.Since(begin))
		}
		// Not shown: the agent was killed. The next one gets it.
		if got = a.next(t.Context(), 0); ids(got) != "1 +0" {
			t.Errorf("lost: %+v", got)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if got := a.next(ctx, got.Last); ids(got) != " +0" || got.Last != 1 {
			t.Errorf("shown twice: %+v", got)
		}
		if !a.watched() {
			t.Error("not watched between two requests")
		}
		time.Sleep(agentGrace)
		if a.watched() {
			t.Error("still watched after the agent has gone")
		}
	})
}

func TestAFloodOfAlerts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		begin := time.Now()
		a := newAlerts()
		for i := range 5 {
			a.add(detection(i+1), nil)
		}
		got := a.next(t.Context(), 0)
		if ids(got) != "1,2,3 +2" || got.Last != 5 {
			t.Errorf("%+v", got)
		}
		a.add(detection(6), nil) // while those are shown
		if got = a.next(t.Context(), got.Last); ids(got) != "6 +0" {
			t.Errorf("%+v", got)
		}
		last := got.Last
		for i := range maxQueued + 10 {
			a.add(detection(100+i), nil)
		}
		if got = a.next(t.Context(), last); ids(got) != fmt.Sprintf("100,101,102 +%d", maxQueued+10-3) {
			t.Errorf("%+v", got)
		}
		a.add(detection(999), nil) // doesn't fit either, and is only counted
		if got = a.next(t.Context(), got.Last); ids(got) != " +1" {
			t.Errorf("%+v", got)
		}
		// What an older daemon counted, or nonsense, loses nothing.
		a.add(detection(1000), nil)
		if got = a.next(t.Context(), 1<<40); !strings.HasPrefix(ids(got), "1000 ") {
			t.Errorf("%+v", got)
		}
		if time.Since(begin) != 0 {
			t.Errorf("waited %v although there were alerts", time.Since(begin))
		}
	})
}

func signal(from, to event.Process, n int) event.Event {
	return event.Event{Time: time.Now(), Op: event.OpSignal, Signal: n, Process: from, Target: &to}
}

func TestWhatStopsTheAgent(t *testing.T) {
	a := newAlerts()
	agent, killer := thief(50), thief(60)
	a.meet(agent)
	a.meet(agent)
	launchd, reused := thief(1), agent
	reused.PIDVersion++
	suspend := func(k event.SuspendKind) event.Event {
		return event.Event{Op: event.OpSuspendResume, Suspend: k, Process: killer, Target: &agent}
	}
	for name, tc := range map[string]struct {
		e    event.Event
		want bool
	}{
		"KILL":                {signal(killer, agent, 9), true},
		"TERM":                {signal(killer, agent, 15), true},
		"STOP":                {signal(killer, agent, 17), true},
		"a test":              {signal(killer, agent, 0), false},
		"CONT":                {signal(killer, agent, 19), false},
		"launchd, at logout":  {signal(launchd, agent, 15), false},
		"itself":              {signal(agent, agent, 6), false},
		"somebody else":       {signal(killer, thief(70), 9), false},
		"a reused PID":        {signal(killer, reused, 9), false},
		"pid_suspend":         {suspend(event.SuspendSuspend), true},
		"pid_resume":          {suspend(event.SuspendResume), false},
		"no target":           {event.Event{Op: event.OpSignal, Signal: 9, Process: killer}, false},
		"not about processes": {event.Event{Op: event.OpOpen, Process: killer, Target: &agent}, false},
	} {
		if _, got := a.stopped(tc.e); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	for i := range knownAgents - 1 {
		a.meet(thief(100 + i))
	}
	if _, ok := a.stopped(signal(killer, agent, 9)); !ok {
		t.Error("a signal that arrives late is missed")
	}
	a.meet(thief(200))
	if len(a.agents) != knownAgents {
		t.Errorf("%d agents remembered", len(a.agents))
	}
}

// TestKillingTheAgent is recorded and shown, but not even in enforcing mode
// frozen: it can be the user's own shell.
func TestKillingTheAgent(t *testing.T) {
	agent, killer := thief(50), thief(60)
	agent.CDHash, agent.Hardened = "1111111111111111111111111111111111111111", true
	r := start(t, func(o *Options) {
		o.Self = policy.NewSelf(policy.Identity{CDHash: agent.CDHash})
		o.Program = func(net.Conn) (event.Process, error) { return agent, nil }
	})
	r.os.add(agent, killer)
	ask := func(raw string) (Alerts, error) {
		raw = strings.ReplaceAll(raw, "KEY", r.alerts.meet(agent))
		v, err := r.serveAlerts(t.Context(), ipc.Peer{UID: 501}, json.RawMessage(raw))
		got, _ := v.(Alerts)
		return got, err
	}
	first := make(chan Alerts, 1)
	go func() { got, _ := ask(`{"key":"KEY","shown":0}`); first <- got }()
	within(t, "the agent is known", func() bool { return r.Status().Agent })
	r.emit(signal(killer, agent, 9))
	r.emit(signal(killer, agent, 9)) // the same burst
	uninstall := thief(51)           // Trapline's own
	uninstall.CDHash, uninstall.Hardened = agent.CDHash, true
	r.emit(signal(uninstall, agent, 9))
	got := <-first
	if len(got.Alerts) != 1 || !strings.Contains(got.Alerts[0].Body, "tried to stop Trapline's alerts") {
		t.Errorf("%+v", got)
	}
	_ = r.stop()
	recs := r.audit.all()
	if len(recs) != 1 || recs[0].Category != respond.CategoryTamper || recs[0].Detection.Kind != "stop-agent" || recs[0].Process.PID != 60 || r.os.frozen(60) {
		t.Errorf("records: %+v", recs)
	}
	if _, err := ask(`{"shwon":0}`); err == nil {
		t.Error("a misspelt parameter is accepted")
	}
}

func TestOnlyTraplineGetsAlerts(t *testing.T) {
	broken := errors.New("broken")
	for name, tc := range map[string]struct {
		program func(net.Conn) (event.Process, error)
		code    ipc.Code
	}{
		"another program": {func(net.Conn) (event.Process, error) { return thief(9), nil }, ipc.CodeWrongProgram},
		"can't tell":      {nil, ipc.CodeWrongProgram},
		"it has gone":     {func(net.Conn) (event.Process, error) { return event.Process{}, broken }, ""},
	} {
		d := New(Options{Program: tc.program, Self: policy.NewSelf(policy.Identity{CDHash: "11"}), Log: slog.New(slog.DiscardHandler)})
		d.alerts.add(detection(1), nil)
		v, err := d.serveAlerts(t.Context(), ipc.Peer{}, json.RawMessage(`{"shown":0}`))
		var e *ipc.Error
		if v != nil || err == nil || errors.As(err, &e) && e.Code != tc.code || tc.code == "" && !errors.Is(err, broken) {
			t.Errorf("%s: %v, %v", name, v, err)
		}
		if d.alerts.watched() || len(d.alerts.agents) != 0 {
			t.Errorf("%s: it counts as the agent", name)
		}
	}
}

// TestAlertsNeedAKey: a process that turned into Trapline after it sent its
// requests gets nothing.
func TestAlertsNeedAKey(t *testing.T) {
	agent := thief(50)
	agent.CDHash, agent.Hardened = "11", true
	d := New(Options{
		Self: policy.NewSelf(policy.Identity{CDHash: "11"}), Log: slog.New(slog.DiscardHandler),
		Program: func(net.Conn) (event.Process, error) { return agent, nil },
	})
	d.alerts.add(detection(1), nil)
	ask := func(key string) Alerts {
		v, err := d.serveAlerts(t.Context(), ipc.Peer{}, json.RawMessage(`{"key":"`+key+`","shown":0}`))
		if err != nil {
			t.Fatal(err)
		}
		return v.(Alerts)
	}
	first := ask("")
	if ids(first) != " +0" || len(first.Key) < 20 || ids(ask("guess")) != " +0" || d.alerts.watched() {
		t.Errorf("without the key: %+v", first)
	}
	if got := ask(first.Key); ids(got) != "1 +0" || got.Key != first.Key {
		t.Errorf("%+v", got)
	}
	agent.PIDVersion++ // the same process, but another program ran exec
	if got := ask(first.Key); ids(got) != " +0" || got.Key == first.Key {
		t.Errorf("another process's key works: %+v", got)
	}
}

func TestNobodyWatches(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := New(Options{Log: slog.New(slog.DiscardHandler)})
		has := func() bool {
			for _, p := range d.Status().Problems {
				if p.Code == ProblemAgent {
					return true
				}
			}
			return false
		}
		if has() {
			t.Error("a problem before the agent had time to connect")
		}
		time.Sleep(agentGrace)
		if !has() || d.Status().Agent {
			t.Errorf("%+v", d.Status())
		}
	})
}
