package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/audit"
	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/ipc"
	"github.com/Mmolokii/trapline/internal/respond"
)

// ask calls a handler the way the socket does.
func (r *rig) ask(method, incident string) (Acted, error) {
	params, _ := json.Marshal(IncidentParams{incident})
	h := r.serveResume
	if method == MethodKill {
		h = r.serveKill
	}
	v, err := h(context.Background(), ipc.Peer{}, params)
	if err != nil {
		return Acted{}, err
	}
	return v.(Acted), nil
}

// caught runs a daemon that has dealt with p reading the decoy, and returns
// the incident's ID.
func caught(t *testing.T, p event.Process, change func(*Options)) (*rig, string) {
	t.Helper()
	r := start(t, change)
	r.os.add(p)
	r.emit(opens(p, seed))
	within(t, "the incident", func() bool { return len(r.audit.all()) > 0 && r.Status().Incidents == 1 })
	id := r.audit.all()[0].ID
	if r.o.Config.Mode == config.ModeEnforcing {
		within(t, "the freeze", func() bool { return len(r.audit.all()) == 2 })
	}
	return r, id
}

func statuses(a Acted) (out []string) {
	for _, p := range a.Processes {
		out = append(out, fmt.Sprint(p.PID, " ", p.Status))
	}
	return out
}

func TestResume(t *testing.T) {
	r, id := caught(t, thief(5), nil)
	if !r.os.frozen(5) {
		t.Fatal("not frozen")
	}
	a, err := r.ask(MethodResume, id[:8]) // what trapline logs shows
	if err != nil || a.Incident != id || !slices.Equal(statuses(a), []string{"5 done"}) || a.Processes[0].Executable != thief(5).Executable {
		t.Fatalf("%+v, %v", a, err)
	}
	if r.os.frozen(5) {
		t.Error("still frozen")
	}
	recs := r.audit.all()
	last := recs[len(recs)-1]
	if last.ID != id || last.Kind != audit.KindAction || last.Action.Type != "resume" || last.Action.Status != respond.StatusDone ||
		!last.Action.Requested || last.Bait != seed || last.Decoy != "exodus" || last.Process.PID != 5 || last.Time.IsZero() {
		t.Errorf("recorded: %+v %+v", last, last.Action)
	}
	// It is free now, so there is nothing left to do.
	if a, err = r.ask(MethodResume, id); err != nil || len(a.Processes) != 0 {
		t.Errorf("again: %+v, %v", a, err)
	}
	if n := len(r.audit.all()); n != len(recs) {
		t.Errorf("recorded something that wasn't done: %d records", n)
	}
}

func TestKillWhatWasFrozen(t *testing.T) {
	r, id := caught(t, thief(5), nil)
	a, err := r.ask(MethodKill, id)
	if err != nil || !slices.Equal(statuses(a), []string{"5 done"}) {
		t.Fatalf("%+v, %v", a, err)
	}
	if _, err := r.os.Inspect(5); !errors.Is(err, detect.ErrNoProcess) {
		t.Error("still there")
	}
	recs := r.audit.all()
	if last := recs[len(recs)-1]; last.Action.Type != "kill" || !last.Action.Requested {
		t.Errorf("recorded: %+v", last.Action)
	}
	if a, err = r.ask(MethodKill, id); err != nil || !slices.Equal(statuses(a), []string{"5 exited"}) {
		t.Errorf("again: %+v, %v", a, err)
	}
}

// In learning mode a signed program is only alerted on. It can be ended all
// the same, but there is nothing to resume.
func TestKillWhatWasNotFrozen(t *testing.T) {
	p := thief(5)
	p.PlatformBinary = true
	r, id := caught(t, p, func(o *Options) { o.Config.Mode = config.ModeLearning })
	if a, err := r.ask(MethodResume, id); err != nil || len(a.Processes) != 0 {
		t.Errorf("resume: %+v, %v", a, err)
	}
	if a, err := r.ask(MethodKill, id); err != nil || !slices.Equal(statuses(a), []string{"5 done"}) {
		t.Errorf("kill: %+v, %v", a, err)
	}
}

// Over the real socket, someone who may only read gets nothing changed, and
// root does (ADR 0015).
func TestOnlyRootMayAct(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "ipc") // t.TempDir is too long for a socket
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := ipc.Socket{Path: filepath.Join(dir, "s"), Owner: os.Getuid()}
	var root atomic.Bool
	r, id := caught(t, thief(5), func(o *Options) {
		if o.Listener, err = new(net.ListenConfig).Listen(t.Context(), "unix", socket.Path); err != nil {
			t.Fatal(err)
		}
		o.Access = func(int) (ipc.Access, error) {
			if root.Load() {
				return ipc.Change, nil
			}
			return ipc.Read, nil
		}
	})
	c, err := socket.Dial(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	for _, method := range []string{MethodResume, MethodKill} {
		var refused *ipc.Error
		if err := c.Call(t.Context(), method, IncidentParams{id}, nil); !errors.As(err, &refused) || refused.Code != ipc.CodeForbidden {
			t.Errorf("%s: %v", method, err)
		}
	}
	if !r.os.frozen(5) || len(r.audit.all()) != 2 {
		t.Fatal("something was done")
	}
	root.Store(true)
	for _, method := range []string{MethodResume, MethodKill} {
		var a Acted
		if err := c.Call(t.Context(), method, IncidentParams{id}, &a); err != nil || !slices.Equal(statuses(a), []string{"5 done"}) {
			t.Errorf("%s: %+v, %v", method, a, err)
		}
		_, err := r.os.Inspect(5)
		if gone := errors.Is(err, detect.ErrNoProcess); gone != (method == MethodKill) {
			t.Errorf("%s: gone is %v", method, gone)
		}
	}
}

// Another program has the PID by now, and was caught too.
func TestKillSparesAnotherIncidentOfThePID(t *testing.T) {
	r, id := caught(t, thief(5), nil)
	next := thief(5)
	next.PIDVersion++
	r.os.add(next)
	r.emit(opens(next, seed))
	within(t, "the second freeze", func() bool { return r.os.frozen(5) && len(r.audit.all()) == 4 })
	if a, err := r.ask(MethodResume, id); err != nil || !slices.Equal(statuses(a), []string{"5 exited"}) {
		t.Errorf("resume: %+v, %v", a, err)
	}
	if a, err := r.ask(MethodKill, id); err != nil || !slices.Equal(statuses(a), []string{"5 exited"}) {
		t.Errorf("kill: %+v, %v", a, err)
	}
	if !r.os.frozen(5) {
		t.Error("the other one was let go")
	}
}

// Another program has the PID by now.
func TestKillSparesTheNextOwnerOfThePID(t *testing.T) {
	r, id := caught(t, thief(5), nil)
	next := thief(5)
	next.PIDVersion++
	r.os.add(next)
	if a, err := r.ask(MethodKill, id); err != nil || !slices.Equal(statuses(a), []string{"5 exited"}) {
		t.Errorf("%+v, %v", a, err)
	}
	if _, err := r.os.Inspect(5); err != nil {
		t.Error("ended a program that did nothing")
	}
}

func TestAKillThatFails(t *testing.T) {
	r, id := caught(t, thief(5), nil)
	r.os.mu.Lock()
	r.os.unkillable = true
	r.os.mu.Unlock()
	a, err := r.ask(MethodKill, id)
	if err != nil || !slices.Equal(statuses(a), []string{"5 failed"}) || !strings.Contains(a.Processes[0].Reason, "not permitted") {
		t.Errorf("%+v, %v", a, err)
	}
	if !r.os.frozen(5) {
		t.Error("it runs again")
	}
}

// A program that touches two decoys is frozen for the first incident. Either
// one's ID leads to it.
func TestTwoIncidentsOfOneProcess(t *testing.T) {
	const other = "/Users/user/other"
	r, first := caught(t, thief(5), func(o *Options) {
		o.Baits.(*fakeBaits).set(nil, baitAt(seed), baitAt(other))
	})
	r.emit(opens(thief(5), other))
	within(t, "the second incident", func() bool { return r.Status().Incidents == 2 && len(r.audit.all()) == 4 })
	second := r.audit.all()[2].ID
	if second == first {
		t.Fatal("one incident")
	}
	if a, err := r.ask(MethodResume, second); err != nil || a.Incident != second || !slices.Equal(statuses(a), []string{"5 done"}) {
		t.Errorf("%+v, %v", a, err)
	}
}

// Only what belongs to the incident is touched.
func TestOtherIncidentsStayFrozen(t *testing.T) {
	r, id := caught(t, thief(5), nil)
	r.os.add(thief(6))
	r.emit(opens(thief(6), seed))
	within(t, "the second freeze", func() bool { return r.os.frozen(6) && len(r.audit.all()) == 4 })
	for _, method := range []string{MethodResume, MethodKill} {
		if a, err := r.ask(method, id); err != nil || !slices.Equal(statuses(a), []string{"5 done"}) {
			t.Errorf("%s: %+v, %v", method, a, err)
		}
		if !r.os.frozen(6) {
			t.Errorf("%s: the other one isn't frozen any more", method)
		}
	}
}

func TestResumeAfterARestart(t *testing.T) {
	victim := thief(10)
	platform := &fakeOS{procs: map[int]*respond.Live{}}
	platform.add(victim)
	_ = platform.Suspend(10)
	o := respond.Outcome{Action: "freeze", Status: respond.StatusDone, Method: respond.MethodSuspend, Process: victim, At: time.Now().Add(-time.Hour)}
	before := audit.NewAction(detect.Incident{ID: "0123456789abcdef", Decoy: "exodus"}, o)
	r := start(t, func(o *Options) { o.Platform, o.Frozen = platform, []audit.Record{before} })
	a, err := r.ask(MethodResume, "01234567")
	if err != nil || !slices.Equal(statuses(a), []string{"10 done"}) || platform.frozen(10) {
		t.Errorf("%+v, %v", a, err)
	}
	// The record is of a freeze, so it doesn't say who touched the decoy.
	if a, err = r.ask(MethodKill, "01234567"); err != nil || len(a.Processes) != 0 {
		t.Errorf("kill: %+v, %v", a, err)
	}
	if recs := r.audit.all(); len(recs) != 1 || recs[0].Decoy != "exodus" {
		t.Errorf("recorded: %+v", recs)
	}
}

func TestWhichIncident(t *testing.T) {
	var i incidents
	none := func() []respond.Frozen { return nil }
	for _, id := range []string{"aaaaaaaa1111", "aaaaaaaa2222", "bbbbbbbb1111", "bbbbbbbb1111"} { // one was frozen twice
		i.add(audit.Record{ID: id}, none)
	}
	for id, want := range map[string]any{
		"aaaaaaaa":              ipc.CodeBadParams, // which one?
		"aaaaaaaa1":             "aaaaaaaa1111",
		"aaaaaaaa2222":          "aaaaaaaa2222",
		"bbbbbbbb":              "bbbbbbbb1111",
		"cccccccc":              ipc.CodeNotFound,
		"bbbbbbb":               ipc.CodeBadParams,
		"":                      ipc.CodeBadParams,
		"BBBBBBBB":              ipc.CodeBadParams,
		"bbbbbbbb\n":            ipc.CodeBadParams,
		strings.Repeat("b", 33): ipc.CodeBadParams,
	} {
		r, err := i.find(id)
		var got any = r.ID
		if e := (*ipc.Error)(nil); errors.As(err, &e) {
			got = e.Code
		}
		if got != want {
			t.Errorf("%q: %v, want %v", id, got, want)
		}
	}
}

// A flood must not push out an incident that something is still frozen for.
func TestIncidentsAreBounded(t *testing.T) {
	var i incidents
	frozen := func() []respond.Frozen { return []respond.Frozen{{Incident: "00000000"}} }
	for n := range maxIncidents + 50 {
		i.add(audit.Record{ID: fmt.Sprintf("%08x", n)}, frozen)
	}
	if len(i.known) != maxIncidents {
		t.Errorf("%d known", len(i.known))
	}
	for id, want := range map[string]bool{"00000000": true, "00000001": false, fmt.Sprintf("%08x", maxIncidents+49): true} {
		if _, err := i.find(id); (err == nil) != want {
			t.Errorf("%s: %v", id, err)
		}
	}
}

func TestBadIncidentParams(t *testing.T) {
	r := start(t, nil)
	for _, h := range []func() (any, error){
		func() (any, error) { return r.serveResume(t.Context(), ipc.Peer{}, nil) },
		func() (any, error) { return r.serveKill(t.Context(), ipc.Peer{}, json.RawMessage(`{"pid":1}`)) },
	} {
		var e *ipc.Error
		if v, err := h(); v != nil || !errors.As(err, &e) || e.Code != ipc.CodeBadParams {
			t.Errorf("%v, %v", v, err)
		}
	}
}
