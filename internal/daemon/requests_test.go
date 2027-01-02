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
	"github.com/Mmolokii/trapline/internal/policy"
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
	r.knows(t, id)
	return r, id
}

// knows waits until the daemon has dealt with an incident.
func (r *rig) knows(t *testing.T, id string) {
	t.Helper()
	within(t, "the incident's end", func() bool { _, err := r.incidents.find(id); return err == nil })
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
	if a, err := r.ask(MethodKill, id); err != nil || !slices.Equal(statuses(a), []string{"5 exited"}) || !a.Processes[0].PIDInUse {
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
	r.knows(t, second)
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
	none := func(string) bool { return false }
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

func TestIncidentsAreBounded(t *testing.T) {
	id := func(n int) string { return fmt.Sprintf("%08x", n) }
	knows := func(i *incidents, n int) bool { _, err := i.find(id(n)); return err == nil }

	// Older ones stay only if something is frozen for them, until it isn't.
	var i incidents
	for n := range maxRecent + 50 {
		i.add(audit.Record{ID: id(n)}, func(s string) bool { return s == id(0) || s == id(1) })
	}
	if !knows(&i, 0) || !knows(&i, 1) || knows(&i, 2) || !knows(&i, 50) || !knows(&i, maxRecent+49) {
		t.Errorf("%d recent, %d held", len(i.recent), len(i.held))
	}
	i.tidy([]respond.Frozen{{Incident: id(1)}})
	if knows(&i, 0) || !knows(&i, 1) || !knows(&i, 50) {
		t.Error("tidied the wrong ones")
	}

	// If all are, the newest one still isn't forgotten.
	i = incidents{}
	const all = maxRecent + maxHeld
	for n := range all + 5 {
		i.add(audit.Record{ID: id(n)}, func(string) bool { return true })
		if n%500 == 0 && !knows(&i, n) {
			t.Fatalf("forgot %d at once", n)
		}
	}
	if len(i.recent) != maxRecent || len(i.held) != maxHeld || knows(&i, 4) || !knows(&i, 5) || !knows(&i, all+4) {
		t.Errorf("%d recent, %d held", len(i.recent), len(i.held))
	}
}

// What exited by itself isn't kept.
func TestTidy(t *testing.T) {
	r, _ := caught(t, thief(5), nil)
	r.tidy()
	if len(r.responder.Frozen()) != 1 {
		t.Error("forgot a frozen process")
	}
	r.os.mu.Lock()
	delete(r.os.procs, 5)
	r.os.mu.Unlock()
	within(t, "the daemon to forget it", func() bool { return len(r.responder.Frozen()) == 0 })
}

// The process that touched the decoy was frozen before, as the parent of
// another one. Only it belongs to the second incident.
func TestAParentThatIsCaughtToo(t *testing.T) {
	r, _ := caught(t, thief(5), nil)
	child, parent := thief(7), thief(8)
	r.os.add(child, parent)
	inc := detect.Incident{ID: "aaaaaaaaaaaaaaaa", Process: child, Ancestry: []detect.Ancestor{{PID: 8}}}
	freeze := func(event.Process) policy.Decision { return policy.Decision{Action: policy.ActionFreeze} }
	r.responder.Respond(inc, config.FreezeUntrustedAncestors, freeze)
	if !r.os.frozen(7) || !r.os.frozen(8) {
		t.Fatal("not frozen")
	}
	r.incidents.add(audit.NewDetection(inc, policy.Decision{}), r.responder.Holds)
	r.incidents.add(audit.NewDetection(detect.Incident{ID: "bbbbbbbbbbbbbbbb", Process: parent}, policy.Decision{}), r.responder.Holds)
	if a, err := r.ask(MethodResume, "bbbbbbbb"); err != nil || !slices.Equal(statuses(a), []string{"8 done"}) {
		t.Errorf("%+v, %v", a, err)
	}
	if !r.os.frozen(7) {
		t.Error("the child was touched")
	}

	// The child's own second incident does lead to its parent.
	r.incidents.add(audit.NewDetection(detect.Incident{ID: "cccccccccccccccc", Process: child}, policy.Decision{}), r.responder.Holds)
	r.responder.Respond(inc, config.FreezeUntrustedAncestors, freeze)
	a, err := r.ask(MethodResume, "cccccccc")
	if got := statuses(a); err != nil || len(got) != 2 || r.os.frozen(7) || r.os.frozen(8) {
		t.Errorf("%v, %v", got, err)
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
