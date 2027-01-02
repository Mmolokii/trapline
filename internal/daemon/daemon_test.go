package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mmolokii/trapline/internal/audit"
	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/policy"
	"github.com/Mmolokii/trapline/internal/respond"
	"github.com/Mmolokii/trapline/internal/source"
	"github.com/Mmolokii/trapline/internal/source/replay"
	"github.com/Mmolokii/trapline/internal/source/sourcetest"
)

// fakeOS is a process table. Processes it hasn't seen don't exist.
type fakeOS struct {
	mu    sync.Mutex
	procs map[int]*respond.Live
	panic int // looking this PID up panics

	unkillable bool
}

func (f *fakeOS) add(ps ...event.Process) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, p := range ps {
		f.procs[p.PID] = &respond.Live{Process: p}
	}
}

func (f *fakeOS) Inspect(pid int) (respond.Live, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p := f.procs[pid]; p != nil {
		return *p, nil
	}
	return respond.Live{}, detect.ErrNoProcess
}

func (f *fakeOS) set(pid int, suspended bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.procs[pid] == nil {
		return detect.ErrNoProcess
	}
	f.procs[pid].Suspended = suspended
	return nil
}

func (f *fakeOS) Suspend(pid int) error   { return f.set(pid, true) }
func (f *fakeOS) Unsuspend(pid int) error { return f.set(pid, false) }

func (f *fakeOS) Signal(pid int, _ uint32, s respond.Signal) error {
	if s != respond.SignalKill {
		return errors.New("not expected")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.unkillable {
		return errors.New("not permitted")
	}
	delete(f.procs, pid)
	return nil
}

func (f *fakeOS) frozen(pid int) bool {
	l, err := f.Inspect(pid)
	return err == nil && l.Suspended
}

func (f *fakeOS) Lookup(pid int) (detect.ProcInfo, error) {
	if pid == f.panic {
		panic("looking up " + fmt.Sprint(pid))
	}
	return detect.ProcInfo{}, detect.ErrNoProcess
}

type fakeBaits struct {
	mu    sync.Mutex
	baits []detect.Bait
	fresh bool
	err   error
}

func (f *fakeBaits) set(err error, baits ...detect.Bait) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.baits, f.fresh, f.err = baits, true, err
}

func (f *fakeBaits) Load() ([]detect.Bait, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, false, f.err
	}
	fresh := f.fresh
	f.fresh = false
	return f.baits, fresh, nil
}

type fakeLog struct {
	mu       sync.Mutex
	records  []audit.Record
	err      error
	onAppend func(audit.Record)
}

func (f *fakeLog) Append(r audit.Record) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.onAppend != nil {
		f.onAppend(r)
	}
	if f.err == nil {
		f.records = append(f.records, r)
	}
	return f.err
}

func (f *fakeLog) setErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *fakeLog) all() []audit.Record {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.records)
}

type fakeNotifier struct {
	mu      sync.Mutex
	sent    [][]audit.Record
	failing map[string]string
}

func (f *fakeNotifier) Send(d audit.Record, actions []audit.Record) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, append([]audit.Record{d}, actions...))
}

func (f *fakeNotifier) Failing() map[string]string { return f.failing }

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// notarizer answers once it's told to, or when its context ends.
type notarizer struct{ answer chan policy.Notarization }

func (n notarizer) CheckNotarization(ctx context.Context, _ event.Process) (policy.Notarization, error) {
	select {
	case a := <-n.answer:
		return a, nil
	case <-ctx.Done():
		return policy.NotarizationUnknown, ctx.Err()
	}
}

type rig struct {
	*Daemon
	os     *fakeOS
	baits  *fakeBaits
	audit  *fakeLog
	log    *syncBuffer
	src    *sourcetest.Fake
	handle func(event.Event) bool
	stop   func() error
}

const seed = "/Users/user/wallets/seed.seco"

func baitAt(path string) detect.Bait {
	return detect.Bait{Path: path, Category: "wallet", Decoy: "exodus", Severity: "freeze"}
}

// start runs a daemon that watches seed, on fakes.
func start(t *testing.T, change func(*Options)) *rig {
	t.Helper()
	r := &rig{os: &fakeOS{procs: map[int]*respond.Live{}}, baits: &fakeBaits{}, audit: &fakeLog{}, log: &syncBuffer{}}
	r.baits.set(nil, baitAt(seed))
	ctx, cancel := context.WithCancel(t.Context())
	started := make(chan struct{})
	cfg := config.Default()
	cfg.Mode = config.ModeEnforcing
	o := Options{
		Version: "test", Config: cfg, Allow: policy.DefaultAllowlist(),
		Source: func(ctx context.Context, _ func([]byte) bool, handle func(event.Event) bool) (source.Source, error) {
			r.src, r.handle = sourcetest.New(ctx, 256), handle
			close(started)
			return r.src, nil
		},
		Baits: r.baits, Lookup: r.os, Platform: r.os, Self: policy.NewSelf(policy.Identity{}), Audit: r.audit,
		Log: slog.New(slog.NewTextHandler(r.log, nil)),
	}
	if change != nil {
		change(&o)
	}
	r.Daemon = New(o)
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	<-started
	r.stop = sync.OnceValue(func() error { cancel(); return <-done })
	t.Cleanup(func() { _ = r.stop() })
	return r
}

func (r *rig) emit(e event.Event) {
	if r.handle(e) {
		r.src.Emit(e)
	}
}

func thief(pid int) event.Process {
	return event.Process{
		PID: pid, PIDVersion: uint32(pid) + 1, Executable: "/tmp/x", SigningID: "a.out", SignatureValid: true,
		CDHash: "abcdef0123456789abcdef0123456789abcdef01",
	}
}

func opens(p event.Process, path string) event.Event {
	return event.Event{Time: time.Now(), Op: event.OpOpen, File: event.File{Path: path}, Process: p}
}

func within(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("not within 5 s: " + what)
		}
	}
}

func (r *rig) problems() []ProblemCode {
	out := []ProblemCode{}
	for _, p := range r.Status().Problems {
		out = append(out, p.Code)
	}
	return out
}

// TestRecordedAttacks plays attacks recorded on a real Mac through every
// stage, with a real audit log.
func TestRecordedAttacks(t *testing.T) {
	const dir = "../../testdata/scenarios/27.2.1"
	var sc struct {
		CDHash string        `json:"trapline_cdhash"`
		Baits  []detect.Bait `json:"baits"`
		Cases  []struct {
			Case, Decoy string
			Start, End  time.Time
		} `json:"cases"`
	}
	b, err := os.ReadFile(filepath.Join(dir, "scenario.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &sc); err != nil {
		t.Fatal(err)
	}
	self := policy.NewSelf(policy.Identity{CDHash: sc.CDHash})
	files := audit.Files{Path: filepath.Join(t.TempDir(), "log", "audit.jsonl"), MaxSize: 10 << 20, Keep: 1, Owner: os.Getuid()}
	records, err := files.Open(slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	r := start(t, func(o *Options) {
		o.Self, o.Audit = self, records
		o.Config.FreezeScope = config.FreezeProcess
		r0 := o.Platform.(*fakeOS)
		o.Baits = &fakeBaits{baits: sc.Baits, fresh: true}
		fake := o.Source
		o.Source = func(ctx context.Context, keep func([]byte) bool, handle func(event.Event) bool) (source.Source, error) {
			if _, err := fake(ctx, keep, handle); err != nil {
				return nil, err
			}
			return replay.Open(ctx, filepath.Join(dir, "events.jsonl"), replay.Options{Keep: keep, Handle: func(e event.Event) bool {
				// Recorded before builds were hardened.
				e.Process.Hardened = e.Process.Hardened || strings.EqualFold(e.Process.CDHash, sc.CDHash)
				// It is still running when the daemon looks. Add it once: the replay
				// runs ahead, and adding it again would undo a freeze.
				if _, err := r0.Inspect(e.Process.PID); err != nil {
					r0.add(e.Process)
				}
				return handle(e)
			}})
		}
	})
	within(t, "the end of the recording", func() bool { return r.Status().Source.State == source.StateStopped })
	if err := r.stop(); err != nil {
		t.Fatal(err)
	}
	if err := records.Close(); err != nil {
		t.Fatal(err)
	}

	verdicts := map[string]policy.Action{}
	frozen := map[string]bool{}
	seen := map[string]bool{}
	copies := 0
	skipped, err := files.Read(func(rec audit.Record, _ []byte) error {
		switch rec.Kind {
		case audit.KindDetection:
			verdicts[rec.ID] = rec.Decision.Action
			if self.Is(rec.Process) {
				t.Errorf("Trapline's own touch is an incident: %+v", rec)
			}
			if rec.Detection.Kind == "read" && rec.Detection.Origin != "" {
				copies++
			}
			for _, c := range sc.Cases {
				if rec.Decision.Action != policy.ActionObserve && rec.Decoy == c.Decoy && !rec.Time.Before(c.Start) && !rec.Time.After(c.End) {
					seen[c.Case] = true
				}
			}
		case audit.KindAction:
			frozen[rec.ID] = true
			if verdicts[rec.ID] != policy.ActionFreeze || rec.Action.Type != "freeze" || !r.os.frozen(rec.Process.PID) {
				t.Errorf("unexpected action %+v for a verdict of %q", rec.Action, verdicts[rec.ID])
			}
		}
		return nil
	})
	if err != nil || skipped != 0 {
		t.Fatalf("reading the log: %v, %d skipped", err, skipped)
	}
	for id, v := range verdicts {
		if (v == policy.ActionFreeze) != frozen[id] {
			t.Errorf("incident %s: verdict %s, frozen %v", id, v, frozen[id])
		}
	}
	for _, c := range sc.Cases {
		if c.Decoy != "" && !seen[c.Case] {
			t.Errorf("no alert for %q", c.Case)
		}
	}
	if copies == 0 {
		t.Error("no open of a copy was noticed: the copy's name came too late for the prefilter")
	}
	if n := r.Status().Incidents; int(n) != len(verdicts) || n == 0 {
		t.Errorf("%d incidents counted, %d recorded", n, len(verdicts))
	}
}

func TestFreezesThenRecords(t *testing.T) {
	r := start(t, nil)
	p := thief(100)
	r.os.add(p)
	r.audit.onAppend = func(audit.Record) {
		if !r.os.frozen(p.PID) {
			t.Error("recorded before it was frozen")
		}
	}
	e := opens(p, seed)
	e.Received = e.Time.Add(70 * time.Millisecond)
	r.emit(e)
	r.emit(opens(p, seed)) // the same burst
	r.emit(opens(p, "/Users/user/other"))
	within(t, "both records", func() bool { return len(r.audit.all()) == 2 })
	if err := r.stop(); err != nil {
		t.Fatal(err)
	}
	recs := r.audit.all()
	if len(recs) != 2 || recs[0].Kind != audit.KindDetection || recs[1].Kind != audit.KindAction ||
		recs[0].ID != recs[1].ID || recs[1].Action.Status != respond.StatusDone {
		t.Fatalf("records: %+v", recs)
	}
	if a := recs[1].Action; a.DeliveryMS != 70 || a.ActMS < 0 {
		t.Errorf("action: %+v", a)
	}
	if s := r.log.String(); strings.Contains(s, "/Users/") || !strings.Contains(s, recs[0].ID) {
		t.Errorf("the daemon's log: %s", s)
	}
}

func TestOwnAndAllowedTouches(t *testing.T) {
	own := thief(11)
	own.CDHash, own.Hardened = "1111111111111111111111111111111111111111", true
	allowed := thief(12)
	allowed.TeamID = "ABCDE12345"
	list, err := policy.NewAllowlist([]policy.Rule{{Name: "backup", SigningID: "a.out", TeamID: "ABCDE12345", Why: "test"}})
	if err != nil {
		t.Fatal(err)
	}
	r := start(t, func(o *Options) { o.Self, o.Allow = policy.NewSelf(policy.Identity{CDHash: own.CDHash}), list })
	r.os.add(own, allowed)
	r.emit(opens(own, seed))
	r.emit(opens(allowed, seed))
	within(t, "a record", func() bool { return len(r.audit.all()) > 0 })
	_ = r.stop()
	recs := r.audit.all()
	if len(recs) != 1 || recs[0].Process.PID != 12 || recs[0].Decision.Action != policy.ActionObserve || r.os.frozen(11) || r.os.frozen(12) {
		t.Errorf("records: %+v", recs)
	}
	if !r.Status().LastDetection.IsZero() {
		t.Error("an allowed touch counts as a detection")
	}
}

// TestAlerts: what isn't allowed goes to the notifier with what was done
// about it, and a sink that fails is a problem, but not one of protection.
func TestAlerts(t *testing.T) {
	allowed := thief(12)
	allowed.TeamID = "ABCDE12345"
	list, err := policy.NewAllowlist([]policy.Rule{{Name: "backup", SigningID: "a.out", TeamID: "ABCDE12345", Why: "test"}})
	if err != nil {
		t.Fatal(err)
	}
	n := &fakeNotifier{failing: map[string]string{"ntfy": "no", "discord": "neither"}}
	r := start(t, func(o *Options) { o.Allow, o.Notify = list, n })
	r.os.add(allowed, thief(13))
	r.audit.setErr(errors.New("disk full")) // an alert matters all the more then
	r.emit(opens(allowed, seed))
	r.emit(opens(thief(13), seed))
	within(t, "both incidents", func() bool { return r.Status().Incidents == 2 })
	st := r.Status()
	_ = r.stop()
	if len(n.sent) != 1 || len(n.sent[0]) != 2 || n.sent[0][0].Process.PID != 13 || n.sent[0][1].Action.Status != respond.StatusDone {
		t.Errorf("sent: %+v", n.sent)
	}
	var details []string
	for _, p := range st.Problems {
		if p.Code == ProblemSink {
			details = append(details, p.Detail)
		}
	}
	if !st.Protected || !slices.Equal(details, []string{"alerts can't be sent to discord: neither", "alerts can't be sent to ntfy: no"}) {
		t.Errorf("status: %+v", st)
	}
}

// One program that Apple is asked about must not hold up the others.
func TestASlowCheckDelaysNobodyElse(t *testing.T) {
	n := notarizer{make(chan policy.Notarization)}
	r := start(t, func(o *Options) { o.Config.Mode, o.Notarization = config.ModeLearning, n })
	slow, quick := thief(11), thief(12)
	slow.TeamID, slow.SigningID, slow.CDHash = "ABCDE12345", "com.example.app", "2222222222222222222222222222222222222222"
	r.os.add(slow, quick)
	r.emit(opens(slow, seed))
	r.emit(opens(quick, seed))
	within(t, "the second one is frozen", func() bool { return r.os.frozen(12) })
	if r.os.frozen(11) {
		t.Fatal("frozen without an answer")
	}
	n.answer <- policy.NotNotarized
	within(t, "the first one is frozen", func() bool { return r.os.frozen(11) })
}

func TestTampering(t *testing.T) {
	r := start(t, func(o *Options) { o.Config.FreezeScope = config.FreezeProcess })
	victim, waker := thief(10), thief(20)
	r.os.add(victim, waker)
	r.emit(opens(victim, seed))
	within(t, "the thief is frozen", func() bool { return len(r.audit.all()) == 2 })
	_ = r.os.Unsuspend(10)
	r.emit(event.Event{Time: time.Now(), Op: event.OpSignal, Signal: 19, Process: waker, Target: &victim})
	within(t, "its record", func() bool { return len(r.audit.all()) == 5 })
	recs := r.audit.all()[2:]
	if !r.os.frozen(10) || !r.os.frozen(20) {
		t.Error("not both frozen")
	}
	if recs[0].Detection == nil || recs[0].Category != respond.CategoryTamper || recs[0].Detection.Related != r.audit.all()[0].ID ||
		recs[1].Process.PID != 10 || recs[2].Process.PID != 20 {
		t.Errorf("records: %+v", recs)
	}
}

func TestAPanicCostsOneEvent(t *testing.T) {
	r := start(t, nil)
	r.os.panic = 66
	bad, good := thief(66), thief(67)
	r.os.add(bad, good)
	r.emit(opens(bad, seed))
	within(t, "the panic is counted", func() bool { return r.Status().Panics == 1 })
	r.emit(opens(good, seed))
	within(t, "the next one is frozen", func() bool { return r.os.frozen(67) })
	r.guard("match", func() { panic("again") })
	if got := r.problems(); !slices.Equal(got, []ProblemCode{ProblemPanic}) || r.Status().Panics != 2 {
		t.Errorf("problems: %v", got)
	}
	if s := r.log.String(); !strings.Contains(s, "looking up 66") || !strings.Contains(s, "stage=respond") || !strings.Contains(s, "daemon_test.go") {
		t.Errorf("log: %s", s)
	}
}

// With every worker busy and the queue full, matching waits. Nothing that
// touched a bait is lost.
func TestAFullQueueLosesNothing(t *testing.T) {
	n := notarizer{make(chan policy.Notarization)}
	r := start(t, func(o *Options) { o.Config.Mode, o.Notarization = config.ModeLearning, n })
	const total = queueSize + workers + 50
	emitted := make(chan struct{})
	go func() {
		defer close(emitted)
		for i := range total {
			p := thief(1000 + i)
			p.TeamID, p.SigningID = "ABCDE12345", "com.example.app"
			r.emit(opens(p, seed))
		}
	}()
	within(t, "the backlog shows", func() bool { return slices.Contains(r.problems(), ProblemBacklog) })
	close(n.answer) // every check now fails to say anything
	<-emitted
	within(t, "all are recorded", func() bool { return r.Status().Incidents == total })
	if c := strings.Count(r.log.String(), "matching waits"); c != 1 {
		t.Errorf("%d warnings", c)
	}
}

// A folder is moved twice, and the decoy in it is read (#178).
func TestAMovedFolderStaysWatched(t *testing.T) {
	r := start(t, nil)
	keeps := func(name string) bool {
		return r.prefilter.Keep([]byte(`{"event_type":25,"path":"\/x\/` + name + `"}`))
	}
	within(t, "the baits", func() bool { return keeps("wallets") })
	p := thief(5)
	r.os.add(p)
	for i, e := range []event.Event{
		{Op: event.OpRename, File: event.File{Path: "/Users/user/wallets"}, DestPath: "/private/tmp/stage/one"},
		{Op: event.OpRename, File: event.File{Path: "/private/tmp/stage/one"}, DestPath: "/private/tmp/stage/two"},
		{Op: event.OpOpen, File: event.File{Path: "/private/tmp/stage/two/seed.seco"}},
	} {
		if !keeps(filepath.Base(e.File.Path)) {
			t.Errorf("the prefilter drops event %d", i)
		}
		p.PIDVersion++ // a new process each time
		e.Time, e.Process = time.Now(), p
		r.emit(e)
		within(t, "the incident", func() bool { return r.Status().Incidents == uint64(i)+1 })
	}
}

func TestBaitsAreReloaded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := start(t, nil)
		synctest.Wait()
		p := thief(5)
		r.os.add(p)
		touch := func(path string) int {
			before := len(r.audit.all())
			p.PIDVersion++ // a new process each time
			r.emit(opens(p, path))
			synctest.Wait()
			return len(r.audit.all()) - before
		}
		const other = "/Users/user/.aws/credentials.bak"
		if touch(other) != 0 || touch(seed) == 0 {
			t.Fatal("before")
		}
		r.baits.set(nil, baitAt(other), baitAt("/Users/user/x"))
		time.Sleep(reloadEvery)
		synctest.Wait()
		if touch(other) == 0 || touch(seed) != 0 || r.Status().Baits != 2 {
			t.Error("the new baits aren't the ones watched")
		}
		if !r.prefilter.Keep([]byte(`{"event_type":10,"path":"\/Users\/user\/.aws\/credentials.bak"}`)) {
			t.Error("the prefilter doesn't know the new bait")
		}

		r.baits.set(errors.New("/Users/user/secret: bad"))
		time.Sleep(3 * reloadEvery)
		synctest.Wait()
		if touch(other) == 0 || !slices.Equal(r.problems(), []ProblemCode{ProblemManifest}) {
			t.Errorf("a bad manifest stopped the watch, or isn't shown: %v", r.problems())
		}
		if c := strings.Count(r.log.String(), "couldn't load the baits"); c != 1 {
			t.Errorf("logged %d times", c)
		}
		if b, _ := json.Marshal(r.Status()); bytes.Contains(b, []byte("/Users/")) {
			t.Errorf("the status holds a path: %s", b)
		}

		r.baits.set(nil)
		time.Sleep(reloadEvery)
		synctest.Wait()
		if s := r.Status(); s.Protected || !slices.Equal(r.problems(), []ProblemCode{ProblemNoBaits}) {
			t.Errorf("without baits: %+v", s)
		}
		_ = r.stop()
	})
}

func TestStatus(t *testing.T) {
	r := start(t, nil)
	within(t, "it has started", func() bool { return r.Status().Protected })
	if s := r.Status(); len(s.Problems) != 0 || s.Baits != 1 || s.Mode != config.ModeEnforcing || s.Version != "test" || s.Started.IsZero() {
		t.Errorf("healthy: %+v", s)
	}
	for _, tc := range []struct {
		state     source.State
		protected bool
	}{{source.StateStarting, false}, {source.StateDegraded, true}, {source.StateFailed, false}} {
		r.src.SetHealth(tc.state, source.ReasonExited, "")
		if s := r.Status(); s.Protected != tc.protected || !slices.Equal(r.problems(), []ProblemCode{ProblemSource}) {
			t.Errorf("%s: %+v", tc.state, s)
		}
	}
	r.src.SetHealth(source.StateHealthy, "", "")

	r.audit.setErr(errors.New("disk full"))
	r.emit(opens(thief(1), seed))
	within(t, "the audit problem", func() bool { return slices.Equal(r.problems(), []ProblemCode{ProblemAudit}) })
	r.audit.setErr(nil)
	late := opens(thief(2), seed)
	r.emit(late)
	within(t, "it is over", func() bool { return len(r.problems()) == 0 && r.Status().Incidents == 2 })
	early := opens(thief(3), seed)
	early.Time = late.Time.Add(-time.Second)
	r.emit(early)
	within(t, "the third", func() bool { return r.Status().Incidents == 3 })
	if got := r.Status().LastDetection; !got.Equal(late.Time) {
		t.Errorf("last detection %v, want %v", got, late.Time)
	}
}

// Before the source has started, nothing is watched.
func TestNotProtectedBeforeTheStart(t *testing.T) {
	d := New(Options{Log: slog.New(slog.DiscardHandler), Config: config.Default()})
	d.st.baits = 1
	if s := d.Status(); s.Protected || s.Source.State != source.StateStarting {
		t.Errorf("%+v", s)
	}
}

// Incidents found before the shutdown are dealt with, but a check that hangs
// can't hold it up for long.
func TestShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := start(t, func(o *Options) {
			o.Config.Mode = config.ModeLearning
			o.Notarization = notarizer{make(chan policy.Notarization)}
		})
		const n = 100 // at 8 at a time and seconds each, far more than fits
		for i := range n {
			p := thief(1000 + i)
			p.TeamID, p.SigningID = "ABCDE12345", "com.example.app"
			r.os.add(p)
			r.emit(opens(p, seed))
		}
		begin := time.Now()
		if err := r.stop(); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(begin); took > drainFor+time.Second {
			t.Errorf("took %v", took)
		}
		if got := r.Status().Incidents; got != n {
			t.Errorf("%d of %d incidents dealt with", got, n)
		}
	})
}

func TestTheSourceDoesNotStart(t *testing.T) {
	d := New(Options{
		Log: slog.New(slog.DiscardHandler), Baits: &fakeBaits{},
		Source: func(context.Context, func([]byte) bool, func(event.Event) bool) (source.Source, error) {
			return nil, errors.New("no eslogger")
		},
	})
	if err := d.Run(t.Context()); err == nil || !strings.Contains(err.Error(), "no eslogger") {
		t.Errorf("Run() = %v", err)
	}
}

func TestTooManyCopiesAreLoggedOncePerIncident(t *testing.T) {
	r := start(t, nil)
	p := thief(7)
	r.os.add(p)
	for i := range detect.MaxDerivatives + 20 {
		e := opens(p, seed)
		e.Op, e.DestPath = event.OpClone, fmt.Sprintf("/tmp/copy%d", i)
		if i >= detect.MaxDerivatives {
			e.Process.PID = 8 // another process, past the limit
		}
		r.emit(e)
	}
	within(t, "both incidents", func() bool { return r.Status().Incidents == 2 })
	if c := strings.Count(r.log.String(), "too many copies"); c != 1 {
		t.Errorf("logged %d times", c)
	}
}

// A check that is under way when the shutdown starts still gets its answer.
func TestShutdownWaitsForAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := notarizer{make(chan policy.Notarization)}
		r := start(t, func(o *Options) { o.Config.Mode, o.Notarization = config.ModeLearning, n })
		p := thief(9)
		p.TeamID, p.SigningID = "ABCDE12345", "com.example.app"
		r.os.add(p)
		r.emit(opens(p, seed))
		synctest.Wait()
		go func() {
			time.Sleep(time.Second)
			n.answer <- policy.NotNotarized
		}()
		if err := r.stop(); err != nil {
			t.Fatal(err)
		}
		if !r.os.frozen(9) {
			t.Error("the answer came in time, but it isn't frozen")
		}
	})
}

// A daemon that restarts still notices when someone wakes what it froze.
func TestRemembersFrozenProcesses(t *testing.T) {
	victim, woken, gone, waker := thief(10), thief(11), thief(12), thief(20)
	platform := &fakeOS{procs: map[int]*respond.Live{}}
	platform.add(victim, woken, waker)
	_ = platform.Suspend(10)
	var before []audit.Record
	for _, p := range []event.Process{victim, woken, gone} {
		o := respond.Outcome{Action: "freeze", Status: respond.StatusDone, Method: respond.MethodSuspend, Process: p, At: time.Now().Add(-time.Hour)}
		before = append(before, audit.NewAction(detect.Incident{ID: fmt.Sprint("incident", p.PID)}, o))
	}
	r := start(t, func(o *Options) {
		o.Platform, o.Frozen, o.Config.FreezeScope = platform, before, config.FreezeProcess
	})
	r.emit(event.Event{Time: time.Now(), Op: event.OpSignal, Signal: 19, Process: waker, Target: &victim})
	within(t, "the incident", func() bool { return r.Status().Incidents == 1 })
	_ = r.stop()
	if recs := r.audit.all(); len(recs) == 0 || recs[0].Detection.Related != "incident10" || !platform.frozen(20) {
		t.Errorf("records: %+v", recs)
	}
	log := r.log.String()
	if !strings.Contains(log, "was woken while") || strings.Count(log, "still frozen since") != 1 || strings.Contains(log, "incident12") {
		t.Errorf("log: %s", log)
	}
}

func TestWhyNot(t *testing.T) {
	status := func(protected bool, s source.State, r source.Reason) Status {
		return Status{Protected: protected, Source: source.Health{State: s, Reason: r}}
	}
	for want, st := range map[string]Status{
		"":                            status(true, source.StateDegraded, source.ReasonDropped),
		"no decoys are planted":       status(false, source.StateHealthy, ""),
		"the daemon is starting":      status(false, source.StateStarting, ""),
		"Full Disk Access is missing": status(false, source.StateFailed, source.ReasonFDAMissing),
		"no file events arrive (failed not-root)": status(false, source.StateFailed, source.ReasonNotRoot),
	} {
		if got := st.WhyNot(); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}
