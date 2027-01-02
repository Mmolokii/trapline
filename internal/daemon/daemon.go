// Package daemon connects Trapline's stages and runs them as one long-lived
// process (DESIGN.md §2):
//
//	source → match → [queue] → enrich, decide, freeze, record
//
// Each event is matched before the next line is read, so when a bait is
// copied, an open of the copy right afterwards isn't discarded. Matching does
// nothing slow. Several workers do the rest, because deciding can mean asking Apple about a program, and one
// offender's answer must not delay another's freeze. A worker freezes first
// and writes the log afterwards.
//
// Nothing that touched a bait is ever dropped here. Lines about other files
// are discarded before the queue; if the queue is full all the same, matching
// waits, and macOS starts to lose events, which the source notices and
// counts.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"runtime/debug"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Mmolokii/trapline/internal/audit"
	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/ipc"
	"github.com/Mmolokii/trapline/internal/policy"
	"github.com/Mmolokii/trapline/internal/respond"
	"github.com/Mmolokii/trapline/internal/source"
	"github.com/Mmolokii/trapline/internal/source/eslogger"
)

const (
	// dedupeWindow is how long one process touching one bait again is the
	// same incident.
	dedupeWindow = 30 * time.Second
	queueSize    = 1024
	workers      = 8
	// reloadEvery is how often the manifest is checked for changes, so how
	// long a new bait can go unwatched.
	reloadEvery = 2 * time.Second
	// drainFor is how long the incidents still queued at shutdown may wait
	// for Apple's answers. launchd kills a daemon that takes too long.
	drainFor = 5 * time.Second
	// backlogShownFor is how long a full queue stays a problem in Status.
	backlogShownFor = time.Minute
)

// Baits is where the watched files come from.
type Baits interface {
	// Load returns the baits, or changed false if they are the same as at
	// the last successful Load.
	Load() (baits []detect.Bait, changed bool, err error)
}

// Recorder keeps the audit log.
type Recorder interface {
	Append(r audit.Record) error
}

// Notifier passes alerts on to services outside this Mac.
type Notifier interface {
	// Send must not block.
	Send(detection audit.Record, actions []audit.Record)
	// Failing returns what is wrong with each service that can't be
	// reached, by its name.
	Failing() map[string]string
}

// Options are what the daemon runs on. Every field is needed, except
// Build, GrantFile, Copies, PathOf, Notarization, Notify, Frozen and Listener.
type Options struct {
	Version string
	// Build is the daemon's own code hash, and GrantFile is where it notes
	// that this build could see events. Both can be empty.
	Build     string
	GrantFile string
	Config    config.Config
	Allow     policy.Allowlist
	// Source starts the event source, with these as its Keep and Handle (see
	// eslogger.Config).
	Source func(ctx context.Context, keep func(line []byte) bool, handle func(event.Event) bool) (source.Source, error)
	Baits  Baits
	// Copies keeps the copies of baits across restarts, and PathOf finds one
	// that was moved meanwhile (bait.Copy.Find).
	Copies       CopyStore
	PathOf       func(folder string, inode uint64) (string, error)
	Lookup       detect.ProcessLookup
	Platform     respond.Platform
	Self         *policy.Self
	Notarization policy.NotarizationChecker
	Audit        Recorder
	Notify       Notifier
	// Frozen are the freezes from before a restart (audit.Files.Frozen).
	Frozen []audit.Record
	// Listener is where clients connect, and Access says what each may do.
	Listener net.Listener
	Access   func(uid int) (ipc.Access, error)
	// Program says which program is on the other end of a connection.
	// Without it nobody gets alerts.
	Program func(c net.Conn) (event.Process, error)
	Log     *slog.Logger
}

// Daemon runs the pipeline.
type Daemon struct {
	o         Options
	log       *slog.Logger
	enricher  detect.Enricher
	responder *respond.Responder
	dedupe    *detect.Deduper
	jobs      chan job

	// watchMu keeps the matcher and the prefilter in step.
	watchMu   sync.Mutex
	matcher   *detect.Matcher
	prefilter *eslogger.Prefilter
	// swapped wakes the copyKeeper when a bait may have been swapped.
	swapped     chan struct{}
	baitsLoaded atomic.Bool // once, at least

	alerts    *alerts
	incidents incidents

	mu sync.Mutex
	st state
}

// job is one incident to respond to. For an attempt to wake a frozen
// process, refrozen is what came of freezing it again.
type job struct {
	hit      detect.Hit
	refrozen *respond.Outcome
}

// New returns a daemon that is ready to Run once.
func New(o Options) *Daemon {
	return &Daemon{
		o:         o,
		log:       o.Log.With("component", "daemon"),
		enricher:  detect.Enricher{Lookup: o.Lookup},
		responder: respond.New(o.Platform, o.Self, o.Log.With("component", "respond")),
		dedupe:    detect.NewDeduper(dedupeWindow),
		jobs:      make(chan job, queueSize),
		alerts:    newAlerts(),
		matcher:   detect.New(nil),
		prefilter: eslogger.NewPrefilter(true),
		swapped:   make(chan struct{}, 1),
		st:        state{started: time.Now()},
	}
}

// Run watches until ctx ends or the source does. It returns once every
// incident found has been dealt with and recorded.
func (d *Daemon) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	d.loadGrant()
	d.reload()
	stopCopies := d.startCopies()
	defer stopCopies()
	d.restore()
	src, err := d.o.Source(ctx, d.prefilter.Keep, d.match)
	if err != nil {
		if d.o.Listener != nil {
			_ = d.o.Listener.Close()
		}
		return fmt.Errorf("start the event source: %w", err)
	}
	d.setSource(src)
	d.log.Info("started", "version", d.o.Version, "mode", d.o.Config.Mode, "baits", d.Status().Baits)

	var beside sync.WaitGroup // what runs next to the pipeline
	beside.Go(func() { d.reloadLoop(ctx) })
	if d.o.Listener != nil {
		beside.Go(func() { d.serve(ctx) })
	}

	// Work that is under way at shutdown gets a moment to finish.
	work, stopWork := context.WithCancel(context.WithoutCancel(ctx))
	defer stopWork()
	defer context.AfterFunc(ctx, func() { time.AfterFunc(drainFor, stopWork) })()
	var pool sync.WaitGroup
	for range workers {
		pool.Go(func() {
			for j := range d.jobs {
				d.guard("respond", func() { d.handle(work, j) })
			}
		})
	}

	for e := range src.Events() {
		d.guard("tamper", func() { d.checkTampering(e) })
	}
	close(d.jobs)
	pool.Wait()
	cancel()
	beside.Wait()
	err = src.Close()
	d.log.Info("stopped", "incidents", d.Status().Incidents)
	return err
}

// guard runs one event's work. A panic costs that event, not the daemon.
func (d *Daemon) guard(stage string, f func()) {
	defer func() {
		if p := recover(); p != nil {
			d.count(func(s *state) { s.panics++ })
			d.log.Error("recovered from a panic; this event was not dealt with", "stage", stage, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
		}
	}()
	f()
}

// checkTampering queues e if it is an attempt to wake a frozen process or to
// stop the agent, and the first of its burst. It can take a moment, so it doesn't run in match.
func (d *Daemon) checkTampering(e event.Event) {
	if h, o, ok := d.responder.Tampered(e); ok && d.dedupe.First(h) {
		d.enqueue(job{h, &o})
	}
	if h, ok := d.alerts.stopped(e); ok && !d.o.Self.Is(e.Process) && d.dedupe.First(h) {
		d.enqueue(job{hit: h})
	}
}

// match finds out whether e is about a bait, and queues it if it's the first
// of its burst. It returns true for events that checkTampering must see.
func (d *Daemon) match(e event.Event) (deliver bool) {
	if e.Op.TargetsProcess() {
		return true
	}
	d.guard("match", func() { d.matchFile(e) })
	return false
}

// touches returns what e did to baits. From then on, copies it made are
// watched too.
func (d *Daemon) touches(e event.Event) []detect.Hit {
	d.watchMu.Lock()
	defer d.watchMu.Unlock()
	hits := d.matcher.Match(e)
	for _, h := range hits {
		if len(h.Added) > 0 {
			d.prefilter.Add(slices.Concat(h.Added, h.Folders)...)
			if h.Kind == detect.KindReplace {
				select {
				case d.swapped <- struct{}{}:
				default:
				}
			}
		}
	}
	return hits
}

func (d *Daemon) matchFile(e event.Event) {
	hits := d.touches(e)
	if len(hits) == 0 || d.o.Self.Is(e.Process) {
		return
	}
	for _, h := range hits {
		if !d.dedupe.First(h) {
			continue
		}
		if h.Untracked {
			d.log.Warn("too many copies of baits: this one isn't watched", "decoy", h.Bait.Decoy)
		}
		d.enqueue(job{hit: h})
	}
}

func (d *Daemon) enqueue(j job) {
	select {
	case d.jobs <- j:
		return
	default:
	}
	first := false
	d.count(func(s *state) {
		first = time.Since(s.backlogAt) >= backlogShownFor
		s.backlogAt = time.Now()
	})
	if first {
		d.log.Warn("incidents arrive faster than they can be dealt with; matching waits", "queued", len(d.jobs))
	}
	d.jobs <- j
}

// handle deals with one incident.
func (d *Daemon) handle(ctx context.Context, j job) {
	inc := d.enricher.Enrich(j.hit)
	judge := func(p event.Process) policy.Decision {
		s := policy.Subject{Process: p, Severity: policy.Severity(inc.Severity)}
		return policy.DecideChecked(ctx, s, d.o.Config.Mode, d.o.Allow, d.o.Notarization, policy.NotarizationTimeout)
	}
	verdict := judge(inc.Process)
	outcomes := d.responder.Respond(inc, d.o.Config.FreezeScope, func(p event.Process) policy.Decision {
		if p.PID == inc.Process.PID && p.PIDVersion == inc.Process.PIDVersion {
			return verdict // asked once, so what is done is what is recorded
		}
		return judge(p)
	})
	if j.refrozen != nil {
		outcomes = append([]respond.Outcome{*j.refrozen}, outcomes...)
	}

	d.count(func(s *state) {
		s.incidents++
		if verdict.Action != policy.ActionObserve && !inc.Time.Before(s.lastDetection) {
			s.lastDetection = inc.Time
		}
	})
	// No paths: they hold the user's name. The audit log has them.
	d.log.Info("incident", "id", inc.ID, "decoy", inc.Decoy, "kind", inc.Kind, "pid", inc.Process.PID, "action", verdict.Action, "reason", verdict.Reason)
	detection := audit.NewDetection(inc, verdict)
	d.record(detection)
	actions := make([]audit.Record, len(outcomes))
	for i, o := range outcomes {
		actions[i] = audit.NewAction(inc, o)
		d.record(actions[i])
	}
	// Only now, so that a user's request is logged after what it undoes.
	d.incidents.add(detection, d.responder.Holds)
	if verdict.Action == policy.ActionObserve {
		return
	}
	d.alerts.add(detection, actions)
	if d.o.Notify != nil {
		d.o.Notify.Send(detection, actions)
	}
}

func (d *Daemon) record(r audit.Record) {
	err := d.o.Audit.Append(r)
	d.count(func(s *state) { s.auditErr = err })
	if err != nil {
		d.log.Error("couldn't write to the audit log", "id", r.ID, "kind", r.Kind, "err", err)
	}
}

// restore remembers the processes that an earlier daemon froze and that are
// still frozen.
func (d *Daemon) restore() {
	for _, r := range d.o.Frozen {
		err := d.responder.Restore(r.Process, r.Action.Method, r.ID, r.Time)
		switch {
		case err == nil:
			d.incidents.add(r, d.responder.Holds)
			d.log.Info("still frozen since before the restart", "pid", r.Process.PID, "id", r.ID)
		case errors.Is(err, respond.ErrRunning):
			d.log.Warn("a process that Trapline froze was woken while the daemon wasn't running", "pid", r.Process.PID, "id", r.ID)
		case !errors.Is(err, detect.ErrNoProcess):
			d.log.Error("couldn't tell whether a process is still frozen", "pid", r.Process.PID, "id", r.ID, "err", err)
		}
	}
}

func (d *Daemon) reloadLoop(ctx context.Context) {
	t := time.NewTicker(reloadEvery)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			d.guard("reload", d.reload)
			d.guard("grant", d.noteGrant)
			d.guard("tidy", d.tidy)
		case <-ctx.Done():
			return
		}
	}
}

// tidy forgets frozen processes that have exited, and what was kept for them.
func (d *Daemon) tidy() {
	d.responder.Tidy()
	d.incidents.tidy(d.responder.Frozen())
}

// reload watches the baits the manifest lists now. If it can't be read, the
// ones known so far stay watched.
func (d *Daemon) reload() {
	baits, changed, err := d.o.Baits.Load()
	var before error
	d.count(func(s *state) { before, s.baitsErr = s.baitsErr, err })
	if err != nil {
		if before == nil || before.Error() != err.Error() {
			d.log.Error("couldn't load the baits", "err", err)
		}
		return
	}
	if !changed {
		return
	}
	d.watch(baits)
	d.baitsLoaded.Store(true)
	d.count(func(s *state) { s.baits = len(baits) })
	d.log.Info("watching baits", "files", len(baits))
}

func (d *Daemon) watch(baits []detect.Bait) {
	d.watchMu.Lock()
	defer d.watchMu.Unlock()
	d.matcher.Replace(baits)
	d.prefilter.Set(d.matcher.Needles())
}
