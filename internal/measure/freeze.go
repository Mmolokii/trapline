//go:build unix

package measure

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync/atomic"
	"time"

	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/policy"
	"github.com/Mmolokii/trapline/internal/respond"
	"github.com/Mmolokii/trapline/internal/source"
	"github.com/Mmolokii/trapline/internal/source/eslogger"
)

// FreezeConfig says how to run Freeze.
type FreezeConfig struct {
	Trials int
	// Interval is the mean pause before each open (jittered ±50%).
	Interval time.Duration
	// Timeout is how long a trial may take, not counting the pause.
	Timeout time.Duration
	// Dir is where the probe's own temporary directory is made.
	Dir  string
	Rand *rand.Rand
	// Progress, if set, is called after every trial.
	Progress func(done int)
}

// FreezeResult is the open-to-frozen measurement (#29). Every trial is in
// exactly one of Frozen, Exited, Missed and Failed; the latencies cover the
// frozen ones.
type FreezeResult struct {
	Trials  int                    `json:"trials"`
	Frozen  int                    `json:"frozen"`
	Methods map[respond.Method]int `json:"methods"`
	Exited  int                    `json:"exited"` // gone before the freeze
	Missed  int                    `json:"missed"` // no event before the timeout
	// Late holds, for each missed trial whose event did come afterwards, how
	// long after the open that was. The other missed events were lost.
	Late     []time.Duration `json:"late_ns,omitempty"`
	Failed   int             `json:"failed"`
	Failures []string        `json:"failures,omitempty"` // why, for each failed trial
	// ReadFirst is how many frozen processes had already reported the
	// file's content when they were frozen.
	ReadFirst   int           `json:"read_first"`
	Interval    time.Duration `json:"interval_ns"`
	Timeout     time.Duration `json:"timeout_ns"`
	Seconds     float64       `json:"seconds"`
	LinesPerSec float64       `json:"lines_per_sec"` // eslogger's, system-wide
	Note        string        `json:"note,omitempty"`
	Percentiles
	// Latencies holds every frozen trial's, in the order of the trials.
	Latencies []time.Duration `json:"latencies_ns"`
}

// Freeze measures the time from the kernel's timestamp on an open to the
// process that made it being confirmed frozen. In each trial a new process
// opens a probe file, and the event goes through the prefilter, decoder,
// matcher, enricher, policy (enforcing mode) and responder. The process is
// then killed.
func Freeze(ctx context.Context, start Starter, p respond.Platform, procs detect.ProcessLookup, cfg FreezeConfig) (FreezeResult, error) {
	dir, err := os.MkdirTemp(cfg.Dir, "trapline-freeze-")
	if err != nil {
		return FreezeResult{}, err
	}
	defer os.RemoveAll(dir)
	probe, err := writeProbe(filepath.Join(dir, "freeze-probe.dat"))
	if err != nil {
		return FreezeResult{}, err
	}

	var lines atomic.Int64
	pf := eslogger.NewPrefilter(true, probe)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	src, err := start(ctx, eslogger.Config{Keep: func(line []byte) bool { lines.Add(1); return pf.Keep(line) }})
	if err != nil {
		return FreezeResult{}, err
	}
	defer src.Close()
	if err := awaitProtecting(ctx, src); err != nil {
		return FreezeResult{}, err
	}

	f := freezer{
		src: src, os: p, probe: probe, timeout: cfg.Timeout,
		matcher:  detect.New([]detect.Bait{{Path: probe, Severity: string(policy.SeverityFreeze)}}),
		enricher: detect.Enricher{Lookup: procs},
		allow:    policy.DefaultAllowlist(),
	}
	f.missed = map[procID]bool{}
	res := FreezeResult{Methods: map[respond.Method]int{}, Interval: cfg.Interval, Timeout: cfg.Timeout}
	t0, l0 := time.Now(), lines.Load()
	for i := 1; i <= cfg.Trials; i++ {
		t, err := f.trial(ctx, jitter(cfg.Interval, cfg.Rand))
		if err != nil {
			return res, fmt.Errorf("trial %d: %w", i, err)
		}
		res.Trials++
		switch t.end {
		case trialFrozen:
			res.Frozen++
			res.Methods[t.method]++
			res.Latencies = append(res.Latencies, t.latency)
			if t.read {
				res.ReadFirst++
			}
		case trialExited:
			res.Exited++
		case trialMissed:
			res.Missed++
		case trialFailed:
			res.Failed++
			res.Failures = append(res.Failures, fmt.Sprintf("trial %d: %s", i, t.why))
		}
		if cfg.Progress != nil {
			cfg.Progress(i)
		}
	}
	res.Seconds = time.Since(t0).Seconds()
	res.LinesPerSec = float64(lines.Load()-l0) / res.Seconds
	res.Percentiles = summarize(slices.Clone(res.Latencies)) // it sorts
	f.awaitLate(ctx)
	res.Late = f.late
	res.Note = healthNote(src.Health())
	return res, nil
}

type trialEnd int

const (
	trialFailed trialEnd = iota
	trialFrozen
	trialExited
	trialMissed
)

type trial struct {
	end     trialEnd
	why     string // for trialFailed
	method  respond.Method
	latency time.Duration
	read    bool // the process had reported the file's content
}

func failed(format string, args ...any) trial { return trial{why: fmt.Sprintf(format, args...)} }

type freezer struct {
	src      source.Source
	os       respond.Platform
	probe    string
	timeout  time.Duration
	matcher  *detect.Matcher
	enricher detect.Enricher
	allow    policy.Allowlist

	missed map[procID]bool // the processes whose event hasn't come
	late   []time.Duration
}

type procID struct {
	pid     int
	version uint32
}

func idOf(p event.Process) procID { return procID{p.PID, p.PIDVersion} }

// match returns the matches of e, after checking whether it's the event of
// an earlier trial.
func (f *freezer) match(e event.Event) []detect.Hit {
	hits := f.matcher.Match(e)
	if id := idOf(e.Process); len(hits) > 0 && f.missed[id] {
		delete(f.missed, id)
		f.late = append(f.late, time.Since(e.Time))
	}
	return hits
}

// awaitLate gives missed events one more timeout to come.
func (f *freezer) awaitLate(ctx context.Context) {
	for end := time.After(f.timeout); len(f.missed) > 0; {
		select {
		case e, ok := <-f.src.Events():
			if !ok {
				return
			}
			f.match(e)
		case <-end:
			return
		case <-ctx.Done():
			return
		}
	}
}

// trial runs one child from start to reaping. An error ends the whole run.
func (f *freezer) trial(ctx context.Context, pause time.Duration) (t trial, err error) {
	tctx, cancel := context.WithTimeout(ctx, pause+f.timeout)
	defer cancel()
	c, err := startChild(tctx, f.probe)
	if err != nil {
		return failed("start a process: %v", err), nil
	}
	defer func() { // also when the code below panics
		out, endErr := c.end(f.os)
		t.read = out == probeContent
		err = errors.Join(err, endErr, ctx.Err())
	}()
	return f.freeze(tctx, c, pause)
}

func (f *freezer) freeze(ctx context.Context, c *child, pause time.Duration) (trial, error) {
	if line, err := c.out.ReadString('\n'); line != childReady {
		return failed("the process didn't get ready: %q, %v", line, err), nil
	}
	// c hasn't been reaped, so its PID can't belong to anything else.
	live, err := f.os.Inspect(c.cmd.Process.Pid)
	if err != nil {
		return failed("inspect the process: %v", err), nil
	}
	// Take events during the pause too, or a full channel would hold up the
	// source.
	for wait := time.After(pause); wait != nil; {
		select {
		case e, ok := <-f.src.Events():
			if !ok {
				return trial{}, fmt.Errorf("%w: %+v", ErrNotProtecting, f.src.Health())
			}
			f.match(e)
		case <-wait:
			wait = nil
		case <-ctx.Done():
			return trial{end: trialMissed}, nil
		}
	}
	if err := releaseChild(c); err != nil {
		return failed("release the process: %v", err), nil
	}
	for {
		select {
		case e, ok := <-f.src.Events():
			if !ok {
				return trial{}, fmt.Errorf("%w: %+v", ErrNotProtecting, f.src.Health())
			}
			for _, h := range f.match(e) {
				// Anything may open the probe; only the child is ours.
				if idOf(e.Process) == idOf(live.Process) {
					return f.respond(h, live.Process), nil
				}
			}
		case <-ctx.Done():
			f.missed[idOf(live.Process)] = true
			return trial{end: trialMissed}, nil
		}
	}
}

func (f *freezer) respond(h detect.Hit, own event.Process) trial {
	var d policy.Decision
	decide := func(p event.Process) policy.Decision {
		d = policy.Decide(policy.Subject{Process: p, Severity: policy.Severity(h.Bait.Severity)}, config.ModeEnforcing, f.allow)
		return d
	}
	r := respond.New(childOnly{f.os, own}, policy.NewSelf(policy.Identity{}), slog.New(slog.DiscardHandler))
	// FreezeProcess: the child's ancestors are this tool and the user's shell.
	out := r.Respond(f.enricher.Enrich(h), config.FreezeProcess, decide)
	if len(out) == 0 {
		return failed("the policy chose %s: %s", d.Action, d.Reason)
	}
	o := out[0]
	latency := o.At.Sub(h.Event.Time)
	switch {
	case o.Status == respond.StatusExited:
		return trial{end: trialExited}
	case o.Status != respond.StatusDone:
		return failed("%s: %s", o.Status, o.Reason)
	case latency < 0:
		return failed("frozen %v before the open: the clock was changed", -latency)
	}
	return trial{end: trialFrozen, method: o.Method, latency: latency}
}

var errNotOurs = errors.New("not the process this trial started")

// childOnly passes on actions against one child and refuses all others.
type childOnly struct {
	respond.Platform
	child event.Process
}

func (c childOnly) Suspend(pid int) error {
	if pid != c.child.PID {
		return errNotOurs
	}
	return c.Platform.Suspend(pid)
}

func (c childOnly) Unsuspend(pid int) error {
	if pid != c.child.PID {
		return errNotOurs
	}
	return c.Platform.Unsuspend(pid)
}

func (c childOnly) Signal(pid int, pidversion uint32, s respond.Signal) error {
	if pid != c.child.PID || pidversion != c.child.PIDVersion {
		return errNotOurs
	}
	return c.Platform.Signal(pid, pidversion, s)
}

// childScript opens the probe when told to, reports what it read, and waits.
// It uses only the shell's builtins, so all of it runs in one process. Its
// last read also ends it if this tool dies.
const (
	childScript = `echo ready; read -r _; read -r x <"$0"; echo "$x"; read -r _`
	childReady  = "ready\n"
)

var childShell = "/bin/bash" // replaced in tests

// endTimeout is how long a killed child gets to go.
const endTimeout = 5 * time.Second

type child struct {
	cmd *exec.Cmd
	in  io.Writer
	out *bufio.Reader
}

// startChild starts a process that is killed when ctx ends. The caller must
// call end.
func startChild(ctx context.Context, probe string) (*child, error) {
	cmd := exec.CommandContext(ctx, childShell, "-c", childScript, probe) //nolint:gosec // a fixed shell and script
	cmd.Env = []string{}
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &child{cmd: cmd, in: in, out: bufio.NewReader(out)}, nil
}

// releaseChild lets the child open the probe. Tests replace it to report the
// open, since a fake source can't observe it.
var releaseChild = func(c *child) error {
	_, err := io.WriteString(c.in, "go\n")
	return err
}

// end kills and reaps the child, frozen or not, and returns what it had
// written since it was ready.
func (c *child) end(p respond.Platform) (string, error) {
	_ = c.cmd.Process.Kill() // fails only if it has exited
	// A frozen process may not die until it's resumed. The kill is already
	// pending, so none of its code runs. An error means it wasn't suspended.
	_ = p.Unsuspend(c.cmd.Process.Pid)
	done := make(chan string, 1)
	go func() {
		out, _ := io.ReadAll(c.out)
		_ = c.cmd.Wait() // reports the kill
		done <- string(out)
	}()
	select {
	case out := <-done:
		return out, nil
	case <-time.After(endTimeout):
		return "", fmt.Errorf("process %d is still there %v after SIGKILL", c.cmd.Process.Pid, endTimeout)
	}
}
