package eslogger

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os/exec"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/source"
)

// DefaultPath is where macOS ships eslogger. The source always runs it by
// absolute path, never through $PATH.
const DefaultPath = "/usr/bin/eslogger"

// Defaults for Config fields left zero.
const (
	DefaultMinBackoff  = 1 * time.Second
	DefaultMaxBackoff  = 30 * time.Second
	DefaultStableAfter = 1 * time.Minute
	DefaultStartGrace  = 2 * time.Second
	DefaultStopTimeout = 5 * time.Second
	DefaultBuffer      = 256
)

const (
	maxLineBytes   = 4 << 20  // a longer line is dropped and counted
	maxStderrBytes = 64 << 10 // kept for classification and Health.Detail
	maxDetailBytes = 1 << 10

	// lossShownFor is how long the source stays degraded after events were
	// lost. Health.Dropped keeps counting them.
	lossShownFor = time.Minute
)

// Config configures a live eslogger source. Zero fields take the defaults.
type Config struct {
	// Path to the eslogger binary. Must be absolute. Default DefaultPath.
	Path string
	// Events to subscribe to. Default: see defaultEvents.
	Events []event.Op
	// Keep, if set, sees every raw line before it's decoded and returns
	// false to drop it cheaply. This is where the prefilter goes (#8).
	Keep func(line []byte) bool
	// Handle, if set, sees every decoded event before the next line goes to
	// Keep, so it can change what Keep looks for. It returns whether to
	// deliver the event on the Events channel too.
	Handle func(e event.Event) bool
	// Logger receives lifecycle logs (starts, exits, restart gaps). Default:
	// slog.Default().
	Logger *slog.Logger
	// MinBackoff and MaxBackoff bound the delay before restarting eslogger;
	// it doubles after each exit, up to MaxBackoff.
	MinBackoff, MaxBackoff time.Duration
	// StableAfter: if eslogger ran at least this long before exiting, the
	// backoff resets to MinBackoff.
	StableAfter time.Duration
	// StartGrace: an eslogger that is still running this long after start
	// is considered healthy even if it hasn't printed anything yet.
	StartGrace time.Duration
	// StopTimeout is how long eslogger gets to exit after SIGTERM before it
	// is sent SIGKILL.
	StopTimeout time.Duration
	// Buffer is the capacity of the Events channel.
	Buffer int
}

// defaultEvents is every operation but close. Those are more than half of
// eslogger's lines, which makes it fall behind on a busy Mac, and a file that
// was changed was opened first, which is already a hit (ADR 0014).
func defaultEvents() []event.Op {
	return slices.DeleteFunc(event.Ops(), func(o event.Op) bool { return o == event.OpClose })
}

func (c Config) withDefaults() Config {
	if c.Path == "" {
		c.Path = DefaultPath
	}
	if len(c.Events) == 0 {
		c.Events = defaultEvents()
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.MinBackoff <= 0 {
		c.MinBackoff = DefaultMinBackoff
	}
	if c.MaxBackoff <= 0 {
		c.MaxBackoff = DefaultMaxBackoff
	}
	if c.MaxBackoff < c.MinBackoff {
		c.MaxBackoff = c.MinBackoff
	}
	if c.StableAfter <= 0 {
		c.StableAfter = DefaultStableAfter
	}
	if c.StartGrace <= 0 {
		c.StartGrace = DefaultStartGrace
	}
	if c.StopTimeout <= 0 {
		c.StopTimeout = DefaultStopTimeout
	}
	if c.Buffer <= 0 {
		c.Buffer = DefaultBuffer
	}
	return c
}

// args returns eslogger's arguments: one event name per subscribed op.
func (c Config) args() []string {
	out := make([]string, len(c.Events))
	for i, op := range c.Events {
		out[i] = op.String()
	}
	return out
}

// Source runs eslogger as a supervised child process and delivers its
// events. It implements source.Source.
//
// eslogger runs in its own process group: eslogger hides events from its own
// group, so otherwise the daemon and everything it spawns would be invisible
// (ADR 0010). It's restarted with exponential backoff whenever it exits, and
// its stderr is classified into a health reason (Full Disk Access missing,
// not root, unknown event). Lines that pass Config.Keep and decode are
// delivered; a full Events channel blocks reading rather than drop a
// candidate detection (DESIGN.md §5).
type Source struct {
	cfg    Config
	log    *slog.Logger
	events chan event.Event
	cancel context.CancelFunc
	done   chan struct{}

	mu     sync.Mutex
	health source.Health
	seq    uint64
	lostAt time.Time // when events were last found missing
}

var _ source.Source = (*Source)(nil)

// ErrRelativePath is returned by Start when Config.Path isn't absolute.
var ErrRelativePath = errors.New("eslogger path must be absolute")

// Start launches eslogger and begins supervising it. Cancelling ctx or
// calling Close stops it.
func Start(ctx context.Context, cfg Config) (*Source, error) {
	cfg = cfg.withDefaults()
	if !strings.HasPrefix(cfg.Path, "/") {
		return nil, fmt.Errorf("%w: %q", ErrRelativePath, cfg.Path)
	}
	ctx, cancel := context.WithCancel(ctx)
	s := &Source{
		cfg:    cfg,
		log:    cfg.Logger.With("component", "source.eslogger"),
		events: make(chan event.Event, cfg.Buffer),
		cancel: cancel,
		done:   make(chan struct{}),
		health: source.Health{State: source.StateStarting, Since: time.Now()},
	}
	go s.supervise(ctx)
	return s, nil
}

// Events implements source.Source.
func (s *Source) Events() <-chan event.Event { return s.events }

// Health implements source.Source.
func (s *Source) Health() source.Health {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.health
}

// Close implements source.Source: it stops eslogger (SIGTERM, then SIGKILL
// after Config.StopTimeout) and waits until it has been reaped.
func (s *Source) Close() error {
	s.cancel()
	<-s.done
	return nil
}

func (s *Source) setState(state source.State, reason source.Reason, detail string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.health.State != state || s.health.Reason != reason {
		s.health.Since = time.Now()
	}
	s.health.State, s.health.Reason, s.health.Detail = state, reason, detail
}

// markHealthy moves Starting (or a restart's Degraded/Failed) to Healthy, but
// leaves a decode-error degradation in place: that means eslogger's format
// has parts the decoder doesn't understand, which a restart won't fix. Lost
// events stay visible for lossShownFor.
func (s *Source) markHealthy() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.health.State == source.StateHealthy ||
		(s.health.State == source.StateDegraded && s.health.Reason == source.ReasonDecodeError) ||
		(!s.lostAt.IsZero() && time.Since(s.lostAt) < lossShownFor) {
		return
	}
	s.health.State, s.health.Reason, s.health.Detail, s.health.Since = source.StateHealthy, source.ReasonNone, "", time.Now()
}

func (s *Source) supervise(ctx context.Context) {
	defer close(s.done)
	defer close(s.events)

	delay := s.cfg.MinBackoff
	var lastExit time.Time
	for attempt := 1; ; attempt++ {
		if !lastExit.IsZero() {
			s.log.Info("eslogger restart scheduled", "attempt", attempt, "in", delay)
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				s.setState(source.StateStopped, source.ReasonNone, "")
				return
			}
			s.log.Info("eslogger restarting", "attempt", attempt, "gap", time.Since(lastExit).Round(time.Millisecond))
		}

		res := s.runOnce(ctx)
		lastExit = time.Now()
		if ctx.Err() != nil {
			s.setState(source.StateStopped, source.ReasonNone, "")
			s.log.Info("eslogger stopped", "how", res.stopMethod, "ran", res.ran.Round(time.Millisecond))
			return
		}

		state, reason := classify(res.stderr)
		detail := res.detail()
		s.setState(state, reason, detail)
		s.log.Warn("eslogger exited", "attempt", attempt, "ran", res.ran.Round(time.Millisecond),
			"exit", res.exitString(), "state", state, "reason", reason, "stderr", firstStderrLine(res.stderr))

		if attempt > 1 && res.ran < s.cfg.StableAfter {
			delay = min(delay*2, s.cfg.MaxBackoff)
		} else {
			delay = s.cfg.MinBackoff
		}
	}
}

type runResult struct {
	startErr   error
	waitErr    error
	stderr     string
	ran        time.Duration
	stopMethod string // "SIGTERM" or "SIGKILL" when we stopped it
}

func (r runResult) exitString() string {
	switch {
	case r.startErr != nil:
		return "failed to start: " + r.startErr.Error()
	case r.waitErr != nil:
		return r.waitErr.Error()
	default:
		return "exit status 0"
	}
}

func (r runResult) detail() string {
	d := strings.TrimSpace(r.stderr)
	if d == "" {
		d = r.exitString()
	} else {
		d += " (" + r.exitString() + ")"
	}
	if len(d) > maxDetailBytes {
		d = d[:maxDetailBytes] + "…"
	}
	return d
}

// classify turns eslogger's stderr into a health state. The messages were
// captured from eslogger on macOS 27.2.1 (spike #3 and #7).
func classify(stderr string) (source.State, source.Reason) {
	switch {
	case strings.Contains(stderr, "ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED"):
		return source.StateFailed, source.ReasonFDAMissing
	case strings.Contains(stderr, "ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED"):
		return source.StateFailed, source.ReasonNotRoot
	case strings.Contains(stderr, "Unknown event types"):
		return source.StateFailed, source.ReasonUnknownEvent
	default:
		return source.StateDegraded, source.ReasonExited
	}
}

func firstStderrLine(s string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return line
}

// runOnce starts eslogger, delivers its events until it exits or ctx is
// cancelled, and reaps it.
func (s *Source) runOnce(ctx context.Context) runResult {
	// Not exec.CommandContext: on cancel we stop the whole process group
	// ourselves, SIGTERM first so eslogger flushes, then SIGKILL.
	cmd := exec.Command(s.cfg.Path, s.cfg.args()...) //nolint:gosec,noctx // absolute path checked in Start; lifetime managed below
	cmd.Env = []string{}                             // nothing from our environment reaches eslogger
	cmd.SysProcAttr = sysProcAttr()
	stderr := &limitedBuffer{max: maxStderrBytes}
	cmd.Stderr = stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return runResult{startErr: err}
	}
	start := time.Now()
	if err := cmd.Start(); err != nil {
		return runResult{startErr: err, ran: time.Since(start)}
	}
	s.log.Info("eslogger started", "pid", cmd.Process.Pid, "path", s.cfg.Path, "events", len(s.cfg.Events))

	grace := time.AfterFunc(s.cfg.StartGrace, s.markHealthy)
	defer grace.Stop()

	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		s.readLines(ctx, stdout)
	}()
	waited := make(chan error, 1)
	go func() {
		<-readDone // os/exec: finish reading before Wait closes the pipe
		waited <- cmd.Wait()
	}()

	res := runResult{}
	select {
	case res.waitErr = <-waited:
	case <-ctx.Done():
		res.stopMethod = "SIGTERM"
		if err := terminate(cmd.Process); err != nil {
			s.log.Debug("SIGTERM failed", "err", err)
		}
		select {
		case res.waitErr = <-waited:
		case <-time.After(s.cfg.StopTimeout):
			res.stopMethod = "SIGKILL"
			if err := kill(cmd.Process); err != nil {
				s.log.Debug("SIGKILL failed", "err", err)
			}
			res.waitErr = <-waited
		}
	}
	res.ran = time.Since(start)
	res.stderr = stderr.String()
	return res
}

func (s *Source) readLines(ctx context.Context, r io.Reader) {
	br := bufio.NewReaderSize(r, 64<<10)
	var seq sequence
	tooLong := func() {
		seq.skipped++
		s.drop("line longer than 4 MiB")
	}
	var long bool // inside a line that exceeded maxLineBytes
	var buf []byte
	for {
		chunk, err := br.ReadSlice('\n')
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			if !long {
				buf = append(buf, chunk...)
				if len(buf) > maxLineBytes {
					long, buf = true, buf[:0]
					tooLong()
				}
			}
			continue
		case err != nil && len(chunk) == 0:
			return // EOF or read error: eslogger exited
		}
		line := chunk
		if len(buf) > 0 {
			// line shares buf's array; it's fully handled before the next
			// append to buf can overwrite it.
			buf = append(buf, chunk...)
			line, buf = buf, buf[:0]
		}
		if long {
			long = false
			continue
		}
		// The limit can also be crossed by the final, newline-ending piece.
		if len(line) > maxLineBytes {
			tooLong()
			if err != nil {
				return
			}
			continue
		}
		if n := seq.lost(line); n > 0 { // before the prefilter discards the line
			s.lost(n)
		}
		s.guardLine(ctx, bytes.TrimRight(line, "\r\n"))
		if err != nil {
			return
		}
	}
}

func (s *Source) drop(why string) {
	s.mu.Lock()
	s.health.Dropped++
	n := s.health.Dropped
	s.mu.Unlock()
	s.setState(source.StateDegraded, source.ReasonDecodeError, fmt.Sprintf("%d line(s) dropped; last: %s", n, why))
}

// lost records that macOS lost n events. One of them could have been on a
// bait.
func (s *Source) lost(n uint64) {
	s.mu.Lock()
	s.health.Dropped += n
	total, first := s.health.Dropped, time.Since(s.lostAt) >= lossShownFor
	s.lostAt = time.Now()
	decodeError := s.health.Reason == source.ReasonDecodeError
	s.mu.Unlock()
	if first { // under load this can happen many times a second
		s.log.Warn("macOS lost events before eslogger could deliver them", "lost", n, "dropped_total", total)
	}
	if !decodeError { // which needs fixing, and doesn't pass
		s.setState(source.StateDegraded, source.ReasonDropped, fmt.Sprintf("%d event(s) lost so far; a touched decoy may have gone unnoticed", total))
	}
}

// guardLine handles a line. A panic costs that line, not the daemon.
func (s *Source) guardLine(ctx context.Context, line []byte) {
	defer func() {
		if p := recover(); p != nil {
			s.drop("a panic while decoding")
			s.log.Error("recovered from a panic; this line was dropped", "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
		}
	}()
	s.handleLine(ctx, line)
}

func (s *Source) handleLine(ctx context.Context, line []byte) {
	if len(line) == 0 {
		return
	}
	s.markHealthy()
	if s.cfg.Keep != nil && !s.cfg.Keep(line) {
		return
	}
	received := time.Now()
	e, err := Decode(line)
	if err != nil {
		s.drop(err.Error())
		s.log.Warn("undecodable eslogger line", "err", err)
		return
	}
	s.mu.Lock()
	s.seq++
	e.Seq, e.Received = s.seq, received
	s.mu.Unlock()
	if s.cfg.Handle != nil && !s.cfg.Handle(e) {
		s.mu.Lock()
		s.health.Delivered++
		s.mu.Unlock()
		return
	}
	select {
	case s.events <- e:
		s.mu.Lock()
		s.health.Delivered++
		s.mu.Unlock()
	case <-ctx.Done():
	}
}

// limitedBuffer keeps the first max bytes written and discards the rest, so
// a chatty child can't grow our memory.
type limitedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if room := b.max - b.buf.Len(); room > 0 {
		b.buf.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
