// Package replay is a Source that plays back recorded eslogger output, so
// detection, policy and demos run without root or a live eslogger. Lines go
// through the same decoder as the live source (eslogger.Decode).
package replay

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/source"
	"github.com/Mmolokii/trapline/internal/source/eslogger"
)

// maxLine bounds one eslogger line. Real lines are a few KB; a longer one is
// treated as a decode error rather than growing the buffer without limit.
const maxLine = 4 << 20

// Options control playback.
type Options struct {
	// Speed is the playback rate relative to the recording: 1 replays with
	// the original gaps between events, 10 ten times faster. 0 (the default)
	// replays as fast as the consumer reads.
	Speed float64
	// Buffer is the capacity of the Events channel. Default 64.
	Buffer int
	// Keep, if set, sees each raw line before decoding and returns false to
	// skip it, exactly as eslogger.Config.Keep does for the live source.
	// Skipped lines aren't errors and aren't counted as dropped.
	Keep func(line []byte) bool
	// Handle, if set, sees each decoded event before the next line goes to
	// Keep, and returns whether to deliver it, exactly as
	// eslogger.Config.Handle does.
	Handle func(e event.Event) bool
}

// Source replays one recording. It implements source.Source.
type Source struct {
	events chan event.Event
	cancel context.CancelFunc
	done   chan struct{}

	mu     sync.Mutex
	health source.Health
	err    error
	closer io.Closer
}

var _ source.Source = (*Source)(nil)

// Open starts replaying the JSONL file at path.
func Open(ctx context.Context, path string, opts Options) (*Source, error) {
	f, err := os.Open(path) //nolint:gosec // replaying a file the caller chose is the point
	if err != nil {
		return nil, err
	}
	s := New(ctx, f, opts)
	s.mu.Lock()
	s.closer = f
	s.mu.Unlock()
	return s, nil
}

// New starts replaying lines read from r. The source stops at the end of r,
// when ctx is cancelled, or on Close; then Events is closed.
func New(ctx context.Context, r io.Reader, opts Options) *Source {
	if opts.Buffer <= 0 {
		opts.Buffer = 64
	}
	ctx, cancel := context.WithCancel(ctx)
	s := &Source{
		events: make(chan event.Event, opts.Buffer),
		cancel: cancel,
		done:   make(chan struct{}),
		health: source.Health{State: source.StateStarting, Since: time.Now()},
	}
	go s.run(ctx, r, opts.Speed, opts.Keep, opts.Handle)
	return s
}

// Events implements source.Source.
func (s *Source) Events() <-chan event.Event { return s.events }

// Health implements source.Source. After the recording ends the state is
// Stopped with reason input-exhausted; while running, Degraded with reason
// decode-error once any line failed to decode (Detail holds the last error).
func (s *Source) Health() source.Health {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.health
}

// Close implements source.Source: it stops playback and waits for it to end.
// The error is a read error from the underlying input, if any.
func (s *Source) Close() error {
	s.cancel()
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closer != nil {
		if err := s.closer.Close(); err != nil && s.err == nil {
			s.err = err
		}
		s.closer = nil
	}
	return s.err
}

func (s *Source) setState(state source.State, reason source.Reason, detail string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.health.State != state || s.health.Reason != reason {
		s.health.Since = time.Now()
	}
	s.health.State, s.health.Reason, s.health.Detail = state, reason, detail
}

func (s *Source) run(ctx context.Context, r io.Reader, speed float64, keep func([]byte) bool, handle func(event.Event) bool) {
	defer close(s.done)
	defer close(s.events)

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), maxLine)

	var (
		seq        uint64
		first      time.Time // recording time of the first event
		start      time.Time // wall time the first event was delivered
		decodeErrs uint64
	)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 || (keep != nil && !keep(line)) {
			continue
		}
		e, err := eslogger.Decode(line)
		if err != nil {
			decodeErrs++
			s.mu.Lock()
			s.health.Dropped++
			s.mu.Unlock()
			s.setState(source.StateDegraded, source.ReasonDecodeError, fmt.Sprintf("%d undecodable line(s); last: %v", decodeErrs, err))
			continue
		}
		// Replay numbers events itself: fixtures are filtered recordings, so
		// their global_seq_num has gaps that aren't drops.
		seq++
		e.Seq = seq

		if speed > 0 {
			if first.IsZero() {
				first, start = e.Time, time.Now()
			} else if wait := time.Until(start.Add(time.Duration(float64(e.Time.Sub(first)) / speed))); wait > 0 {
				select {
				case <-time.After(wait):
				case <-ctx.Done():
					s.stop(ctx)
					return
				}
			}
		}
		if handle != nil && !handle(e) {
			s.delivered()
			continue
		}
		select {
		case s.events <- e:
			s.delivered()
		case <-ctx.Done():
			s.stop(ctx)
			return
		}
	}
	if err := sc.Err(); err != nil {
		s.mu.Lock()
		s.err = err
		s.mu.Unlock()
		reason := source.ReasonDecodeError
		if errors.Is(err, bufio.ErrTooLong) {
			err = fmt.Errorf("line longer than %d bytes: %w", maxLine, err)
		}
		s.setState(source.StateFailed, reason, err.Error())
		return
	}
	s.setState(source.StateStopped, source.ReasonInputExhausted, "")
}

func (s *Source) delivered() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.health.Delivered++
	if s.health.State == source.StateStarting {
		s.health.State, s.health.Since = source.StateHealthy, time.Now()
	}
}

func (s *Source) stop(ctx context.Context) {
	s.setState(source.StateStopped, source.ReasonNone, context.Cause(ctx).Error())
}
