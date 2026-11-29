// Package sourcetest provides a controllable Source for tests of the stages
// downstream of a source (matcher, policy, daemon).
package sourcetest

import (
	"context"
	"sync"
	"time"

	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/source"
)

// Fake is a source.Source driven by the test: Emit delivers events and
// SetHealth changes the reported health. It assigns Seq numbers itself, so
// tests needn't.
type Fake struct {
	events chan event.Event

	mu      sync.Mutex
	health  source.Health
	seq     uint64
	stopped bool
	done    chan struct{}
	once    sync.Once
	now     func() time.Time
}

var _ source.Source = (*Fake)(nil)

// New returns a healthy Fake whose Events channel holds up to buffer
// events. Cancelling ctx stops it, as Close does.
func New(ctx context.Context, buffer int) *Fake {
	f := &Fake{
		events: make(chan event.Event, buffer),
		done:   make(chan struct{}),
		now:    time.Now,
	}
	f.health = source.Health{State: source.StateHealthy, Since: f.now()}
	go func() {
		select {
		case <-ctx.Done():
			_ = f.Close()
		case <-f.done:
		}
	}()
	return f
}

// Events implements source.Source.
func (f *Fake) Events() <-chan event.Event { return f.events }

// Health implements source.Source.
func (f *Fake) Health() source.Health {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.health
}

// Close implements source.Source. It is idempotent.
func (f *Fake) Close() error {
	f.once.Do(func() {
		f.mu.Lock()
		f.stopped = true
		f.health = source.Health{
			State: source.StateStopped, Since: f.now(),
			Delivered: f.health.Delivered, Dropped: f.health.Dropped,
		}
		close(f.events)
		f.mu.Unlock()
		close(f.done)
	})
	return nil
}

// Emit delivers e with the next Seq number. It returns false, delivering
// nothing, if the source is stopped or its buffer is full (counted as a
// drop, as a real source would).
func (f *Fake) Emit(e event.Event) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stopped {
		return false
	}
	f.seq++
	e.Seq = f.seq
	select {
	case f.events <- e:
		f.health.Delivered++
		return true
	default:
		f.health.Dropped++
		return false
	}
}

// SetHealth changes the reported state, reason and detail; Since is set to
// now. Delivery counters are kept.
func (f *Fake) SetHealth(state source.State, reason source.Reason, detail string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.health.State, f.health.Reason, f.health.Detail, f.health.Since = state, reason, detail, f.now()
}
