// Package source defines how events enter Trapline. A Source watches the OS
// (eslogger on macOS; recorded fixtures in tests) and delivers
// platform-neutral event.Event values. Implementations live in
// subpackages; this package must stay free of OS-specific imports.
package source

import (
	"fmt"
	"time"

	"github.com/Mmolokii/trapline/internal/event"
)

// Source delivers file events. Implementations are created already running,
// bound to a context: cancelling that context or calling Close stops the
// source, after which the Events channel is closed. Events are delivered in
// order with increasing Seq numbers.
type Source interface {
	// Events returns the channel events are delivered on. It is the same
	// channel on every call and is closed when the source stops.
	Events() <-chan event.Event
	// Health reports the source's current state. It is safe to call from
	// any goroutine at any time, including after Close.
	Health() Health
	// Close stops the source and waits for it to finish. It is idempotent;
	// the error is the first error encountered while stopping, if any.
	Close() error
}

// State is a coarse health state.
type State uint8

// States, ordered from best to worst except Stopped, which is terminal.
const (
	// StateStarting means the source hasn't yet confirmed it can deliver
	// events (e.g. eslogger hasn't created its ES client).
	StateStarting State = iota
	// StateHealthy means events are flowing.
	StateHealthy
	// StateDegraded means the source is running but may be missing events:
	// it met input it couldn't decode, dropped events, or is restarting.
	StateDegraded
	// StateFailed means the source can't deliver events and won't without
	// intervention (e.g. Full Disk Access is missing). Trapline is NOT
	// PROTECTED in this state.
	StateFailed
	// StateStopped means Close was called or the context was cancelled.
	StateStopped
)

var stateNames = [...]string{"starting", "healthy", "degraded", "failed", "stopped"}

// String returns the state's name.
func (s State) String() string {
	if int(s) < len(stateNames) {
		return stateNames[s]
	}
	return fmt.Sprintf("state(%d)", uint8(s))
}

// Protecting reports whether a source in this state is delivering events, so
// detection is working (possibly with gaps, if degraded).
func (s State) Protecting() bool { return s == StateHealthy || s == StateDegraded }

// Reason is a stable, machine-readable code explaining a state, so
// `trapline status` and `doctor` can say exactly what to fix.
type Reason string

// Reasons. New ones may be added; existing ones never change meaning.
const (
	ReasonNone           Reason = ""
	ReasonNotRoot        Reason = "not-root"        // the source needs root
	ReasonFDAMissing     Reason = "fda-missing"     // responsible process lacks Full Disk Access (ADR 0010)
	ReasonExited         Reason = "exited"          // the underlying process exited; restarting
	ReasonDecodeError    Reason = "decode-error"    // input in a format the decoder doesn't understand
	ReasonDropped        Reason = "dropped-events"  // events lost (sequence gap or full buffer)
	ReasonUnknownEvent   Reason = "unknown-event"   // the OS rejected a subscribed event type
	ReasonInputExhausted Reason = "input-exhausted" // a finite source (replay) reached its end
)

// Health is a point-in-time health report.
type Health struct {
	State  State  `json:"state"`
	Reason Reason `json:"reason,omitempty"`
	// Detail is a human-readable explanation, e.g. eslogger's stderr. It
	// must never contain file contents.
	Detail string `json:"detail,omitempty"`
	// Since is when the source entered this state.
	Since time.Time `json:"since"`
	// Delivered counts events delivered since the source started.
	Delivered uint64 `json:"delivered"`
	// Dropped counts events known to be lost since the source started.
	Dropped uint64 `json:"dropped"`
}

// MarshalText encodes the state as its name.
func (s State) MarshalText() ([]byte, error) {
	if int(s) >= len(stateNames) {
		return nil, fmt.Errorf("invalid state %d", uint8(s))
	}
	return []byte(s.String()), nil
}

// UnmarshalText decodes a state name.
func (s *State) UnmarshalText(b []byte) error {
	for i, n := range stateNames {
		if n == string(b) {
			*s = State(i)
			return nil
		}
	}
	return fmt.Errorf("invalid state %q", b)
}
