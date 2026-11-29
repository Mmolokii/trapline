package sourcetest

import (
	"context"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/source"
)

func TestEmitAssignsSequenceAndCounts(t *testing.T) {
	f := New(context.Background(), 2)
	defer f.Close()

	for i := 0; i < 2; i++ {
		if !f.Emit(event.Event{Op: event.OpOpen}) {
			t.Fatalf("Emit %d failed", i)
		}
	}
	if f.Emit(event.Event{Op: event.OpOpen}) {
		t.Fatal("Emit into a full buffer succeeded")
	}
	for want := uint64(1); want <= 2; want++ {
		if got := (<-f.Events()).Seq; got != want {
			t.Errorf("Seq = %d, want %d", got, want)
		}
	}
	h := f.Health()
	if h.State != source.StateHealthy || h.Delivered != 2 || h.Dropped != 1 {
		t.Errorf("Health() = %+v, want healthy, 2 delivered, 1 dropped", h)
	}
}

func TestCloseIsIdempotentAndClosesEvents(t *testing.T) {
	f := New(context.Background(), 1)
	f.Emit(event.Event{Op: event.OpOpen})
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, ok := <-f.Events(); !ok {
		t.Fatal("buffered event lost on Close")
	}
	if _, ok := <-f.Events(); ok {
		t.Fatal("Events not closed after Close")
	}
	if f.Emit(event.Event{Op: event.OpOpen}) {
		t.Fatal("Emit after Close succeeded")
	}
	h := f.Health()
	if h.State != source.StateStopped || h.Delivered != 1 {
		t.Errorf("Health() after Close = %+v", h)
	}
}

func TestContextCancelStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	f := New(ctx, 1)
	cancel()
	select {
	case _, ok := <-f.Events():
		if ok {
			t.Fatal("unexpected event")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Events not closed within 2 s of cancel")
	}
	if f.Health().State != source.StateStopped {
		t.Errorf("state = %v, want stopped", f.Health().State)
	}
}

func TestSetHealthKeepsCounters(t *testing.T) {
	f := New(context.Background(), 1)
	defer f.Close()
	f.Emit(event.Event{Op: event.OpOpen})
	f.SetHealth(source.StateFailed, source.ReasonFDAMissing, "no FDA")
	h := f.Health()
	if h.State != source.StateFailed || h.Reason != source.ReasonFDAMissing || h.Detail != "no FDA" || h.Delivered != 1 {
		t.Errorf("Health() = %+v", h)
	}
	if h.State.Protecting() {
		t.Error("failed source reports Protecting")
	}
}
