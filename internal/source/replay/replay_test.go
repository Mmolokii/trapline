package replay

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/source"
)

const fixtureRoot = "../../../testdata/eslogger"

func fixturePaths(t *testing.T) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(fixtureRoot, "*", "events.jsonl"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no fixtures (%v)", err)
	}
	return paths
}

func countLines(t *testing.T, path string) int {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Count(bytes.TrimSpace(b), []byte("\n")) + 1
}

// fixtureLine returns the first recorded line for op, re-timed to at.
func fixtureLine(t *testing.T, op string, at time.Time) []byte {
	t.Helper()
	f, err := os.Open(fixturePaths(t)[0])
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<22)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		if ev, ok := m["event"].(map[string]any); ok && ev[op] != nil {
			m["time"] = at.UTC().Format(time.RFC3339Nano)
			b, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
	}
	t.Fatalf("no %s line", op)
	return nil
}

func drain(t *testing.T, s *Source, timeout time.Duration) []event.Event {
	t.Helper()
	var out []event.Event
	deadline := time.After(timeout)
	for {
		select {
		case e, ok := <-s.Events():
			if !ok {
				return out
			}
			out = append(out, e)
		case <-deadline:
			t.Fatalf("Events not closed within %v (%d events so far)", timeout, len(out))
		}
	}
}

func TestReplaysEveryFixtureAsFastAsPossible(t *testing.T) {
	for _, p := range fixturePaths(t) {
		t.Run(filepath.Base(filepath.Dir(p)), func(t *testing.T) {
			s, err := Open(context.Background(), p, Options{})
			if err != nil {
				t.Fatal(err)
			}
			got := drain(t, s, 10*time.Second)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if want := countLines(t, p); len(got) != want {
				t.Fatalf("delivered %d events, fixture has %d lines", len(got), want)
			}
			for i, e := range got {
				if e.Seq != uint64(i+1) {
					t.Fatalf("event %d has Seq %d", i, e.Seq)
				}
				if err := e.Validate(); err != nil {
					t.Fatalf("event %d invalid: %v", i, err)
				}
			}
			h := s.Health()
			if h.State != source.StateStopped || h.Reason != source.ReasonInputExhausted ||
				h.Delivered != uint64(len(got)) || h.Dropped != 0 {
				t.Errorf("Health() = %+v", h)
			}
		})
	}
}

func TestDecodeErrorsDegradeAndCount(t *testing.T) {
	pr, pw := io.Pipe()
	s := New(context.Background(), pr, Options{})
	defer s.Close()

	t0 := time.Now()
	go func() {
		_, _ = pw.Write(append(fixtureLine(t, "open", t0), '\n'))
		_, _ = pw.Write([]byte("\n{not json\n"))
	}()
	if e := <-s.Events(); e.Op != event.OpOpen || e.Seq != 1 {
		t.Fatalf("first event = %v seq %d", e.Op, e.Seq)
	}
	deadline := time.Now().Add(2 * time.Second)
	for s.Health().State != source.StateDegraded {
		if time.Now().After(deadline) {
			t.Fatalf("not degraded after a bad line: %+v", s.Health())
		}
		time.Sleep(5 * time.Millisecond)
	}
	h := s.Health()
	if h.Reason != source.ReasonDecodeError || h.Dropped != 1 || !strings.Contains(h.Detail, "1 undecodable") {
		t.Errorf("degraded health = %+v", h)
	}
	if !h.State.Protecting() {
		t.Error("a degraded replay still delivers events, so it should count as protecting")
	}

	go func() {
		_, _ = pw.Write(append(fixtureLine(t, "close", t0), '\n'))
		_ = pw.Close()
	}()
	rest := drain(t, s, 2*time.Second)
	if len(rest) != 1 || rest[0].Seq != 2 {
		t.Fatalf("after the bad line: %+v", rest)
	}
	if h := s.Health(); h.State != source.StateStopped || h.Dropped != 1 || h.Delivered != 2 {
		t.Errorf("final health = %+v", h)
	}
}

func TestRealTimeKeepsTheRecordedGaps(t *testing.T) {
	t0 := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	var buf bytes.Buffer
	buf.Write(fixtureLine(t, "open", t0))
	buf.WriteByte('\n')
	buf.Write(fixtureLine(t, "close", t0.Add(400*time.Millisecond)))
	buf.WriteByte('\n')

	s := New(context.Background(), &buf, Options{Speed: 2})
	defer s.Close()
	<-s.Events()
	start := time.Now()
	<-s.Events()
	if gap := time.Since(start); gap < 150*time.Millisecond || gap > 2*time.Second {
		t.Errorf("gap at speed 2 = %v, want about 200ms", gap)
	}
}

func TestCloseStopsAWaitingReplay(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	s := New(context.Background(), pr, Options{})
	done := make(chan error, 1)
	go func() {
		// Close blocks until the reader goroutine exits; closing the pipe's
		// write end lets a blocked Read return.
		time.Sleep(20 * time.Millisecond)
		_ = pw.Close()
	}()
	go func() { done <- s.Close() }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Close didn't return")
	}
	if _, ok := <-s.Events(); ok {
		t.Fatal("Events not closed")
	}
}

func TestCancelDuringRealTimeWait(t *testing.T) {
	t0 := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	var buf bytes.Buffer
	buf.Write(fixtureLine(t, "open", t0))
	buf.WriteByte('\n')
	buf.Write(fixtureLine(t, "close", t0.Add(time.Hour)))
	buf.WriteByte('\n')

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, &buf, Options{Speed: 1})
	<-s.Events()
	cancel()
	if got := drain(t, s, 2*time.Second); len(got) != 0 {
		t.Fatalf("delivered %d events after cancel", len(got))
	}
	if h := s.Health(); h.State != source.StateStopped || h.Detail != "context canceled" {
		t.Errorf("Health() = %+v", h)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestCancelWhileConsumerIsSlow(t *testing.T) {
	var buf bytes.Buffer
	for i := 0; i < 3; i++ {
		buf.Write(fixtureLine(t, "open", time.Now()))
		buf.WriteByte('\n')
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, &buf, Options{Buffer: 1})
	<-s.Events() // let the replay block on a full channel
	time.Sleep(20 * time.Millisecond)
	cancel()
	drain(t, s, 2*time.Second)
	if s.Health().State != source.StateStopped {
		t.Errorf("state = %v", s.Health().State)
	}
}

func TestOverlongLineFails(t *testing.T) {
	r := io.MultiReader(strings.NewReader(`{"x":"`), bytes.NewReader(bytes.Repeat([]byte("a"), maxLine+1)))
	s := New(context.Background(), r, Options{})
	drain(t, s, 5*time.Second)
	h := s.Health()
	if h.State != source.StateFailed || !strings.Contains(h.Detail, "longer than") {
		t.Errorf("Health() = %+v", h)
	}
	if err := s.Close(); err == nil {
		t.Error("Close() = nil, want the read error")
	}
}

func TestOpenMissingFile(t *testing.T) {
	if _, err := Open(context.Background(), filepath.Join(t.TempDir(), "nope.jsonl"), Options{}); err == nil {
		t.Fatal("Open on a missing file: want error")
	}
}

type failingCloser struct{ io.Reader }

func (failingCloser) Close() error { return io.ErrClosedPipe }

func TestCloseReportsCloserError(t *testing.T) {
	s := New(context.Background(), strings.NewReader(""), Options{})
	s.mu.Lock()
	s.closer = failingCloser{}
	s.mu.Unlock()
	if err := s.Close(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Close() = %v", err)
	}
}

func TestKeepSkipsLinesWithoutCountingThem(t *testing.T) {
	p := fixturePaths(t)[0]
	var offered int
	s, err := Open(context.Background(), p, Options{Keep: func(line []byte) bool {
		offered++
		return bytes.Contains(line, []byte("wallet.dat"))
	}})
	if err != nil {
		t.Fatal(err)
	}
	got := drain(t, s, 10*time.Second)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if offered != countLines(t, p) {
		t.Errorf("Keep saw %d lines, fixture has %d", offered, countLines(t, p))
	}
	if len(got) == 0 || len(got) >= offered {
		t.Fatalf("kept %d of %d lines", len(got), offered)
	}
	for i, e := range got {
		if e.Seq != uint64(i+1) {
			t.Errorf("Seq %d at %d: skipped lines must not leave gaps", e.Seq, i)
		}
	}
	if h := s.Health(); h.Dropped != 0 || h.Delivered != uint64(len(got)) {
		t.Errorf("Health() = %+v", h)
	}
}

// Handle sees each event before Keep sees the next line, and decides what is
// delivered.
func TestHandleRunsBetweenLines(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	in := bytes.Join([][]byte{fixtureLine(t, "open", t0), fixtureLine(t, "open", t0), fixtureLine(t, "signal", t0)}, []byte("\n"))
	var order []string
	s := New(t.Context(), bytes.NewReader(in), Options{
		Keep:   func([]byte) bool { order = append(order, "keep"); return true },
		Handle: func(e event.Event) bool { order = append(order, e.Op.String()); return e.Op == event.OpSignal },
	})
	got := drain(t, s, 5*time.Second)
	if want := "keep open keep open keep signal"; strings.Join(order, " ") != want {
		t.Errorf("order: %v", order)
	}
	if len(got) != 1 || got[0].Op != event.OpSignal || s.Health().Delivered != 3 {
		t.Errorf("delivered %+v, health %+v", got, s.Health())
	}
}
