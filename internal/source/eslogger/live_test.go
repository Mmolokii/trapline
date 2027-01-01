package eslogger

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/source"
)

// fakeScript stands in for /usr/bin/eslogger. The source runs it with an
// empty environment, so it reads its behaviour from files beside it:
//
//	modes   one mode per line, one line per run (the last repeats)
//	runs    appended with "run" on every start
//	args    the arguments of the last run
//	pid     the PID of the last run
//	pgid    the process group of the last run
//
// Modes: stream (print the fixture, then wait), idle (print nothing, wait),
// crash (print 3 lines, exit 3), fda / notroot / unknown (print eslogger's
// real error, exit 1), stubborn (print the fixture, ignore SIGTERM).
const fakeScript = `#!/bin/bash
dir=$(/usr/bin/dirname "$0")
echo run >>"$dir/runs"
n=$(/usr/bin/wc -l <"$dir/runs" | /usr/bin/tr -d ' ')
mode=$(/usr/bin/sed -n "${n}p" "$dir/modes")
[ -n "$mode" ] || mode=$(/usr/bin/tail -n 1 "$dir/modes")
echo "$@" >"$dir/args"
echo $$ >"$dir/pid"
/bin/ps -o pgid= -p $$ | /usr/bin/tr -d ' ' >"$dir/pgid"
case "$mode" in
  stream)   /bin/cat "$dir/fixture.jsonl"; exec /bin/sleep 3600 ;;
  idle)     exec /bin/sleep 3600 ;;
  crash)    /usr/bin/head -n 3 "$dir/fixture.jsonl"; exit 3 ;;
  fda)      echo "Failed to create ES client: Not permitted to create an ES Client, responsible process needs TCC Full Disk Access authorization (ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED)" >&2; exit 1 ;;
  notroot)  echo "Failed to create ES client: Not privileged to create an ES client, need to be superuser (ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED)" >&2; exit 1 ;;
  unknown)  echo "Failed to parse event types: Unknown event types: bogus_event" >&2; exit 1 ;;
  stubborn) trap '' TERM; /bin/cat "$dir/fixture.jsonl"; while :; do /bin/sleep 1; done ;;
  *)        echo "fake eslogger: unknown mode $mode" >&2; exit 99 ;;
esac
`

type fake struct {
	t    *testing.T
	dir  string
	path string
	logs *syncBuffer
}

// newFake writes the fake eslogger with the given per-run modes and a copy of
// the macOS 27 fixture (or the given lines).
func newFake(t *testing.T, modes []string, fixture []byte) *fake {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "eslogger")
	must(t, os.WriteFile(path, []byte(fakeScript), 0o755))
	must(t, os.WriteFile(filepath.Join(dir, "modes"), []byte(strings.Join(modes, "\n")+"\n"), 0o644))
	if fixture == nil {
		var err error
		fixture, err = os.ReadFile(filepath.Join(fixtureRoot, "27.2.1", "events.jsonl"))
		must(t, err)
		// Unrelated lines were removed from the recording, so its numbers
		// have gaps.
		fixture = numbered(fixture, func(i int) int { return i })
	}
	must(t, os.WriteFile(filepath.Join(dir, "fixture.jsonl"), fixture, 0o644))
	return &fake{t: t, dir: dir, path: path, logs: &syncBuffer{}}
}

var globalSeq = regexp.MustCompile(`"global_seq_num":\d+`)

// numbered gives line i, counted from 0, the global_seq_num seq(i).
func numbered(lines []byte, seq func(i int) int) []byte {
	i := -1
	return globalSeq.ReplaceAllFunc(lines, func([]byte) []byte {
		i++
		return fmt.Appendf(nil, `"global_seq_num":%d`, seq(i))
	})
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// config returns fast timings so tests take milliseconds, and JSON logs
// captured for assertions.
func (f *fake) config() Config {
	return Config{
		Path:        f.path,
		Logger:      slog.New(slog.NewJSONHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		MinBackoff:  10 * time.Millisecond,
		MaxBackoff:  40 * time.Millisecond,
		StableAfter: time.Minute,
		StartGrace:  50 * time.Millisecond,
		StopTimeout: 300 * time.Millisecond,
	}
}

func (f *fake) read(name string) string {
	b, err := os.ReadFile(filepath.Join(f.dir, name))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (f *fake) runs() int {
	return strings.Count(f.read("runs"), "run")
}

func (f *fake) pid() int {
	n, _ := strconv.Atoi(f.read("pid"))
	return n
}

// logRecords parses the captured JSON logs.
func (f *fake) logRecords() []map[string]any {
	var out []map[string]any
	sc := bufio.NewScanner(strings.NewReader(f.logs.String()))
	for sc.Scan() {
		var m map[string]any
		if json.Unmarshal(sc.Bytes(), &m) == nil {
			out = append(out, m)
		}
	}
	return out
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func collect(t *testing.T, s *Source, n int) []event.Event {
	t.Helper()
	var out []event.Event
	timeout := time.After(5 * time.Second)
	for len(out) < n {
		select {
		case e, ok := <-s.Events():
			if !ok {
				t.Fatalf("Events closed after %d of %d events", len(out), n)
			}
			out = append(out, e)
		case <-timeout:
			t.Fatalf("got %d of %d events", len(out), n)
		}
	}
	return out
}

func fixtureLineCount(t *testing.T) int {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fixtureRoot, "27.2.1", "events.jsonl"))
	must(t, err)
	return bytes.Count(bytes.TrimSpace(b), []byte("\n")) + 1
}

func TestStreamsEventsAndPassesEventNames(t *testing.T) {
	f := newFake(t, []string{"stream"}, nil)
	before := time.Now()
	s, err := Start(context.Background(), f.config())
	must(t, err)
	defer s.Close()

	n := fixtureLineCount(t)
	got := collect(t, s, n)
	for i, e := range got {
		if e.Received.Before(before) || e.Received.After(time.Now()) {
			t.Fatalf("event %d received %v", i, e.Received)
		}
		if e.Seq != uint64(i+1) {
			t.Fatalf("event %d has Seq %d", i, e.Seq)
		}
	}
	if args := f.read("args"); args != strings.Join(Config{}.withDefaults().args(), " ") {
		t.Errorf("eslogger args = %q", args)
	}
	if !strings.Contains(f.read("args"), "proc_suspend_resume") {
		t.Errorf("args missing proc_suspend_resume: %q", f.read("args"))
	}
	h := s.Health()
	if h.State != source.StateHealthy || h.Delivered != uint64(n) || h.Dropped != 0 {
		t.Errorf("Health() = %+v", h)
	}
}

func TestIdleChildBecomesHealthyAfterGrace(t *testing.T) {
	f := newFake(t, []string{"idle"}, nil)
	s, err := Start(context.Background(), f.config())
	must(t, err)
	defer s.Close()
	if st := s.Health().State; st != source.StateStarting {
		t.Errorf("initial state = %v, want starting", st)
	}
	eventually(t, "healthy after grace", func() bool { return s.Health().State == source.StateHealthy })
}

func TestClassifiesEsloggerErrors(t *testing.T) {
	tests := []struct {
		mode   string
		reason source.Reason
		detail string
	}{
		{"fda", source.ReasonFDAMissing, "Full Disk Access"},
		{"notroot", source.ReasonNotRoot, "superuser"},
		{"unknown", source.ReasonUnknownEvent, "Unknown event types"},
	}
	for _, tt := range tests {
		t.Run(tt.mode, func(t *testing.T) {
			f := newFake(t, []string{tt.mode}, nil)
			s, err := Start(context.Background(), f.config())
			must(t, err)
			defer s.Close()
			eventually(t, "failed state", func() bool { return s.Health().State == source.StateFailed })
			h := s.Health()
			if h.Reason != tt.reason || !strings.Contains(h.Detail, tt.detail) || !strings.Contains(h.Detail, "exit status 1") {
				t.Errorf("Health() = %+v", h)
			}
			if h.State.Protecting() {
				t.Error("failed source reports Protecting")
			}
			// It keeps retrying: FDA may be granted later.
			eventually(t, "a retry", func() bool { return f.runs() >= 2 })
		})
	}
}

func TestRestartsWithBackoffAndRecovers(t *testing.T) {
	f := newFake(t, []string{"crash", "crash", "stream"}, nil)
	s, err := Start(context.Background(), f.config())
	must(t, err)
	defer s.Close()

	n := fixtureLineCount(t)
	collect(t, s, 3+3+n) // 3 lines from each crash, then the whole fixture
	eventually(t, "healthy after recovery", func() bool { return s.Health().State == source.StateHealthy })
	if f.runs() != 3 {
		t.Errorf("runs = %d, want 3", f.runs())
	}

	var exits, gaps int
	for _, r := range f.logRecords() {
		switch r["msg"] {
		case "eslogger exited":
			exits++
			if r["exit"] != "exit status 3" || r["reason"] != string(source.ReasonExited) {
				t.Errorf("exit log = %v", r)
			}
		case "eslogger restarting":
			gaps++
			if _, ok := r["gap"]; !ok {
				t.Errorf("restart log has no gap: %v", r)
			}
		}
	}
	if exits != 2 || gaps != 2 {
		t.Errorf("logged %d exits and %d restart gaps, want 2 and 2", exits, gaps)
	}
}

func TestBackoffDoublesToTheCap(t *testing.T) {
	f := newFake(t, []string{"crash"}, nil)
	s, err := Start(context.Background(), f.config())
	must(t, err)
	eventually(t, "six runs", func() bool { return f.runs() >= 6 })
	must(t, s.Close())

	var delays []time.Duration
	for _, r := range f.logRecords() {
		if r["msg"] == "eslogger restart scheduled" {
			delays = append(delays, time.Duration(r["in"].(float64)))
		}
	}
	want := []time.Duration{10, 20, 40, 40, 40}
	if len(delays) < len(want) {
		t.Fatalf("delays = %v", delays)
	}
	for i, w := range want {
		if delays[i] != w*time.Millisecond {
			t.Errorf("delay %d = %v, want %v (all: %v)", i, delays[i], w*time.Millisecond, delays)
		}
	}
}

func TestStableRunResetsBackoff(t *testing.T) {
	f := newFake(t, []string{"crash"}, nil)
	cfg := f.config()
	cfg.StableAfter = time.Nanosecond // every run counts as stable
	s, err := Start(context.Background(), cfg)
	must(t, err)
	eventually(t, "four runs", func() bool { return f.runs() >= 4 })
	must(t, s.Close())
	for _, r := range f.logRecords() {
		if r["msg"] == "eslogger restart scheduled" && time.Duration(r["in"].(float64)) != 10*time.Millisecond {
			t.Errorf("delay after a stable run = %v, want the minimum", time.Duration(r["in"].(float64)))
		}
	}
}

func TestKeepDropsLinesBeforeDecoding(t *testing.T) {
	f := newFake(t, []string{"stream"}, nil)
	cfg := f.config()
	var seen int
	var mu sync.Mutex
	cfg.Keep = func(line []byte) bool {
		mu.Lock()
		seen++
		mu.Unlock()
		return bytes.Contains(line, []byte("wallet.dat"))
	}
	s, err := Start(context.Background(), cfg)
	must(t, err)
	defer s.Close()

	eventually(t, "every line offered to Keep", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return seen == fixtureLineCount(t)
	})
	eventually(t, "kept lines delivered", func() bool { return s.Health().Delivered > 0 })
	h := s.Health()
	if h.Delivered >= uint64(fixtureLineCount(t)) || h.Dropped != 0 {
		t.Errorf("Keep didn't filter: %+v", h)
	}
	for len(s.Events()) > 0 {
		if e := <-s.Events(); !strings.Contains(strings.Join(e.Paths(), " ")+e.File.Path, "wallet") && e.Target == nil {
			t.Errorf("unkept event delivered: %+v", e)
		}
	}
}

func TestUndecodableLineDegrades(t *testing.T) {
	good, err := os.ReadFile(filepath.Join(fixtureRoot, "27.2.1", "events.jsonl"))
	must(t, err)
	lines := bytes.SplitN(good, []byte("\n"), 3)
	// eslogger ends every line with a newline; without one the reader
	// rightly waits for the rest of the line.
	fixture := append(bytes.Join([][]byte{lines[0], []byte(`{"event":{"open":{}}}`), lines[1]}, []byte("\n")), '\n')

	f := newFake(t, []string{"stream"}, fixture)
	s, err := Start(context.Background(), f.config())
	must(t, err)
	defer s.Close()
	got := collect(t, s, 2)
	if got[0].Seq != 1 || got[1].Seq != 2 {
		t.Errorf("Seq after a dropped line: %d, %d", got[0].Seq, got[1].Seq)
	}
	eventually(t, "degraded", func() bool { return s.Health().Reason == source.ReasonDecodeError })
	h := s.Health()
	if h.State != source.StateDegraded || h.Dropped != 1 || !strings.Contains(h.Detail, "1 line(s) dropped") {
		t.Errorf("Health() = %+v", h)
	}
	if !h.State.Protecting() {
		t.Error("degraded source should still count as protecting")
	}
}

func TestOverlongLineIsDroppedAndReadingContinues(t *testing.T) {
	good, err := os.ReadFile(filepath.Join(fixtureRoot, "27.2.1", "events.jsonl"))
	must(t, err)
	first, _, _ := bytes.Cut(good, []byte("\n"))
	huge := append([]byte(`{"x":"`), bytes.Repeat([]byte("a"), maxLineBytes+10)...)
	fixture := append(bytes.Join([][]byte{huge, first}, []byte("\n")), '\n')

	f := newFake(t, []string{"stream"}, fixture)
	s, err := Start(context.Background(), f.config())
	must(t, err)
	defer s.Close()
	got := collect(t, s, 1)
	if got[0].Seq != 1 {
		t.Errorf("Seq = %d", got[0].Seq)
	}
	if h := s.Health(); h.Dropped != 1 || !strings.Contains(h.Detail, "longer than 4 MiB") {
		t.Errorf("Health() = %+v", h)
	}
}

func TestStartRejectsRelativePath(t *testing.T) {
	for _, p := range []string{"eslogger", "./eslogger", "bin/eslogger"} {
		if _, err := Start(context.Background(), Config{Path: p}); err == nil {
			t.Errorf("Start(%q): want error", p)
		}
	}
}

func TestMissingBinaryReportsAndRetries(t *testing.T) {
	f := newFake(t, []string{"stream"}, nil)
	cfg := f.config()
	cfg.Path = filepath.Join(f.dir, "no-such-eslogger")
	s, err := Start(context.Background(), cfg)
	must(t, err)
	defer s.Close()
	eventually(t, "degraded after failed start", func() bool { return s.Health().Reason == source.ReasonExited })
	if d := s.Health().Detail; !strings.Contains(d, "failed to start") {
		t.Errorf("Detail = %q", d)
	}
}

func TestDefaults(t *testing.T) {
	c := Config{MinBackoff: time.Minute, MaxBackoff: time.Second}.withDefaults()
	if c.Path != DefaultPath || len(c.Events) != len(event.Ops())-1 || slices.Contains(c.Events, event.OpClose) || c.Logger == nil ||
		c.StableAfter != DefaultStableAfter || c.StartGrace != DefaultStartGrace ||
		c.StopTimeout != DefaultStopTimeout || c.Buffer != DefaultBuffer {
		t.Errorf("defaults = %+v", c)
	}
	if c.MaxBackoff != c.MinBackoff {
		t.Errorf("MaxBackoff below MinBackoff not raised: %v < %v", c.MaxBackoff, c.MinBackoff)
	}
	d := Config{}.withDefaults()
	if d.MinBackoff != DefaultMinBackoff || d.MaxBackoff != DefaultMaxBackoff {
		t.Errorf("backoff defaults = %v, %v", d.MinBackoff, d.MaxBackoff)
	}
}

func TestDetailIsBounded(t *testing.T) {
	r := runResult{stderr: strings.Repeat("x", 5000)}
	if d := r.detail(); len(d) > maxDetailBytes+len("…") {
		t.Errorf("detail is %d bytes", len(d))
	}
	if d := (runResult{}).detail(); d != "exit status 0" {
		t.Errorf("empty detail = %q", d)
	}
}

func TestLimitedBufferKeepsTheStart(t *testing.T) {
	b := &limitedBuffer{max: 4}
	n, err := b.Write([]byte("abcdef"))
	if n != 6 || err != nil || b.String() != "abcd" {
		t.Errorf("Write = %d, %v; buffer %q", n, err, b.String())
	}
	_, _ = b.Write([]byte("gh"))
	if b.String() != "abcd" {
		t.Errorf("buffer grew past max: %q", b.String())
	}
}

// The limit can be crossed in a full read buffer (a line far over 4 MiB) or
// only by the final newline-ending piece (a line just over). Both must drop.
func TestOverlongLineBoundaries(t *testing.T) {
	good, err := os.ReadFile(filepath.Join(fixtureRoot, "27.2.1", "events.jsonl"))
	must(t, err)
	first, _, _ := bytes.Cut(good, []byte("\n"))
	for _, extra := range []int{1, 300_000} {
		t.Run(strconv.Itoa(extra), func(t *testing.T) {
			huge := append([]byte(`{"x":"`), bytes.Repeat([]byte("a"), maxLineBytes+extra)...)
			fixture := append(bytes.Join([][]byte{huge, first}, []byte("\n")), '\n')
			f := newFake(t, []string{"stream"}, fixture)
			s, err := Start(context.Background(), f.config())
			must(t, err)
			defer s.Close()
			collect(t, s, 1)
			if h := s.Health(); h.Dropped != 1 || !strings.Contains(h.Detail, "longer than 4 MiB") {
				t.Errorf("Health() = %+v", h)
			}
		})
	}
}

// A gap in the numbers means macOS lost events, and one could have been on a
// bait. The prefilter mustn't hide it by dropping the lines around it.
func TestLostEventsDegrade(t *testing.T) {
	recorded, err := os.ReadFile(filepath.Join(fixtureRoot, "27.2.1", "events.jsonl"))
	must(t, err)
	n := fixtureLineCount(t)
	lines := numbered(recorded, func(i int) int {
		switch {
		case i < 10:
			return i
		case i < 20:
			return i + 7
		}
		return i + 7 + 100
	})
	f := newFake(t, []string{"stream"}, lines)
	cfg := f.config()
	var seen atomic.Int64
	cfg.Keep = func([]byte) bool { seen.Add(1); return false }
	s, err := Start(context.Background(), cfg)
	must(t, err)
	defer s.Close()
	eventually(t, "all lines read", func() bool { return seen.Load() == int64(n) })
	h := s.Health()
	if h.State != source.StateDegraded || h.Reason != source.ReasonDropped || h.Dropped != 107 || !strings.Contains(h.Detail, "107 event(s) lost") {
		t.Errorf("Health() = %+v", h)
	}
	if c := strings.Count(f.logs.String(), "macOS lost events"); c != 1 {
		t.Errorf("%d warnings for two gaps close together", c)
	}
}

// The state passes, the count stays.
func TestLostEventsAreShownForAWhile(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &Source{log: slog.New(slog.DiscardHandler), health: source.Health{State: source.StateHealthy}}
		s.lost(3)
		time.Sleep(lossShownFor / 2)
		s.markHealthy()
		if h := s.Health(); h.State != source.StateDegraded {
			t.Errorf("half-way: %+v", h)
		}
		s.lost(2)
		time.Sleep(lossShownFor - time.Second)
		s.markHealthy()
		if h := s.Health(); h.State != source.StateDegraded || h.Dropped != 5 {
			t.Errorf("after another loss: %+v", h)
		}
		time.Sleep(time.Second)
		s.markHealthy()
		if h := s.Health(); h.State != source.StateHealthy || h.Dropped != 5 {
			t.Errorf("afterwards: %+v", h)
		}

		// A format change needs fixing, so it isn't replaced by a passing state.
		s.drop("strange line")
		s.lost(1)
		if h := s.Health(); h.Reason != source.ReasonDecodeError || h.Dropped != 7 {
			t.Errorf("with a decode error: %+v", h)
		}
	})
}

func TestSequence(t *testing.T) {
	line := func(n string) []byte {
		return []byte(`{"seq_num":1,"global_seq_num":` + n + `,"x":"\"global_seq_num\":99"}`)
	}
	var s sequence
	for _, tc := range []struct {
		line []byte
		skip uint64
		want uint64
	}{
		{line("5"), 0, 0}, // the first one says nothing
		{line("6"), 0, 0},
		{line("9"), 0, 2},
		{line("9"), 0, 0},
		{line("3"), 0, 0}, // backwards
		{line("4"), 0, 0},
		{line("8"), 2, 1}, // two of the three were skipped by us
		{line("10"), 0, 1},
		{line("11"), 3, 0},
		{line("12"), 0, 0},
		{[]byte(`{"event":{}}`), 0, 0},
		{line("14"), 0, 1}, // the line without a number doesn't hide it
		{line("99999999999999999999"), 0, 0},
		{line(`"15"`), 0, 0},
		{line("15"), 0, 0},
	} {
		s.skipped += tc.skip
		if got := s.lost(tc.line); got != tc.want {
			t.Errorf("%s: lost %d, want %d", tc.line, got, tc.want)
		}
	}
	// Every recorded macOS version has the number.
	for _, v := range []string{"15.8.2", "26.7.2", "27.2.1"} {
		b, err := os.ReadFile(filepath.Join(fixtureRoot, v, "events.jsonl"))
		must(t, err)
		for l := range bytes.Lines(b) {
			var m struct {
				N uint64 `json:"global_seq_num"`
			}
			must(t, json.Unmarshal(l, &m))
			if n, ok := number(l, globalSeqKey); !ok || n != m.N {
				t.Fatalf("%s: read %d, %v, want %d", v, n, ok, m.N)
			}
		}
	}
}

// A line that is too long is one event, counted once.
func TestOverlongLineIsNotAlsoAGap(t *testing.T) {
	var b bytes.Buffer
	for i := range 3 {
		pad := 0
		if i == 1 {
			pad = maxLineBytes
		}
		fmt.Fprintf(&b, `{"global_seq_num":%d,"pad":"%s"}`+"\n", i, strings.Repeat("x", pad))
	}
	s := &Source{log: slog.New(slog.DiscardHandler), cfg: Config{Keep: func([]byte) bool { return false }}}
	s.readLines(t.Context(), &b)
	if h := s.Health(); h.Dropped != 1 {
		t.Errorf("Health() = %+v", h)
	}
}

// Handle sees each event before Keep sees the next line, and decides what is
// delivered. A panic in it costs one line.
func TestHandleRunsBetweenLines(t *testing.T) {
	f := newFake(t, []string{"stream"}, nil)
	n := fixtureLineCount(t)
	var mu sync.Mutex
	var kept, handled int
	cfg := f.config()
	cfg.Keep = func([]byte) bool {
		mu.Lock()
		defer mu.Unlock()
		if kept != handled {
			t.Errorf("line %d was looked at before event %d was handled", kept+1, handled+1)
		}
		kept++
		return true
	}
	cfg.Handle = func(e event.Event) bool {
		mu.Lock()
		defer mu.Unlock()
		handled++
		if handled == 2 {
			panic("crafted")
		}
		return handled == n
	}
	s, err := Start(context.Background(), cfg)
	must(t, err)
	defer s.Close()
	if got := collect(t, s, 1); got[0].Seq != uint64(n) {
		t.Errorf("delivered %+v", got)
	}
	eventually(t, "all counted", func() bool { return s.Health().Delivered == uint64(n-1) })
	if h := s.Health(); h.Dropped != 1 || h.State != source.StateDegraded || !strings.Contains(f.logs.String(), "crafted") {
		t.Errorf("Health() = %+v", h)
	}
}
