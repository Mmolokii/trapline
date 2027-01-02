package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/policy"
	"github.com/Mmolokii/trapline/internal/respond"
)

var t0 = time.Date(2026, 12, 26, 12, 0, 0, 123456000, time.UTC)

func incident(id string) detect.Incident {
	return detect.Incident{
		V: 1, ID: id, Time: t0, Category: "wallet", Decoy: "exodus", Severity: "freeze",
		Bait: "/Users/test/seed.seco", Origin: "/Users/test/origin", Kind: "copy", Op: "clone", DestPath: "/private/tmp/x",
		Process:     event.Process{PID: 42, PIDVersion: 7, Executable: "/private/tmp/evil", SigningID: "a.out", SignatureValid: true},
		Responsible: &detect.Ancestor{PID: 40, Name: "App"},
		Ancestry:    []detect.Ancestor{{PID: 41, Name: "sh", Start: t0}},
		Target:      &event.Process{PID: 39, PIDVersion: 2}, Related: "i0",
	}
}

func testFiles(t *testing.T) Files {
	t.Helper()
	return Files{Path: filepath.Join(t.TempDir(), "log", "audit.jsonl"), MaxSize: 1 << 20, Keep: 3, Owner: os.Getuid()}
}

func open(t *testing.T, f Files) *Log {
	t.Helper()
	l, err := f.Open(slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func add(t *testing.T, l *Log, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if err := l.Append(NewDetection(incident(id), policy.Decision{Action: policy.ActionFreeze})); err != nil {
			t.Fatal(err)
		}
	}
}

func ids(t *testing.T, f Files) (string, int) {
	t.Helper()
	var out []string
	skipped, err := f.Read(func(r Record, _ []byte) error { out = append(out, r.ID); return nil })
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(out, " "), skipped
}

func want(t *testing.T, f Files, wantIDs string, wantSkipped int) {
	t.Helper()
	if got, skipped := ids(t, f); got != wantIDs || skipped != wantSkipped {
		t.Errorf("read %q, %d skipped; want %q, %d", got, skipped, wantIDs, wantSkipped)
	}
}

func appendRaw(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

func TestRecordsRoundTrip(t *testing.T) {
	f := testFiles(t)
	l := open(t, f)
	inc := incident("i1")
	inc.Received = t0.Add(9250 * time.Microsecond)
	d := policy.Decision{Action: policy.ActionFreeze, Mode: config.ModeEnforcing, Severity: policy.SeverityFreeze, Reason: "why"}
	o := respond.Outcome{
		Action: "freeze", Process: event.Process{PID: 41, PIDVersion: 3, SigningID: "parent"},
		Status: respond.StatusDone, Method: respond.MethodSuspend, At: t0.Add(12345 * time.Microsecond), Reason: "note",
		Began: t0.Add(10845 * time.Microsecond),
	}
	for _, r := range []Record{NewDetection(inc, d), NewAction(inc, o)} {
		if err := l.Append(r); err != nil {
			t.Fatal(err)
		}
	}
	var got []Record
	if _, err := f.Read(func(r Record, line []byte) error {
		if !json.Valid(line) || bytes.ContainsRune(line, '\n') {
			t.Errorf("not one line of JSON: %q", line)
		}
		got = append(got, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	wantRecs := []Record{
		{
			V: 1, Time: t0, Kind: KindDetection, ID: "i1", Category: "wallet", Decoy: "exodus", Bait: "/Users/test/seed.seco",
			Process: inc.Process, Decision: &d,
			Detection: &Detection{Kind: "copy", Op: "clone", DestPath: "/private/tmp/x", Origin: "/Users/test/origin", Responsible: inc.Responsible, Ancestry: inc.Ancestry, Target: inc.Target, Related: "i0"},
		},
		{
			V: 1, Time: o.At, Kind: KindAction, ID: "i1", Category: "wallet", Decoy: "exodus", Bait: "/Users/test/seed.seco",
			Process: o.Process,
			Action:  &Action{Type: "freeze", Status: "done", Method: "pid_suspend", Reason: "note", LatencyMS: 12.345, DeliveryMS: 9.25, ActMS: 1.5},
		},
	}
	if !reflect.DeepEqual(got, wantRecs) {
		t.Errorf("got  %+v\nwant %+v", got, wantRecs)
	}
}

// TestUnknownTimesAreLeftOut: a recording has no delivery time, and a resume
// no start.
func TestUnknownTimesAreLeftOut(t *testing.T) {
	b, err := json.Marshal(NewAction(incident("i1"), respond.Outcome{Action: "resume", Status: respond.StatusDone, At: t0.Add(time.Second)}))
	if err != nil {
		t.Fatal(err)
	}
	if s := string(b); strings.Contains(s, "delivery_ms") || strings.Contains(s, "act_ms") || !strings.Contains(s, `"latency_ms":1000`) {
		t.Errorf("%s", s)
	}
}

// A user's request is tied to its incident, has no times, and ends the
// freeze for a daemon that restarts.
func TestRequested(t *testing.T) {
	inc := incident("i1")
	p := event.Process{PID: 42, PIDVersion: 7, Executable: "/private/tmp/evil"}
	frozen := NewAction(inc, respond.Outcome{Action: "freeze", Status: respond.StatusDone, Process: p, At: t0})
	r := NewRequested(NewDetection(inc, policy.Decision{}), respond.Outcome{
		Action: "resume", Status: respond.StatusDone, Method: respond.MethodSuspend, Process: p, At: t0.Add(time.Hour), Reason: "note",
	})
	want := Record{
		V: 1, Time: t0.Add(time.Hour), Kind: KindAction, ID: "i1", Category: inc.Category, Decoy: inc.Decoy, Bait: inc.Bait, Process: p,
		Action: &Action{Type: "resume", Status: respond.StatusDone, Method: respond.MethodSuspend, Reason: "note", Requested: true},
	}
	if !reflect.DeepEqual(r, want) {
		t.Errorf("got  %+v\nwant %+v", r, want)
	}
	if b, err := json.Marshal(r); err != nil || strings.Contains(string(b), "_ms") || !strings.Contains(string(b), `"requested":true`) {
		t.Errorf("%s, %v", b, err)
	}
	f := testFiles(t)
	l := open(t, f)
	for i, rec := range []Record{frozen, r} {
		if err := l.Append(rec); err != nil {
			t.Fatal(err)
		}
		if got, err := f.Frozen(); err != nil || len(got) != 1-i {
			t.Errorf("after %s: %v, %v", rec.Action.Type, got, err)
		}
	}
}

func TestFilesArePrivate(t *testing.T) {
	f := testFiles(t)
	f.MaxSize = 1
	add(t, open(t, f), "a", "b")
	for _, p := range []string{f.Path, f.Path + ".1"} {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode() != 0o600 {
			t.Errorf("%s: mode %v, err %v; want 0600", p, fi.Mode(), err)
		}
	}
	if d := Default(); d.Owner != 0 || d.Path != "/Library/Logs/Trapline/audit.jsonl" || d.Keep < 1 || d.MaxSize < 1<<20 {
		t.Errorf("Default() = %+v", d)
	}
}

func TestAppendContinuesAnExistingLog(t *testing.T) {
	f := testFiles(t)
	l := open(t, f)
	add(t, l, "a")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	add(t, open(t, f), "b")
	want(t, f, "a b", 0)
	if b, _ := os.ReadFile(f.Path); bytes.Contains(b, []byte("\n\n")) {
		t.Error("blank line in the log")
	}
}

// A line cut off by a crash costs only itself, wherever it was cut.
func TestCutLine(t *testing.T) {
	line, err := encode(NewDetection(incident("cut"), policy.Decision{}))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{1, len(line) / 2, len(line) - 2} {
		f := testFiles(t)
		l := open(t, f)
		add(t, l, "a", "b")
		_ = l.Close()
		appendRaw(t, f.Path, string(line[:n]))
		want(t, f, "a b", 1)
		add(t, open(t, f), "c", "d")
		want(t, f, "a b c d", 1)
	}
	// Only the newline is missing: the record is whole.
	f := testFiles(t)
	_ = open(t, f).Close()
	appendRaw(t, f.Path, string(line[:len(line)-1]))
	want(t, f, "cut", 0)
	add(t, open(t, f), "e")
	want(t, f, "cut e", 0)
}

func TestReadSkipsWhatItCannotRead(t *testing.T) {
	f := testFiles(t)
	add(t, open(t, f), "a")
	appendRaw(t, f.Path, "\x00\x00\x00\n\n"+`{"v":2,"id":"future"}`+"\n[]\n")
	add(t, open(t, f), "b")
	want(t, f, "a b", 3)
}

func TestRotation(t *testing.T) {
	line, _ := encode(NewDetection(incident("1"), policy.Decision{Action: policy.ActionFreeze}))
	f := testFiles(t)
	f.MaxSize = int64(2 * len(line)) // exactly two records fit
	l := open(t, f)
	for i, w := range []string{"1", "1 2", "1 2 3", "1 2 3 4", "1 2 3 4 5", "1 2 3 4 5 6", "1 2 3 4 5 6 7", "1 2 3 4 5 6 7 8", "3 4 5 6 7 8 9"} {
		add(t, l, fmt.Sprint(i+1))
		want(t, f, w, 0)
	}
	names, _ := filepath.Glob(f.Path + "*")
	if len(names) != 4 {
		t.Errorf("files kept: %v", names)
	}
	for _, n := range names {
		if fi, _ := os.Stat(n); fi.Size() > f.MaxSize {
			t.Errorf("%s is %d bytes, more than %d", n, fi.Size(), f.MaxSize)
		}
	}
	// A reopened log knows how full its file is.
	_ = l.Close()
	l = open(t, f)
	add(t, l, "0")
	if _, err := os.Stat(f.Path); err != nil || l.size != f.MaxSize {
		t.Errorf("size after reopening = %d, %v", l.size, err)
	}
}

func TestRecordLargerThanAFile(t *testing.T) {
	f := testFiles(t)
	f.MaxSize = 10
	add(t, open(t, f), "a", "b")
	want(t, f, "a b", 0)
	if _, err := os.Stat(f.Path + ".2"); !errors.Is(err, fs.ErrNotExist) {
		t.Error("an empty file was rotated")
	}
}

// A crash between two renames leaves a gap. Nothing is dropped because of it.
func TestRotationAfterAnInterruptedOne(t *testing.T) {
	for gap := 0; gap <= 3; gap++ {
		f := testFiles(t)
		f.MaxSize = 1
		l := open(t, f)
		add(t, l, "1", "2", "3", "4") // .3 .2 .1 live
		_ = l.Close()
		if err := os.Remove(f.name(gap)); err != nil {
			t.Fatal(err)
		}
		left, _ := ids(t, f)
		add(t, open(t, f), "5")
		want(t, f, left+" 5", 0)
	}
}

// If rotation fails, records keep going to the old file, and rotation is
// tried again.
func TestRotationFailure(t *testing.T) {
	f := testFiles(t)
	f.MaxSize = 1
	var logged bytes.Buffer
	l, err := f.Open(slog.New(slog.NewTextHandler(&logged, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	add(t, l, "a")
	// The new file can't be opened while the directory is unsafe.
	dir := filepath.Dir(f.Path)
	_ = os.Chmod(dir, 0o777)
	add(t, l, "b", "c")
	if !strings.Contains(logged.String(), "couldn't rotate") {
		t.Errorf("not logged: %q", logged.String())
	}
	_ = os.Chmod(dir, 0o755)
	want(t, f, "a b c", 0)
	add(t, l, "d")
	want(t, f, "a b c d", 0)
	if fi, err := os.Stat(f.Path); err != nil || fi.Size() != l.size {
		t.Errorf("rotation wasn't retried: %v", err)
	}
}

// Whenever a rotation happens while a reader opens the files, the reader
// sees every record once.
func TestReadDuringRotation(t *testing.T) {
	f := testFiles(t)
	f.MaxSize, f.Keep = 1, 40
	l := open(t, f)
	add(t, l, "0")
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 1; i <= 30; i++ {
			_ = l.Append(NewDetection(incident(fmt.Sprint(i)), policy.Decision{}))
		}
	}()
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
		}
		got, skipped := ids(t, f)
		n := len(strings.Fields(got))
		var expect []string
		for i := range n {
			expect = append(expect, fmt.Sprint(i))
		}
		if got != strings.Join(expect, " ") || skipped > 1 {
			t.Fatalf("read %q, %d skipped", got, skipped)
		}
	}
}

// Any number of rotations can happen between opening two of the files.
func TestReadDuringSeveralRotations(t *testing.T) {
	for rotations := 1; rotations <= 4; rotations++ {
		for at := 0; at <= 3; at++ {
			f := testFiles(t)
			f.MaxSize, f.Keep = 1, 20
			l := open(t, f)
			add(t, l, "0", "1", "2", "3")
			next, opened := 4, 0
			files, err := f.openAll(func(path string, owner int, write bool) (*os.File, error) {
				if opened == at {
					for range rotations {
						add(t, l, fmt.Sprint(next))
						next++
					}
				}
				opened++
				return openTrusted(path, owner, write)
			})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for i := len(files) - 1; i >= 0; i-- {
				_, _ = readLines(files[i], func(r Record, _ []byte) error { got = append(got, r.ID); return nil })
				_ = files[i].Close()
			}
			var expect []string
			for i := range next {
				expect = append(expect, fmt.Sprint(i))
			}
			if !slices.Equal(got, expect) {
				t.Errorf("%d rotations before open %d: read %v", rotations, at, got)
			}
		}
	}
}

// A log that never holds still is an error, not a jumbled answer.
func TestReadGivesUp(t *testing.T) {
	f := testFiles(t)
	f.MaxSize, f.Keep = 1, 2
	l := open(t, f)
	add(t, l, "0")
	opened := 0
	files, err := f.openAll(func(path string, owner int, write bool) (*os.File, error) {
		if path == f.name(1) {
			add(t, l, "x")
		}
		opened++
		return openTrusted(path, owner, write)
	})
	if !errors.Is(err, errKeepsRotating) || files != nil || opened != 3*openAttempts {
		t.Errorf("%d files, %v after %d opens", len(files), err, opened)
	}
}

func TestConcurrentAppends(t *testing.T) {
	f := testFiles(t)
	l := open(t, f)
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() { _ = l.Append(NewDetection(incident(fmt.Sprint(i)), policy.Decision{})) })
	}
	wg.Wait()
	got, skipped := ids(t, f)
	if len(strings.Fields(got)) != 20 || skipped != 0 {
		t.Errorf("read %q, %d skipped", got, skipped)
	}
}

// An attacker's file name can't forge a line or reach the terminal.
func TestHostileNames(t *testing.T) {
	f := testFiles(t)
	l := open(t, f)
	evil := "/tmp/a\n{\"v\":1}\x1b[2J\x7f\u009b31m\u202egnp.\U000e0001<é>\""
	inc := incident("a")
	inc.Process.Executable = evil
	if err := l.Append(NewDetection(inc, policy.Decision{})); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(f.Path)
	if bytes.Count(raw, []byte{'\n'}) != 1 {
		t.Errorf("more than one line: %q", raw)
	}
	for _, bad := range []string{"\x1b", "\x7f", "\u009b", "\u202e", "\U000e0001"} {
		if bytes.Contains(raw, []byte(bad)) {
			t.Errorf("%q written as is", bad)
		}
	}
	if !bytes.Contains(raw, []byte("<é>")) {
		t.Errorf("printable characters escaped: %s", raw)
	}
	_, err := f.Read(func(r Record, _ []byte) error {
		if r.Process.Executable != evil {
			t.Errorf("read back %q", r.Process.Executable)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestReadErrors(t *testing.T) {
	f := testFiles(t)
	if _, err := f.Read(nil); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("no log: %v", err)
	}
	add(t, open(t, f), "a", "b")
	stop := errors.New("stop")
	n := 0
	if _, err := f.Read(func(Record, []byte) error { n++; return stop }); !errors.Is(err, stop) || n != 1 {
		t.Errorf("visit error: %v after %d records", err, n)
	}
}

func BenchmarkAppend(b *testing.B) {
	l, err := Files{Path: filepath.Join(b.TempDir(), "log", "audit.jsonl"), MaxSize: 10 << 20, Keep: 5, Owner: os.Getuid()}.Open(slog.New(slog.DiscardHandler))
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	r := NewDetection(incident("0123456789abcdef0123456789abcdef"), policy.Decision{Action: policy.ActionFreeze})
	for b.Loop() {
		if err := l.Append(r); err != nil {
			b.Fatal(err)
		}
	}
}

func TestFrozen(t *testing.T) {
	f := testFiles(t)
	if got, err := f.Frozen(); len(got) != 0 || err != nil {
		t.Errorf("without a log: %v, %v", got, err)
	}
	l := open(t, f)
	at := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	act := func(id, action string, status respond.Status, pid int, version uint32) {
		t.Helper()
		at = at.Add(time.Second)
		o := respond.Outcome{Action: action, Status: status, Process: event.Process{PID: pid, PIDVersion: version}, At: at}
		if err := l.Append(NewAction(incident(id), o)); err != nil {
			t.Fatal(err)
		}
	}
	const done = respond.StatusDone
	act("stays", "freeze", done, 1, 1)
	act("resumed", "freeze", done, 2, 1)
	act("resumed", "resume", done, 2, 1)
	act("killed", "freeze", done, 3, 1)
	act("killed", "kill", done, 3, 1)
	act("failed", "freeze", respond.StatusFailed, 4, 1)
	act("not resumed", "freeze", done, 5, 1)
	act("not resumed", "resume", respond.StatusFailed, 5, 1)
	act("exited", "freeze", done, 6, 1)
	act("exited", "kill", respond.StatusExited, 6, 1)
	act("tamper", "freeze", done, 1, 1) // woken and frozen again
	act("tamper", "freeze", respond.StatusAlready, 1, 1)
	act("same pid", "freeze", done, 1, 2)
	act("again", "freeze", done, 2, 1) // after it was resumed
	if err := l.Append(NewDetection(incident("detection"), policy.Decision{})); err != nil {
		t.Fatal(err)
	}
	got, err := f.Frozen()
	var ids []string
	for _, r := range got {
		ids = append(ids, r.ID)
	}
	if err != nil || strings.Join(ids, ",") != "stays,again,not resumed,same pid" {
		t.Errorf("Frozen() = %v, %v", ids, err)
	}
}
