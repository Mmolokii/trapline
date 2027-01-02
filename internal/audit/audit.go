// Package audit keeps Trapline's forensic log: one JSON object per line, one
// line per detection and per action, flushed to disk before Append returns
// (ADR 0006).
//
// A crash can cut off only the line being written. The next Append starts on
// a new line, so nothing after the cut is lost, and Read skips the cut line
// and counts it.
package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/logfile"
	"github.com/Mmolokii/trapline/internal/policy"
	"github.com/Mmolokii/trapline/internal/respond"
)

// Kind is what a record is about.
type Kind string

// The kinds of record.
const (
	KindDetection Kind = "detection"
	KindAction    Kind = "action"
)

// Record is one line of the log. An action repeats what was touched and by
// whom, so every line can be read on its own; ID ties it to its detection.
type Record struct {
	V int `json:"v"`
	// Time is when the kernel saw the touch, or when the action's result was
	// confirmed.
	Time     time.Time `json:"time"`
	Kind     Kind      `json:"kind"`
	ID       string    `json:"id"`
	Category string    `json:"category"`
	Decoy    string    `json:"decoy"`
	Bait     string    `json:"bait"`
	// Process is the offender or, for an action, the process acted on, which
	// can be one of the offender's ancestors.
	Process   event.Process    `json:"process"`
	Detection *Detection       `json:"detection,omitempty"`
	Decision  *policy.Decision `json:"decision,omitempty"`
	Action    *Action          `json:"action,omitempty"`
}

// Detection is the part only a detection has.
type Detection struct {
	Kind        string            `json:"kind"`
	Op          string            `json:"op"`
	DestPath    string            `json:"dest_path,omitempty"`
	Origin      string            `json:"origin,omitempty"`
	Responsible *detect.Ancestor  `json:"responsible,omitempty"`
	Ancestry    []detect.Ancestor `json:"ancestry"`
	// Target is the frozen process someone tried to wake, and Related the
	// incident it was frozen for.
	Target  *event.Process `json:"target,omitempty"`
	Related string         `json:"related,omitempty"`
}

// Action is the part only an action has.
type Action struct {
	Type   string         `json:"type"`
	Status respond.Status `json:"status"`
	Method respond.Method `json:"method,omitempty"`
	Reason string         `json:"reason,omitempty"`
	// Requested means that a user asked for it (trapline resume or kill).
	// Otherwise Trapline decided it, and the times below are there.
	Requested bool `json:"requested,omitempty"`
	// LatencyMS is the time from the touch to the confirmed result.
	LatencyMS float64 `json:"latency_ms,omitempty"`
	// DeliveryMS is the part of it before Trapline read the event, and
	// ActMS the part the action itself took. The rest went to deciding and
	// to waiting for other incidents. Left out when not known.
	DeliveryMS float64 `json:"delivery_ms,omitempty"`
	ActMS      float64 `json:"act_ms,omitempty"`
}

// NewDetection is the record of a detection and what the policy decided.
func NewDetection(inc detect.Incident, d policy.Decision) Record {
	r := head(inc, KindDetection)
	r.Time, r.Process, r.Decision = inc.Time, inc.Process, &d
	r.Detection = &Detection{
		Kind: inc.Kind, Op: inc.Op, DestPath: inc.DestPath, Origin: inc.Origin,
		Responsible: inc.Responsible, Ancestry: inc.Ancestry, Target: inc.Target, Related: inc.Related,
	}
	return r
}

// NewAction is the record of one action taken because of an incident.
func NewAction(inc detect.Incident, o respond.Outcome) Record {
	r := head(inc, KindAction)
	r.Time, r.Process = o.At, o.Process
	r.Action = &Action{
		Type: o.Action, Status: o.Status, Method: o.Method, Reason: o.Reason,
		LatencyMS: millis(inc.Time, o.At),
	}
	if !inc.Received.IsZero() {
		r.Action.DeliveryMS = millis(inc.Time, inc.Received)
	}
	if !o.Began.IsZero() {
		r.Action.ActMS = millis(o.Began, o.At)
	}
	return r
}

// NewRequested is the record of one action that a user asked for, because of
// the incident that of is about.
func NewRequested(of Record, o respond.Outcome) Record {
	return Record{
		V: 1, Time: o.At, Kind: KindAction, ID: of.ID, Category: of.Category, Decoy: of.Decoy, Bait: of.Bait, Process: o.Process,
		Action: &Action{Type: o.Action, Status: o.Status, Method: o.Method, Reason: o.Reason, Requested: true},
	}
}

func millis(from, to time.Time) float64 { return float64(to.Sub(from).Microseconds()) / 1000 }

func head(inc detect.Incident, k Kind) Record {
	return Record{V: 1, Kind: k, ID: inc.ID, Category: inc.Category, Decoy: inc.Decoy, Bait: inc.Bait}
}

// Files says where the log is and how much of it is kept: Path itself, and
// up to Keep older files named Path.1 (the newest) to Path.Keep.
type Files struct {
	Path    string
	MaxSize int64 // a file is rotated before it would grow past this
	Keep    int
	Owner   int // the uid the files and their directory must belong to
}

// Default is the daemon's log: at most about 60 MB.
func Default() Files {
	return Files{Path: "/Library/Logs/Trapline/audit.jsonl", MaxSize: 10 << 20, Keep: 5, Owner: 0}
}

// ErrInsecure means someone other than the owner could have changed the log.
var ErrInsecure = errors.New("insecure audit log")

func (f Files) parts() logfile.Files {
	return logfile.Files{Path: f.Path, MaxSize: f.MaxSize, Keep: f.Keep}
}

func (f Files) name(i int) string { return f.parts().Part(i) }

// Log appends records. It is safe for concurrent use, but only one process
// may have the log open for writing.
type Log struct {
	files Files
	log   *slog.Logger
	sync  func(*os.File) error // (*os.File).Sync, except in tests

	mu   sync.Mutex
	f    *os.File
	size int64
	torn bool // the file doesn't end in a newline
	// dirSynced is false until the file's name is known to be on disk.
	dirSynced bool
}

// Open opens the log for appending, creating it and its directory if needed.
func (f Files) Open(log *slog.Logger) (*Log, error) {
	l := &Log{files: f, log: log, sync: (*os.File).Sync}
	if err := l.open(); err != nil {
		return nil, err
	}
	return l, nil
}

// open switches to the file at the log's path, creating it if needed. After
// an error l still has the file it had.
func (l *Log) open() error {
	// 0755 so that `trapline logs` can say it needs root instead of
	// reporting that there is no log. The files themselves are 0600.
	if err := os.MkdirAll(filepath.Dir(l.files.Path), 0o755); err != nil { //nolint:gosec // G301, see above
		return err
	}
	f, err := openTrusted(l.files.Path, l.files.Owner, true)
	if err != nil {
		return err
	}
	size, torn, err := tail(f)
	if err != nil {
		_ = f.Close()
		return err
	}
	if l.f != nil {
		_ = l.f.Close() // every record in it is already flushed
	}
	l.f, l.size, l.torn, l.dirSynced = f, size, torn, false
	return nil
}

// tail returns the file's size, and whether its last line was cut off.
func tail(f *os.File) (int64, bool, error) {
	fi, err := f.Stat()
	if err != nil || fi.Size() == 0 {
		return 0, false, err
	}
	var last [1]byte
	_, err = f.ReadAt(last[:], fi.Size()-1)
	return fi.Size(), last[0] != '\n', err
}

// Append writes r and flushes it to disk. After an error the record may be
// missing or incomplete, but the ones before and after it are not affected.
func (l *Log) Append(r Record) error {
	b, err := encode(r)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.prepare(int64(len(b))); err != nil {
		// A record in the wrong file is better than a lost one.
		l.log.Error("couldn't rotate or reopen the audit log; still writing to the old file", "err", err)
	}
	if l.torn {
		b = append([]byte{'\n'}, b...)
	}
	n, err := l.f.Write(b)
	l.size += int64(n)
	if err != nil {
		l.torn = l.torn || n > 0
		return fmt.Errorf("writing the audit log: %w", err)
	}
	l.torn = false
	if err := l.sync(l.f); err != nil {
		return fmt.Errorf("flushing the audit log: %w", err)
	}
	if !l.dirSynced {
		if err := l.syncDir(); err != nil {
			return fmt.Errorf("flushing the audit log's directory: %w", err)
		}
		l.dirSynced = true
	}
	return nil
}

// prepare makes sure the open file is the one at the log's path, which it
// isn't if someone moved or deleted that, and has room for n more bytes.
func (l *Log) prepare(n int64) error {
	at, err := os.Lstat(l.files.Path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	cur, errStat := l.f.Stat()
	if errStat != nil {
		return errStat
	}
	if err != nil || !os.SameFile(at, cur) {
		l.log.Warn("the audit log was moved or deleted; starting a new file", "path", l.files.Path)
		if err := l.open(); err != nil {
			return err
		}
	}
	if l.size > 0 && l.size+n > l.files.MaxSize {
		return l.rotate()
	}
	return nil
}

// Close closes the log.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}

// rotate moves the files along and starts a new one.
func (l *Log) rotate() error {
	if err := l.files.parts().Shift(); err != nil {
		return err
	}
	return l.open()
}

func (l *Log) syncDir() error {
	d, err := os.Open(filepath.Dir(l.files.Path))
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return l.sync(d)
}

func encode(r Record) ([]byte, error) {
	b, err := EncodeLine(r)
	if err != nil {
		return nil, fmt.Errorf("encoding an audit record: %w", err)
	}
	return b, nil
}

// EncodeLine returns v as one line of JSON. Characters that don't print are
// escaped: an attacker chooses their own file names, and must not be able to
// send commands to the terminal the line is shown in.
func EncodeLine(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	line := bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})
	out := make([]byte, 0, len(line)+1)
	for _, c := range string(line) {
		if unicode.IsPrint(c) {
			out = append(out, string(c)...)
			continue
		}
		for _, u := range utf16.AppendRune(nil, c) {
			out = fmt.Appendf(out, `\u%04x`, u)
		}
	}
	return append(out, '\n'), nil
}

// Read calls visit for every record, oldest first, with the line it came
// from. It returns how many lines it couldn't read: a crash leaves one. If
// there is no log the error is fs.ErrNotExist.
func (f Files) Read(visit func(r Record, line []byte) error) (skipped int, err error) {
	files, err := f.openAll(openTrusted)
	defer func() {
		for _, file := range files {
			_ = file.Close()
		}
	}()
	if err != nil {
		return 0, err
	}
	for i := len(files) - 1; i >= 0; i-- {
		n, err := readLines(files[i], visit)
		skipped += n
		if err != nil {
			return skipped, err
		}
	}
	return skipped, nil
}

// Frozen returns the freezes that nothing in the log has undone since, one
// for each process and in order: the first one, which names the incident.
// The processes may have gone in the meantime.
func (f Files) Frozen() ([]Record, error) {
	type process struct {
		pid        int
		pidversion uint32
	}
	var order []process
	frozen := map[process]Record{}
	_, err := f.Read(func(r Record, _ []byte) error {
		if r.Kind != KindAction || r.Action == nil {
			return nil
		}
		p := process{r.Process.PID, r.Process.PIDVersion}
		_, known := frozen[p]
		switch {
		case r.Action.Type == "freeze" && r.Action.Status == respond.StatusDone && !known:
			frozen[p] = r
			order = append(order, p)
		case r.Action.Type != "freeze" && r.Action.Status == respond.StatusDone, r.Action.Status == respond.StatusExited:
			delete(frozen, p)
		}
		return nil
	})
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	var out []Record
	for _, p := range order {
		if r, ok := frozen[p]; ok {
			out = append(out, r)
			delete(frozen, p) // it can be in order twice
		}
	}
	return out, err
}

var errKeepsRotating = errors.New("the audit log was rotated every time it was opened; try again")

const openAttempts = 100

// openAll opens the files, newest first. If a rotation moved any of them in
// the meantime it starts again, or records could be missing or out of order.
func (f Files) openAll(open opener) ([]*os.File, error) {
	for range openAttempts {
		files, same, err := f.tryOpenAll(open)
		if err == nil && same && len(files) > 0 {
			return files, nil
		}
		for _, file := range files {
			_ = file.Close()
		}
		if err != nil {
			return nil, err
		}
		if same {
			return nil, &fs.PathError{Op: "open", Path: f.Path, Err: fs.ErrNotExist}
		}
	}
	return nil, errKeepsRotating
}

// opener is openTrusted, except in tests.
type opener func(path string, owner int, write bool) (*os.File, error)

// tryOpenAll opens the files, newest first, and says whether every name
// still leads to the same file, or to none, once all are open. Files only
// ever move up, so then none has moved.
func (f Files) tryOpenAll(open opener) (files []*os.File, same bool, err error) {
	infos := make([]os.FileInfo, f.Keep+1) // nil if there is no such file
	for i := range infos {
		file, err := open(f.name(i), f.Owner, false)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return files, false, err
		}
		files = append(files, file)
		if infos[i], err = file.Stat(); err != nil {
			return files, false, err
		}
	}
	for i, was := range infos {
		now, err := os.Lstat(f.name(i))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return files, false, err
		}
		if (err == nil) != (was != nil) || err == nil && !os.SameFile(was, now) {
			return files, false, nil
		}
	}
	return files, true, nil
}

func readLines(file io.Reader, visit func(Record, []byte) error) (skipped int, err error) {
	in := bufio.NewReader(file)
	for {
		line, err := in.ReadBytes('\n')
		line = bytes.TrimSpace(line)
		if len(line) > 0 {
			var r Record
			if json.Unmarshal(line, &r) != nil || r.V != 1 {
				skipped++
			} else if err := visit(r, line); err != nil {
				return skipped, err
			}
		}
		if errors.Is(err, io.EOF) {
			return skipped, nil
		}
		if err != nil {
			return skipped, fmt.Errorf("reading the audit log: %w", err)
		}
	}
}

// Names are the names of the files the log can consist of.
func (f Files) Names() []string { return f.parts().Names() }
