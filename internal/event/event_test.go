package event

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 29, 14, 52, 0, 0, time.UTC)

func proc() Process {
	return Process{PID: 4242, PIDVersion: 17, PPID: 1, Executable: "/usr/bin/cat", SigningID: "com.apple.cat", PlatformBinary: true, UID: 501}
}

func openEvent() Event {
	return Event{
		Time: t0, Seq: 1, Op: OpOpen, Access: AccessRead,
		File:    File{Path: "/Users/alice/Library/Application Support/Exodus/exodus.wallet/seed.seco", Dev: 16777230, Inode: 99},
		Process: proc(),
	}
}

func TestValidate(t *testing.T) {
	target := proc()
	tests := []struct {
		name    string
		mutate  func(*Event)
		wantErr error
	}{
		{"valid open", func(*Event) {}, nil},
		{"valid rename", func(e *Event) { e.Op = OpRename; e.DestPath = "/private/tmp/x" }, nil},
		{"valid signal", func(e *Event) { e.Op = OpSignal; e.File = File{}; e.Target = &target; e.Signal = 19 }, nil},
		{"invalid op", func(e *Event) { e.Op = OpInvalid }, ErrInvalidOp},
		{"op out of range", func(e *Event) { e.Op = Op(200) }, ErrInvalidOp},
		{"zero time", func(e *Event) { e.Time = time.Time{} }, ErrMissingTime},
		{"no pid", func(e *Event) { e.Process.PID = 0 }, ErrMissingProcess},
		{"no path", func(e *Event) { e.File.Path = "" }, ErrMissingPath},
		{"relative path", func(e *Event) { e.File.Path = "Library/x" }, ErrNotCanonical},
		{"unclean path", func(e *Event) { e.File.Path = "/Users/alice/../bob/x" }, ErrNotCanonical},
		{"short tmp path", func(e *Event) { e.File.Path = "/tmp/x" }, ErrNotCanonical},
		{"rename without dest", func(e *Event) { e.Op = OpRename }, ErrMissingDest},
		{"rename with unclean dest", func(e *Event) { e.Op = OpRename; e.DestPath = "/tmp/x" }, ErrNotCanonical},
		{"open with dest", func(e *Event) { e.DestPath = "/private/tmp/x" }, ErrUnexpectedDest},
		{"signal without target", func(e *Event) { e.Op = OpSignal }, ErrMissingTarget},
		{"signal with zero target", func(e *Event) { e.Op = OpSignal; e.Target = &Process{} }, ErrMissingTarget},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := openEvent()
			tt.mutate(&e)
			err := e.Validate()
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Validate() = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestPaths(t *testing.T) {
	e := openEvent()
	if got := e.Paths(); len(got) != 1 || got[0] != e.File.Path {
		t.Errorf("open Paths() = %v", got)
	}
	e.Op, e.DestPath = OpLink, "/private/tmp/link"
	if got := e.Paths(); len(got) != 2 || got[1] != "/private/tmp/link" {
		t.Errorf("link Paths() = %v", got)
	}
	e.DestPath = ""
	if got := e.Paths(); len(got) != 1 {
		t.Errorf("link without dest Paths() = %v, want just the file", got)
	}
	e.Op = OpSignal
	if got := e.Paths(); got != nil {
		t.Errorf("signal Paths() = %v, want nil", got)
	}
}

func TestMutates(t *testing.T) {
	tests := []struct {
		name string
		e    Event
		want bool
	}{
		{"open read", Event{Op: OpOpen, Access: AccessRead}, false},
		{"open write", Event{Op: OpOpen, Access: AccessWrite}, true},
		{"open read-write", Event{Op: OpOpen, Access: AccessRead | AccessWrite}, true},
		{"close unmodified", Event{Op: OpClose}, false},
		{"close modified", Event{Op: OpClose, Modified: true}, true},
		{"rename", Event{Op: OpRename}, true},
		{"unlink", Event{Op: OpUnlink}, true},
		{"truncate", Event{Op: OpTruncate}, true},
		{"exchangedata", Event{Op: OpExchangeData}, true},
		{"link", Event{Op: OpLink}, false},
		{"clone", Event{Op: OpClone}, false},
		{"copyfile", Event{Op: OpCopyFile}, false},
		{"signal", Event{Op: OpSignal}, false},
	}
	for _, tt := range tests {
		if got := tt.e.Mutates(); got != tt.want {
			t.Errorf("%s: Mutates() = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestAccess(t *testing.T) {
	tests := []struct {
		a             Access
		reads, writes bool
		s             string
	}{
		{0, false, false, "-"},
		{AccessRead, true, false, "r"},
		{AccessWrite, false, true, "w"},
		{AccessRead | AccessWrite, true, true, "rw"},
	}
	for _, tt := range tests {
		if tt.a.Reads() != tt.reads || tt.a.Writes() != tt.writes || tt.a.String() != tt.s {
			t.Errorf("Access(%d) = reads %v writes %v %q, want %v %v %q",
				tt.a, tt.a.Reads(), tt.a.Writes(), tt.a.String(), tt.reads, tt.writes, tt.s)
		}
	}
}

func TestEventJSONRoundTrip(t *testing.T) {
	target := proc()
	in := openEvent()
	in.Op, in.DestPath, in.Target = OpCopyFile, "/private/tmp/copy", &target
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	if raw["op"] != "copyfile" {
		t.Errorf(`JSON "op" = %v, want "copyfile"`, raw["op"])
	}
	var out Event
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.Op != in.Op || out.DestPath != in.DestPath || out.File != in.File || out.Process != in.Process ||
		out.Target == nil || *out.Target != *in.Target || !out.Time.Equal(in.Time) {
		t.Fatalf("round trip changed the event:\n in  %+v\n out %+v", in, out)
	}
}

func TestEventJSONRejectsInvalidOp(t *testing.T) {
	if _, err := json.Marshal(Event{}); !errors.Is(err, ErrInvalidOp) {
		t.Errorf("marshal zero event: err = %v, want ErrInvalidOp", err)
	}
	var e Event
	if err := json.Unmarshal([]byte(`{"op":"mmap"}`), &e); !errors.Is(err, ErrInvalidOp) {
		t.Errorf("unmarshal unknown op: err = %v, want ErrInvalidOp", err)
	}
}

func TestSuspendKind(t *testing.T) {
	for k := SuspendUnknown; k <= SuspendShutdownSockets; k++ {
		b, err := k.MarshalText()
		if err != nil {
			t.Fatalf("%d.MarshalText(): %v", k, err)
		}
		var back SuspendKind
		if err := back.UnmarshalText(b); err != nil || back != k {
			t.Errorf("UnmarshalText(%q) = %v, %v; want %v", b, back, err, k)
		}
	}
	if SuspendSuspend.String() != "suspend" || SuspendResume.String() != "resume" {
		t.Errorf("names: %q %q", SuspendSuspend, SuspendResume)
	}
	bad := SuspendKind(9)
	if bad.String() != "suspend(9)" {
		t.Errorf("String() = %q", bad.String())
	}
	if _, err := bad.MarshalText(); err == nil {
		t.Error("MarshalText(9): want error")
	}
	var k SuspendKind
	if err := k.UnmarshalText([]byte("thaw")); err == nil {
		t.Error("UnmarshalText(thaw): want error")
	}
}
