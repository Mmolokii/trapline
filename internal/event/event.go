// Package event defines the platform-neutral file events that flow through
// Trapline's pipeline: source → matcher → enricher → policy → responder.
//
// A Source (internal/source) translates whatever the OS reports (eslogger
// JSON on macOS) into these types; nothing downstream knows where an event
// came from. This package must stay free of OS-specific imports so the
// detection and policy code can be built and tested on any platform
// (`make portable` enforces it).
package event

import (
	"errors"
	"fmt"
	"time"
)

// Event is one file operation by one process, as reported by the OS.
type Event struct {
	// Time is when the kernel recorded the operation (the ES message time),
	// not when Trapline received it. Latency is measured from here.
	Time time.Time `json:"time"`
	// Received is when Trapline read the event, for a live source. Zero for
	// a recording.
	Received time.Time `json:"-"`
	// Seq is the source's sequence number for this event, increasing by one
	// per event delivered. A gap means the source dropped events.
	Seq uint64 `json:"seq"`
	// Op is the operation performed.
	Op Op `json:"op"`
	// Access says how a file was opened. Only set for OpOpen.
	Access Access `json:"access,omitempty"`
	// Modified reports whether the file was written while open. Only set for
	// OpClose.
	Modified bool `json:"modified,omitempty"`
	// File is the file the operation acted on: the opened, closed, truncated
	// or unlinked file, or the source of a rename, link, clone, copy or
	// exchange.
	File File `json:"file"`
	// DestPath is the destination path of a rename, link, clone, copy or
	// exchange (see Op.HasDest). Empty for other operations.
	DestPath string `json:"dest_path,omitempty"`
	// DestDev and DestInode identify the file that was at DestPath when a
	// rename landed on it. Zero if there was none, and for other operations.
	DestDev   uint64 `json:"dest_dev,omitempty"`
	DestInode uint64 `json:"dest_inode,omitempty"`
	// Process is the process that performed the operation.
	Process Process `json:"process"`
	// Target is the process acted on by OpSignal and OpSuspendResume
	// (e.g. someone sending SIGCONT to a process Trapline froze). Nil for
	// file operations.
	Target *Process `json:"target,omitempty"`
	// Signal is the signal number sent, for OpSignal.
	Signal int `json:"signal,omitempty"`
	// Suspend says what OpSuspendResume did to Target.
	Suspend SuspendKind `json:"suspend,omitempty"`
}

// SuspendKind is what a proc_suspend_resume event did to its target.
type SuspendKind uint8

// Suspend kinds. These are Trapline's own values, not Endpoint Security's
// es_proc_suspend_resume_type_t (sources map between them); SuspendUnknown
// covers a kind the source didn't recognise.
const (
	SuspendUnknown         SuspendKind = iota
	SuspendSuspend                     // pid_suspend: the target was frozen
	SuspendResume                      // pid_resume: the target was unfrozen
	SuspendShutdownSockets             // the target's sockets were shut down
)

var suspendNames = [...]string{"", "suspend", "resume", "shutdown_sockets"}

// String returns the kind's name, or "" for SuspendUnknown.
func (k SuspendKind) String() string {
	if int(k) < len(suspendNames) {
		return suspendNames[k]
	}
	return fmt.Sprintf("suspend(%d)", uint8(k))
}

// MarshalText encodes the kind as its name.
func (k SuspendKind) MarshalText() ([]byte, error) {
	if int(k) >= len(suspendNames) {
		return nil, fmt.Errorf("invalid suspend kind %d", uint8(k))
	}
	return []byte(k.String()), nil
}

// UnmarshalText decodes a kind name.
func (k *SuspendKind) UnmarshalText(b []byte) error {
	for i, n := range suspendNames {
		if n == string(b) {
			*k = SuspendKind(i)
			return nil
		}
	}
	return fmt.Errorf("invalid suspend kind %q", b)
}

// File identifies a file at the time of the event.
type File struct {
	// Path is the canonical absolute path (see CanonicalPath).
	Path string `json:"path"`
	// Dev and Inode identify the file independently of its path, so a hard
	// link or rename of a bait still matches (BUILD_PROMPT §0.6).
	Dev   uint64 `json:"dev"`
	Inode uint64 `json:"inode"`
	// Mode is the file's st_mode (type and permission bits).
	Mode uint32 `json:"mode"`
	// UID owns the file.
	UID uint32 `json:"uid"`
}

// Process identifies the process behind an event. Every field comes from the
// event itself (an audit token and code-signing data captured by the
// kernel), so none of it is a racy lookup by PID.
type Process struct {
	// PID and PIDVersion together identify one process instance. PIDVersion
	// changes when a PID is reused, so actions check it before touching a
	// process (ADR 0003).
	PID        int    `json:"pid"`
	PIDVersion uint32 `json:"pidversion"`
	// PPID is the parent process ID at the time of the event.
	PPID int `json:"ppid"`
	// ResponsiblePID is the process macOS holds responsible for this one
	// (e.g. the app that launched a helper). Zero if unknown.
	ResponsiblePID int `json:"responsible_pid,omitempty"`
	// Executable is the canonical path of the process's executable.
	Executable string `json:"executable"`
	// SigningID, TeamID, PlatformBinary and CDHash describe the code
	// signature. Allowlisting uses these, never the path (ADR 0005).
	// An unsigned Go binary on Apple silicon reports SigningID "a.out" and no
	// TeamID (ADR 0010).
	SigningID      string `json:"signing_id"`
	TeamID         string `json:"team_id,omitempty"`
	PlatformBinary bool   `json:"platform_binary"`
	CDHash         string `json:"cdhash,omitempty"`
	// SignatureValid is false once the kernel has found that the running
	// code doesn't match its signature (or if there is none). The fields
	// above still name the original program then, so they mean nothing
	// unless this is true. The zero value is the safe one: not valid.
	SignatureValid bool `json:"signature_valid"`
	// Hardened means that the program runs with Apple's hardened runtime.
	// Without it, whoever starts the program can load code into it with
	// DYLD_INSERT_LIBRARIES, and its signature and cdhash stay the same.
	Hardened bool `json:"hardened,omitempty"`
	// UID is the process's effective user ID.
	UID uint32 `json:"uid"`
	// TTY is the controlling terminal's device path, if any.
	TTY string `json:"tty,omitempty"`
}

// Access describes how a file was opened.
type Access uint8

// Access flags. A file opened read-write has both bits set.
const (
	AccessRead Access = 1 << iota
	AccessWrite
)

// Reads reports whether the file was opened for reading.
func (a Access) Reads() bool { return a&AccessRead != 0 }

// Writes reports whether the file was opened for writing.
func (a Access) Writes() bool { return a&AccessWrite != 0 }

// String returns "r", "w", "rw" or "-".
func (a Access) String() string {
	switch {
	case a.Reads() && a.Writes():
		return "rw"
	case a.Reads():
		return "r"
	case a.Writes():
		return "w"
	default:
		return "-"
	}
}

// Validation errors returned by Event.Validate.
var (
	ErrInvalidOp      = errors.New("invalid operation")
	ErrMissingTime    = errors.New("missing time")
	ErrMissingPath    = errors.New("missing file path")
	ErrMissingDest    = errors.New("missing destination path")
	ErrUnexpectedDest = errors.New("destination path on an operation that has none")
	ErrMissingProcess = errors.New("missing process identity")
	ErrMissingTarget  = errors.New("missing target process")
	ErrNotCanonical   = errors.New("path is not canonical")
)

// Validate checks that the event carries every field the pipeline relies on.
// A source that produces an invalid event has met a format it doesn't
// understand and must report itself degraded rather than pass it on
// (ADR 0002).
func (e Event) Validate() error {
	if !e.Op.Valid() {
		return fmt.Errorf("%w: %d", ErrInvalidOp, e.Op)
	}
	if e.Time.IsZero() {
		return ErrMissingTime
	}
	if e.Process.PID <= 0 {
		return ErrMissingProcess
	}
	if e.Op.TargetsProcess() {
		if e.Target == nil || e.Target.PID <= 0 {
			return ErrMissingTarget
		}
		return nil
	}
	if e.File.Path == "" {
		return ErrMissingPath
	}
	if !IsCanonical(e.File.Path) {
		return fmt.Errorf("%w: %q", ErrNotCanonical, e.File.Path)
	}
	switch {
	case e.Op.HasDest() && e.DestPath == "":
		return ErrMissingDest
	case e.Op.HasDest() && !IsCanonical(e.DestPath):
		return fmt.Errorf("%w: %q", ErrNotCanonical, e.DestPath)
	case !e.Op.HasDest() && e.DestPath != "":
		return ErrUnexpectedDest
	}
	return nil
}

// Paths returns every path the event touches: the file and, for operations
// that have one, the destination. The matcher checks each against the bait
// index.
func (e Event) Paths() []string {
	if e.Op.TargetsProcess() {
		return nil
	}
	if e.Op.HasDest() && e.DestPath != "" {
		return []string{e.File.Path, e.DestPath}
	}
	return []string{e.File.Path}
}
