// Package eslogger turns the output of Apple's eslogger into event.Event
// values. eslogger is "NOT API in any sense" (man eslogger): the JSON can
// change between macOS releases, so the decoder reads only the fields
// Trapline uses, ignores everything else, and reports a missing required
// field as a typed error that marks the source degraded (ADR 0002). It is
// tested against recorded output for each supported macOS version in
// testdata/eslogger/.
//
// The decoder is pure Go with no OS dependency; process supervision lives in
// darwin-only files.
package eslogger

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Mmolokii/trapline/internal/event"
)

// Decode errors. Every error Decode returns wraps one of these, so callers
// can tell a format change (ErrMissingField, ErrMalformed) from an event
// Trapline didn't subscribe to (ErrUnknownEvent).
var (
	// ErrMalformed means the line isn't a JSON object of the expected shape.
	ErrMalformed = errors.New("malformed eslogger line")
	// ErrMissingField means a field Trapline relies on is absent or empty:
	// eslogger's format has probably changed.
	ErrMissingField = errors.New("missing required field")
	// ErrUnknownEvent means the line is a valid event of a type Trapline
	// doesn't decode.
	ErrUnknownEvent = errors.New("unknown event type")
)

// FieldError reports which required field was missing or invalid.
type FieldError struct {
	Op    string // eslogger event name, if known
	Field string // dotted JSON path, e.g. "event.rename.source.path"
	Err   error  // ErrMissingField or ErrMalformed
}

func (e *FieldError) Error() string {
	if e.Op == "" {
		return fmt.Sprintf("eslogger: %s: %v", e.Field, e.Err)
	}
	return fmt.Sprintf("eslogger %s: %s: %v", e.Op, e.Field, e.Err)
}

func (e *FieldError) Unwrap() error { return e.Err }

// The JSON shapes below mirror the subset of es_message_t that Trapline
// reads. Field names are eslogger's.

type message struct {
	Time         string                     `json:"time"`
	GlobalSeqNum *uint64                    `json:"global_seq_num"`
	Process      *processJSON               `json:"process"`
	Event        map[string]json.RawMessage `json:"event"`
}

type auditToken struct {
	PID        *int   `json:"pid"`
	PIDVersion uint32 `json:"pidversion"`
	EUID       uint32 `json:"euid"`
}

type processJSON struct {
	AuditToken            *auditToken `json:"audit_token"`
	ResponsibleAuditToken *auditToken `json:"responsible_audit_token"`
	PPID                  int         `json:"ppid"`
	Executable            *fileJSON   `json:"executable"`
	SigningID             *string     `json:"signing_id"`
	TeamID                *string     `json:"team_id"`
	CodesigningFlags      *uint32     `json:"codesigning_flags"`
	IsPlatformBinary      bool        `json:"is_platform_binary"`
	CDHash                string      `json:"cdhash"`
	TTY                   *fileJSON   `json:"tty"`
}

// statJSON is the part of struct stat Trapline uses. st_dev is a signed
// 32-bit dev_t on macOS and eslogger prints it signed (e.g. -633917693 on a
// GitHub runner's data volume); see devID.
type statJSON struct {
	Dev  int64  `json:"st_dev"`
	Ino  uint64 `json:"st_ino"`
	Mode uint32 `json:"st_mode"`
	UID  uint32 `json:"st_uid"`
}

type fileJSON struct {
	Path *string   `json:"path"`
	Stat *statJSON `json:"stat"`
}

type openJSON struct {
	FFlag *int32    `json:"fflag"`
	File  *fileJSON `json:"file"`
}

type closeJSON struct {
	Modified bool      `json:"modified"`
	Target   *fileJSON `json:"target"`
}

type targetJSON struct {
	Target *fileJSON `json:"target"`
}

type renameJSON struct {
	Source          *fileJSON `json:"source"`
	DestinationType *int      `json:"destination_type"`
	Destination     struct {
		ExistingFile *fileJSON `json:"existing_file"`
		NewPath      *struct {
			Dir      *fileJSON `json:"dir"`
			Filename *string   `json:"filename"`
		} `json:"new_path"`
	} `json:"destination"`
}

type linkJSON struct {
	Source         *fileJSON `json:"source"`
	TargetDir      *fileJSON `json:"target_dir"`
	TargetFilename *string   `json:"target_filename"`
}

type cloneJSON struct {
	Source     *fileJSON `json:"source"`
	TargetDir  *fileJSON `json:"target_dir"`
	TargetName *string   `json:"target_name"`
}

// copyfile has no recorded fixture yet: the shape follows
// es_event_copyfile_t in Apple's EndpointSecurity headers.
type copyfileJSON struct {
	Source     *fileJSON `json:"source"`
	TargetFile *fileJSON `json:"target_file"`
	TargetDir  *fileJSON `json:"target_dir"`
	TargetName *string   `json:"target_name"`
}

type exchangeJSON struct {
	File1 *fileJSON `json:"file1"`
	File2 *fileJSON `json:"file2"`
}

type signalJSON struct {
	Sig    *int         `json:"sig"`
	Target *processJSON `json:"target"`
}

type suspendJSON struct {
	Type   *int         `json:"type"`
	Target *processJSON `json:"target"`
}

// Kernel open flags (sys/fcntl.h). eslogger's fflag is the kernel's f_flag,
// in which FREAD and FWRITE are the access bits; the rest (O_CLOEXEC etc.)
// are ignored.
const (
	fRead  = 0x1
	fWrite = 0x2
)

// csValid is CS_VALID (kern/cs_blobs.h). The kernel clears it when a page of
// the running program turns out not to match the signature. The event's
// signing ID, team ID and cdhash don't change then (ESMessageCore.h).
const csValid = 0x1

// csRuntime is CS_RUNTIME: the hardened runtime.
const csRuntime = 0x10000

// es_destination_type_t for rename.
const (
	destExistingFile = 0
	destNewPath      = 1
)

// Decode parses one line of eslogger output into an Event. The returned
// event passes event.Validate. On error the event is the zero value and the
// error wraps ErrMalformed, ErrMissingField or ErrUnknownEvent.
func Decode(line []byte) (event.Event, error) {
	var m message
	if err := json.Unmarshal(line, &m); err != nil {
		return event.Event{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if len(m.Event) != 1 {
		return event.Event{}, &FieldError{Field: "event", Err: missingOrMalformed(len(m.Event) == 0)}
	}
	var name string
	var raw json.RawMessage
	for k, v := range m.Event {
		name, raw = k, v
	}
	op, err := event.ParseOp(name)
	if err != nil {
		return event.Event{}, fmt.Errorf("%w: %q", ErrUnknownEvent, name)
	}

	d := decoder{op: name}
	e := event.Event{Op: op}
	e.Time = d.time("time", m.Time)
	if m.GlobalSeqNum == nil {
		d.fail("global_seq_num", ErrMissingField)
	} else {
		e.Seq = *m.GlobalSeqNum
	}
	e.Process = d.process("process", m.Process)
	d.event(&e, raw)
	if d.err != nil {
		return event.Event{}, d.err
	}
	if err := e.Validate(); err != nil {
		return event.Event{}, &FieldError{Op: name, Field: "event", Err: fmt.Errorf("%w: %w", ErrMalformed, err)}
	}
	return e, nil
}

func missingOrMalformed(missing bool) error {
	if missing {
		return ErrMissingField
	}
	return ErrMalformed
}

// decoder accumulates the first error so the decoding code reads straight
// through without an error check per field.
type decoder struct {
	op  string
	err error
}

func (d *decoder) fail(field string, err error) {
	if d.err == nil {
		d.err = &FieldError{Op: d.op, Field: field, Err: err}
	}
}

func (d *decoder) unmarshal(field string, raw json.RawMessage, v any) bool {
	if err := json.Unmarshal(raw, v); err != nil {
		d.fail(field, fmt.Errorf("%w: %w", ErrMalformed, err))
		return false
	}
	return true
}

func (d *decoder) time(field, s string) time.Time {
	if s == "" {
		d.fail(field, ErrMissingField)
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		d.fail(field, fmt.Errorf("%w: %w", ErrMalformed, err))
	}
	return t
}

func (d *decoder) process(field string, p *processJSON) event.Process {
	if p == nil {
		d.fail(field, ErrMissingField)
		return event.Process{}
	}
	if p.AuditToken == nil || p.AuditToken.PID == nil {
		d.fail(field+".audit_token.pid", ErrMissingField)
		return event.Process{}
	}
	// Signing ID is required (allowlisting depends on it, ADR 0005), but may
	// legitimately be empty for unsigned code; only its absence is an error.
	if p.SigningID == nil {
		d.fail(field+".signing_id", ErrMissingField)
	}
	// Without the flags a tampered process would look intact, so their
	// absence is an error too.
	if p.CodesigningFlags == nil {
		d.fail(field+".codesigning_flags", ErrMissingField)
	}
	out := event.Process{
		PID:            *p.AuditToken.PID,
		PIDVersion:     p.AuditToken.PIDVersion,
		PPID:           p.PPID,
		Executable:     d.path(field+".executable", p.Executable),
		PlatformBinary: p.IsPlatformBinary,
		CDHash:         p.CDHash,
		UID:            p.AuditToken.EUID,
	}
	if p.CodesigningFlags != nil {
		out.SignatureValid = *p.CodesigningFlags&csValid != 0
		out.Hardened = *p.CodesigningFlags&csRuntime != 0
	}
	if p.SigningID != nil {
		out.SigningID = *p.SigningID
	}
	if p.TeamID != nil {
		out.TeamID = *p.TeamID
	}
	if p.ResponsibleAuditToken != nil && p.ResponsibleAuditToken.PID != nil {
		out.ResponsiblePID = *p.ResponsibleAuditToken.PID
	}
	if p.TTY != nil && p.TTY.Path != nil {
		out.TTY = *p.TTY.Path
	}
	return out
}

// path returns the canonical path of a required file object.
func (d *decoder) path(field string, f *fileJSON) string {
	if f == nil || f.Path == nil || *f.Path == "" {
		d.fail(field+".path", ErrMissingField)
		return ""
	}
	c := event.CanonicalPath(*f.Path)
	if c == "" {
		d.fail(field+".path", fmt.Errorf("%w: not absolute: %q", ErrMalformed, *f.Path))
	}
	return c
}

// file returns a required file object with its identity. stat is optional:
// without it the (dev, inode) index can't help, but path matching still can.
func (d *decoder) file(field string, f *fileJSON) event.File {
	out := event.File{Path: d.path(field, f)}
	if f != nil && f.Stat != nil {
		out.Dev, out.Inode, out.Mode, out.UID = devID(f.Stat.Dev), f.Stat.Ino, f.Stat.Mode, f.Stat.UID
	}
	return out
}

// devID converts a signed 32-bit dev_t to event.File.Dev by keeping its bit
// pattern, so it equals uint64(uint32(stat.Dev)) computed from a Go
// syscall.Stat_t on darwin (where Dev is int32). Whatever plants baits and
// records their identity must use the same conversion.
func devID(dev int64) uint64 {
	return uint64(uint32(int32(dev))) //nolint:gosec // deliberate bit-pattern reinterpretation of dev_t
}

// join builds a destination path from a directory object and a name.
func (d *decoder) join(dirField string, dir *fileJSON, nameField string, name *string) string {
	base := d.path(dirField, dir)
	if name == nil || *name == "" || strings.Contains(*name, "/") {
		d.fail(nameField, missingOrMalformed(name == nil || *name == ""))
		return ""
	}
	return event.CanonicalPath(base + "/" + *name)
}

func (d *decoder) event(e *event.Event, raw json.RawMessage) {
	f := "event." + d.op
	switch e.Op {
	case event.OpOpen:
		var v openJSON
		if !d.unmarshal(f, raw, &v) {
			return
		}
		if v.FFlag == nil {
			d.fail(f+".fflag", ErrMissingField)
		} else {
			if *v.FFlag&fRead != 0 {
				e.Access |= event.AccessRead
			}
			if *v.FFlag&fWrite != 0 {
				e.Access |= event.AccessWrite
			}
		}
		e.File = d.file(f+".file", v.File)

	case event.OpClose:
		var v closeJSON
		if d.unmarshal(f, raw, &v) {
			e.Modified = v.Modified
			e.File = d.file(f+".target", v.Target)
		}

	case event.OpUnlink, event.OpTruncate:
		var v targetJSON
		if d.unmarshal(f, raw, &v) {
			e.File = d.file(f+".target", v.Target)
		}

	case event.OpRename:
		var v renameJSON
		if !d.unmarshal(f, raw, &v) {
			return
		}
		e.File = d.file(f+".source", v.Source)
		switch {
		case v.DestinationType == nil:
			d.fail(f+".destination_type", ErrMissingField)
		case *v.DestinationType == destExistingFile:
			was := d.file(f+".destination.existing_file", v.Destination.ExistingFile)
			e.DestPath, e.DestDev, e.DestInode = was.Path, was.Dev, was.Inode
		case *v.DestinationType == destNewPath:
			np := v.Destination.NewPath
			if np == nil {
				d.fail(f+".destination.new_path", ErrMissingField)
				return
			}
			e.DestPath = d.join(f+".destination.new_path.dir", np.Dir, f+".destination.new_path.filename", np.Filename)
		default:
			d.fail(f+".destination_type", ErrMalformed)
		}

	case event.OpLink:
		var v linkJSON
		if d.unmarshal(f, raw, &v) {
			e.File = d.file(f+".source", v.Source)
			e.DestPath = d.join(f+".target_dir", v.TargetDir, f+".target_filename", v.TargetFilename)
		}

	case event.OpClone:
		var v cloneJSON
		if d.unmarshal(f, raw, &v) {
			e.File = d.file(f+".source", v.Source)
			e.DestPath = d.join(f+".target_dir", v.TargetDir, f+".target_name", v.TargetName)
		}

	case event.OpCopyFile:
		var v copyfileJSON
		if !d.unmarshal(f, raw, &v) {
			return
		}
		e.File = d.file(f+".source", v.Source)
		if v.TargetFile != nil {
			e.DestPath = d.path(f+".target_file", v.TargetFile)
		} else {
			e.DestPath = d.join(f+".target_dir", v.TargetDir, f+".target_name", v.TargetName)
		}

	case event.OpExchangeData:
		var v exchangeJSON
		if d.unmarshal(f, raw, &v) {
			e.File = d.file(f+".file1", v.File1)
			e.DestPath = d.path(f+".file2", v.File2)
		}

	case event.OpSignal:
		var v signalJSON
		if !d.unmarshal(f, raw, &v) {
			return
		}
		if v.Sig == nil {
			d.fail(f+".sig", ErrMissingField)
		} else {
			e.Signal = *v.Sig
		}
		t := d.process(f+".target", v.Target)
		e.Target = &t

	case event.OpSuspendResume:
		var v suspendJSON
		if !d.unmarshal(f, raw, &v) {
			return
		}
		if v.Type == nil {
			d.fail(f+".type", ErrMissingField)
		} else {
			e.Suspend = suspendKind(*v.Type)
		}
		t := d.process(f+".target", v.Target)
		e.Target = &t
	}
}

// suspendKind maps es_proc_suspend_resume_type_t (ESTypes.h: 0 suspend,
// 1 resume, 3 shutdown sockets; there is no 2). Any other value is
// SuspendUnknown, and the event is still delivered: a value added by a future
// macOS must not drop the event that tamper detection relies on (#70).
func suspendKind(t int) event.SuspendKind {
	switch t {
	case 0:
		return event.SuspendSuspend
	case 1:
		return event.SuspendResume
	case 3:
		return event.SuspendShutdownSockets
	default:
		return event.SuspendUnknown
	}
}
