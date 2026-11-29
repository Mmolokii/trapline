package event

import "fmt"

// Op is a file or process operation. The zero value is invalid.
type Op uint8

// Operations Trapline subscribes to. Names match eslogger's event names so
// logs and fixtures read the same.
const (
	OpInvalid Op = iota
	OpOpen
	OpClose
	OpRename
	OpUnlink
	OpLink
	OpClone
	OpCopyFile
	OpExchangeData
	OpTruncate
	OpSignal
	OpSuspendResume
	opCount // keep last
)

var opNames = [...]string{
	OpInvalid:       "invalid",
	OpOpen:          "open",
	OpClose:         "close",
	OpRename:        "rename",
	OpUnlink:        "unlink",
	OpLink:          "link",
	OpClone:         "clone",
	OpCopyFile:      "copyfile",
	OpExchangeData:  "exchangedata",
	OpTruncate:      "truncate",
	OpSignal:        "signal",
	OpSuspendResume: "proc_suspend_resume",
}

// Ops returns every valid operation, in declaration order.
func Ops() []Op {
	ops := make([]Op, 0, opCount-1)
	for o := OpInvalid + 1; o < opCount; o++ {
		ops = append(ops, o)
	}
	return ops
}

// Valid reports whether o is a known operation.
func (o Op) Valid() bool { return o > OpInvalid && o < opCount }

// String returns the eslogger name of the operation.
func (o Op) String() string {
	if o < opCount {
		return opNames[o]
	}
	return fmt.Sprintf("op(%d)", uint8(o))
}

// ParseOp converts an eslogger event name to an Op.
func ParseOp(name string) (Op, error) {
	for o := OpInvalid + 1; o < opCount; o++ {
		if opNames[o] == name {
			return o, nil
		}
	}
	return OpInvalid, fmt.Errorf("%w: %q", ErrInvalidOp, name)
}

// HasDest reports whether the operation has a destination path: it creates a
// new name (rename, link), a new file (clone, copyfile), or swaps two files
// (exchangedata). When the source of such an operation is a bait, the
// destination becomes a tracked derivative of it (BUILD_PROMPT §0.6).
func (o Op) HasDest() bool {
	switch o {
	case OpRename, OpLink, OpClone, OpCopyFile, OpExchangeData:
		return true
	default:
		return false
	}
}

// TargetsProcess reports whether the operation acts on another process
// rather than a file.
func (o Op) TargetsProcess() bool {
	return o == OpSignal || o == OpSuspendResume
}

// Mutates reports whether the operation changes the file or its name, as
// opposed to only reading it. An open for writing also mutates; use
// Event.Mutates for the full answer.
func (o Op) Mutates() bool {
	switch o {
	case OpRename, OpUnlink, OpTruncate, OpExchangeData:
		return true
	default:
		return false
	}
}

// Mutates reports whether this event changed the file: a mutating
// operation, an open for writing, or a close after writing.
func (e Event) Mutates() bool {
	switch e.Op {
	case OpOpen:
		return e.Access.Writes()
	case OpClose:
		return e.Modified
	default:
		return e.Op.Mutates()
	}
}

// MarshalText encodes the operation as its name, so JSON and YAML carry
// "open" rather than a number.
func (o Op) MarshalText() ([]byte, error) {
	if !o.Valid() {
		return nil, fmt.Errorf("%w: %d", ErrInvalidOp, o)
	}
	return []byte(o.String()), nil
}

// UnmarshalText decodes an operation name.
func (o *Op) UnmarshalText(b []byte) error {
	p, err := ParseOp(string(b))
	if err != nil {
		return err
	}
	*o = p
	return nil
}
