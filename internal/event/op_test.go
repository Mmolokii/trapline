package event

import (
	"errors"
	"testing"
)

func TestOpNamesRoundTrip(t *testing.T) {
	ops := Ops()
	if len(ops) != 11 {
		t.Fatalf("Ops() has %d entries, want 11", len(ops))
	}
	seen := map[string]bool{}
	for _, o := range ops {
		name := o.String()
		if seen[name] {
			t.Errorf("duplicate name %q", name)
		}
		seen[name] = true
		got, err := ParseOp(name)
		if err != nil || got != o {
			t.Errorf("ParseOp(%q) = %v, %v; want %v", name, got, err, o)
		}
		b, err := o.MarshalText()
		if err != nil || string(b) != name {
			t.Errorf("%v.MarshalText() = %q, %v", o, b, err)
		}
		var back Op
		if err := back.UnmarshalText(b); err != nil || back != o {
			t.Errorf("UnmarshalText(%q) = %v, %v", b, back, err)
		}
	}
}

// The names must match eslogger's event names exactly; the decoder (#6)
// relies on that.
func TestOpNamesMatchEslogger(t *testing.T) {
	want := map[Op]string{
		OpOpen: "open", OpClose: "close", OpRename: "rename", OpUnlink: "unlink",
		OpLink: "link", OpClone: "clone", OpCopyFile: "copyfile",
		OpExchangeData: "exchangedata", OpTruncate: "truncate",
		OpSignal: "signal", OpSuspendResume: "proc_suspend_resume",
	}
	for o, name := range want {
		if o.String() != name {
			t.Errorf("%d.String() = %q, want %q", o, o.String(), name)
		}
	}
}

func TestInvalidOps(t *testing.T) {
	for _, o := range []Op{OpInvalid, opCount, Op(255)} {
		if o.Valid() {
			t.Errorf("Op(%d).Valid() = true", o)
		}
		if _, err := o.MarshalText(); !errors.Is(err, ErrInvalidOp) {
			t.Errorf("Op(%d).MarshalText() err = %v", o, err)
		}
	}
	if s := Op(255).String(); s != "op(255)" {
		t.Errorf("Op(255).String() = %q", s)
	}
	if OpInvalid.String() != "invalid" {
		t.Errorf("OpInvalid.String() = %q", OpInvalid.String())
	}
	for _, name := range []string{"", "invalid", "OPEN", "mmap"} {
		if _, err := ParseOp(name); !errors.Is(err, ErrInvalidOp) {
			t.Errorf("ParseOp(%q) err = %v, want ErrInvalidOp", name, err)
		}
	}
	var o Op
	if err := o.UnmarshalText([]byte("nope")); err == nil || o != OpInvalid {
		t.Errorf("UnmarshalText(nope) = %v, op %v", err, o)
	}
}

func TestOpClassification(t *testing.T) {
	tests := []struct {
		op                    Op
		dest, target, mutates bool
	}{
		{OpOpen, false, false, false},
		{OpClose, false, false, false},
		{OpRename, true, false, true},
		{OpUnlink, false, false, true},
		{OpLink, true, false, false},
		{OpClone, true, false, false},
		{OpCopyFile, true, false, false},
		{OpExchangeData, true, false, true},
		{OpTruncate, false, false, true},
		{OpSignal, false, true, false},
		{OpSuspendResume, false, true, false},
	}
	if len(tests) != len(Ops()) {
		t.Fatalf("table covers %d ops, Ops() has %d", len(tests), len(Ops()))
	}
	for _, tt := range tests {
		if tt.op.HasDest() != tt.dest || tt.op.TargetsProcess() != tt.target || tt.op.Mutates() != tt.mutates {
			t.Errorf("%v: HasDest %v TargetsProcess %v Mutates %v; want %v %v %v",
				tt.op, tt.op.HasDest(), tt.op.TargetsProcess(), tt.op.Mutates(), tt.dest, tt.target, tt.mutates)
		}
	}
}
