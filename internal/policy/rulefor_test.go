package policy

import (
	"errors"
	"testing"

	"github.com/Mmolokii/trapline/internal/event"
)

func TestRuleFor(t *testing.T) {
	const hash = "abcdef0123456789abcdef0123456789abcdef01"
	for name, tc := range map[string]struct {
		p    event.Process
		want Rule
		err  error
	}{
		"platform binary": {
			event.Process{SigningID: "com.apple.x", PlatformBinary: true, CDHash: hash, SignatureValid: true},
			Rule{Name: "com.apple.x", Why: "w", SigningID: "com.apple.x", PlatformBinary: true},
			nil,
		},
		"team": {
			event.Process{SigningID: "com.example.b", TeamID: "EXAMPLE123", CDHash: hash, SignatureValid: true},
			Rule{Name: "com.example.b", Why: "w", SigningID: "com.example.b", TeamID: "EXAMPLE123"},
			nil,
		},
		"ad-hoc: this build only": {
			event.Process{SigningID: "tool", CDHash: hash, SignatureValid: true},
			Rule{Name: "tool", Why: "w", CDHash: hash},
			nil,
		},
		"unsigned":           {event.Process{Executable: "/x"}, Rule{}, ErrNoIdentity},
		"no cdhash":          {event.Process{SigningID: "tool", SignatureValid: true}, Rule{}, ErrNoIdentity},
		"all-zero cdhash":    {event.Process{SigningID: "tool", CDHash: "0000000000000000000000000000000000000000", SignatureValid: true}, Rule{}, ErrNoIdentity},
		"changed while up":   {event.Process{SigningID: "com.example.b", TeamID: "EXAMPLE123", CDHash: hash}, Rule{}, ErrNoIdentity},
		"Apple's shell":      {event.Process{SigningID: "com.apple.zsh", PlatformBinary: true, CDHash: hash, SignatureValid: true}, Rule{}, ErrInterpreter},
		"ad-hoc interpreter": {event.Process{SigningID: "python3.12", CDHash: hash, SignatureValid: true}, Rule{}, ErrInterpreter},
	} {
		t.Run(name, func(t *testing.T) {
			r, err := RuleFor(tc.p, "w")
			if !errors.Is(err, tc.err) || r != tc.want {
				t.Fatalf("RuleFor = %+v, %v; want %+v, %v", r, err, tc.want, tc.err)
			}
			if err != nil {
				return
			}
			a, err := NewAllowlist([]Rule{r})
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := a.Allowed(tc.p); !ok {
				t.Error("the rule doesn't allow the program it was made for")
			}
		})
	}
	if _, err := RuleFor(event.Process{SigningID: "tool", CDHash: "nothex", SignatureValid: true}, "w"); err == nil {
		t.Error("made an invalid rule")
	}
}
