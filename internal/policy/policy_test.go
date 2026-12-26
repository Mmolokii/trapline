package policy

import (
	"errors"
	"strings"
	"testing"

	"github.com/Mmolokii/trapline/internal/bait"
	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/event"
)

const someHash = "abcdef0123456789abcdef0123456789abcdef01"

func platform(id string) event.Process {
	return event.Process{PID: 9, SigningID: id, PlatformBinary: true, CDHash: someHash, SignatureValid: true}
}

func team(id string) event.Process {
	return event.Process{PID: 9, SigningID: id, TeamID: "ABCDE12345", CDHash: someHash, SignatureValid: true}
}

func adhoc(id string) event.Process {
	return event.Process{PID: 9, SigningID: id, CDHash: someHash, SignatureValid: true}
}

// tampered is p after the kernel found its code changed while running: the
// identity stays, only the valid flag is cleared.
func tampered(p event.Process) event.Process {
	p.SignatureValid = false
	return p
}

func mustAllow(t *testing.T, rules ...Rule) Allowlist {
	t.Helper()
	a, err := NewAllowlist(append(DefaultAllowlist().Rules(), rules...))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestDecide(t *testing.T) {
	allow := mustAllow(t, Rule{Name: "Backup", SigningID: "com.example.backup", TeamID: "ABCDE12345", Why: "user allowed it"})
	const (
		learn   = config.ModeLearning
		enforce = config.ModeEnforcing
	)
	cases := []struct {
		name     string
		mode     config.Mode
		severity Severity
		p        event.Process
		n        Notarization
		want     Action
		reason   string // a part of the reason
	}{
		// Allowed software is recorded, never alerted on or frozen.
		{"Spotlight, learning", learn, SeverityFreeze, platform("com.apple.mds"), NotarizationUnknown, ActionObserve, "allowed: Spotlight"},
		{"Spotlight, enforcing", enforce, SeverityFreeze, platform("com.apple.mds"), NotarizationUnknown, ActionObserve, "allowed: Spotlight"},
		{"user rule, enforcing", enforce, SeverityFreeze, team("com.example.backup"), NotarizationUnknown, ActionObserve, "allowed: Backup"},

		// Learning alerts on everything and freezes only untrusted code.
		{"platform, learning", learn, SeverityFreeze, platform("com.apple.cat"), NotarizationUnknown, ActionAlert, "learning mode"},
		{"notarized, learning", learn, SeverityFreeze, team("com.example.app"), Notarized, ActionAlert, "learning mode"},
		{"team, notarization unknown, learning", learn, SeverityFreeze, team("com.example.app"), NotarizationUnknown, ActionAlert, "notarization wasn't checked"},
		{"team, not notarized, learning", learn, SeverityFreeze, team("com.example.app"), NotNotarized, ActionFreeze, "not notarized"},
		{"ad-hoc, learning", learn, SeverityFreeze, adhoc("a.out"), NotarizationUnknown, ActionFreeze, "ad-hoc"},
		{"ad-hoc claiming Apple's ID, learning", learn, SeverityFreeze, adhoc("com.apple.mds"), NotarizationUnknown, ActionFreeze, "ad-hoc"},
		{"unsigned, learning", learn, SeverityFreeze, event.Process{PID: 9}, NotarizationUnknown, ActionFreeze, "no valid signing identity"},
		{"tampered Spotlight, learning", learn, SeverityFreeze, tampered(platform("com.apple.mds")), NotarizationUnknown, ActionFreeze, "signature is no longer valid"},
		{"tampered Spotlight, enforcing", enforce, SeverityFreeze, tampered(platform("com.apple.mds")), NotarizationUnknown, ActionFreeze, "signature is no longer valid"},
		{"tampered user rule, learning", learn, SeverityFreeze, tampered(team("com.example.backup")), Notarized, ActionFreeze, "signature is no longer valid"},
		{"tampered, alert category", enforce, SeverityAlert, tampered(platform("com.apple.mds")), NotarizationUnknown, ActionAlert, "alert only"},
		// An alert-only category never freezes: Homebrew's rg is ad-hoc
		// signed and reads .env files all day (#14).
		{"ad-hoc, alert category, learning", learn, SeverityAlert, adhoc("rg"), NotarizationUnknown, ActionAlert, "alert only"},

		// Enforcing applies the category's severity to everyone not allowed.
		{"platform, enforcing", enforce, SeverityFreeze, platform("com.apple.osascript"), NotarizationUnknown, ActionFreeze, "enforcing"},
		{"notarized, enforcing", enforce, SeverityFreeze, team("com.example.app"), Notarized, ActionFreeze, "enforcing"},
		{"ad-hoc, enforcing", enforce, SeverityFreeze, adhoc("a.out"), NotarizationUnknown, ActionFreeze, "enforcing"},
		{"platform, alert category, enforcing", enforce, SeverityAlert, platform("com.apple.cat"), NotarizationUnknown, ActionAlert, "alert only"},
		{"unsigned, alert category, enforcing", enforce, SeverityAlert, event.Process{PID: 9}, NotarizationUnknown, ActionAlert, "alert only"},

		// Values this version doesn't know get the strictest treatment.
		{"unknown severity", enforce, "", platform("com.apple.cat"), NotarizationUnknown, ActionFreeze, "unknown severity"},
		{"unknown severity, untrusted, learning", learn, "kill", adhoc("a.out"), NotarizationUnknown, ActionFreeze, "ad-hoc"},
		{"unknown mode", "", SeverityFreeze, platform("com.apple.cat"), NotarizationUnknown, ActionFreeze, "unknown mode"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := Decide(Subject{Process: c.p, Severity: c.severity, Notarization: c.n}, c.mode, allow)
			if d.Action != c.want {
				t.Errorf("action %s, want %s (%s)", d.Action, c.want, d.Reason)
			}
			if !strings.Contains(d.Reason, c.reason) {
				t.Errorf("reason %q doesn't mention %q", d.Reason, c.reason)
			}
			if d.Mode != c.mode || d.Severity != c.severity {
				t.Errorf("decision records mode %q, severity %q", d.Mode, d.Severity)
			}
			if (d.Rule != "") != (c.want == ActionObserve) {
				t.Errorf("rule %q with action %s", d.Rule, d.Action)
			}
		})
	}
}

// TestDecideFailsClosedWithoutSigningFields: if eslogger stops reporting a
// signing field, a process that would be allowed or trusted isn't (ADR 0005).
func TestDecideFailsClosedWithoutSigningFields(t *testing.T) {
	allow := mustAllow(t,
		Rule{Name: "Backup", SigningID: "com.example.backup", TeamID: "ABCDE12345", Why: "w"},
		Rule{Name: "Build", CDHash: someHash, Why: "w"})
	drop := map[string]func(*event.Process){
		"valid signature": func(p *event.Process) { p.SignatureValid = false },
		"signing ID":      func(p *event.Process) { p.SigningID = "" },
		"cdhash":          func(p *event.Process) { p.CDHash = "" },
		"cdhash (zeroes)": func(p *event.Process) { p.CDHash = strings.Repeat("0", 40) },
		"platform flag":   func(p *event.Process) { p.PlatformBinary = false; p.CDHash = strings.Repeat("1", 40) },
		"team ID":         func(p *event.Process) { p.TeamID = ""; p.PlatformBinary = false; p.CDHash = strings.Repeat("1", 40) },
	}
	for name, p := range map[string]event.Process{"platform": platform("com.apple.mds"), "team": team("com.example.backup")} {
		if d := Decide(Subject{Process: p, Severity: SeverityFreeze}, config.ModeLearning, allow); d.Action != ActionObserve {
			t.Fatalf("%s: complete process isn't allowed: %+v", name, d)
		}
		for field, f := range drop {
			if name == "team" && field == "platform flag" {
				continue // it never had one
			}
			q := p
			f(&q)
			for _, m := range []config.Mode{config.ModeLearning, config.ModeEnforcing} {
				if d := Decide(Subject{Process: q, Severity: SeverityFreeze}, m, allow); d.Action != ActionFreeze {
					t.Errorf("%s without its %s, %s: %s (%s)", name, field, m, d.Action, d.Reason)
				}
			}
		}
	}
}

func TestInterpretersCannotBeAllowed(t *testing.T) {
	for _, id := range []string{
		// Read with codesign on macOS 27.2.1.
		"com.apple.bash", "com.apple.zsh", "com.apple.sh", "com.apple.dash", "com.apple.ksh", "com.apple.csh",
		"com.apple.python3", "com.apple.perl", "com.apple.ruby", "com.apple.osascript", "com.tcltk.tclsh",
		"com.apple.expect", "com.apple.awk", "node", "python3-55554944e9d00cc08b2730af91d9f8cbc50e2ba2",
		// Other spellings: versions, case, vendors.
		"org.python.python", "python3.12", "python3.12-55554944e9d00cc08b2730af91d9f8cbc50e2ba2", "org.python.Python",
		"perl5.34", "ruby-3.3", "deno", "bun", "php", "lua5.4", "pwsh", "net.java.openjdk.java", "BASH", "fish",
	} {
		if !IsInterpreter(id) {
			t.Errorf("%s isn't recognised as an interpreter", id)
		}
		for _, r := range []Rule{
			{Name: "x", SigningID: id, PlatformBinary: true, Why: "w"},
			{Name: "x", SigningID: id, TeamID: "ABCDE12345", Why: "w"},
		} {
			if err := r.Validate(); !errors.Is(err, ErrInterpreter) {
				t.Errorf("%s: Validate = %v, want ErrInterpreter", id, err)
			}
			if _, err := NewAllowlist([]Rule{r}); !errors.Is(err, ErrInterpreter) {
				t.Errorf("%s: NewAllowlist = %v, want ErrInterpreter", id, err)
			}
		}
		// A cdhash rule doesn't say what it allows, so the process is
		// checked when it matches.
		a := mustAllow(t, Rule{Name: "build", CDHash: someHash, Why: "w"})
		if r, ok := a.Allowed(adhoc(id)); ok {
			t.Errorf("%s allowed by %+v", id, r)
		}
		if d := Decide(Subject{Process: adhoc(id), Severity: SeverityFreeze}, config.ModeLearning, a); d.Action != ActionFreeze {
			t.Errorf("%s: %+v", id, d)
		}
	}
	for _, id := range []string{"", "com.apple.mds", "com.example.backup", "com.example.shell-helper", "rg", "a.out", "com.apple.cat", "com.nodesource.app", "12"} {
		if IsInterpreter(id) {
			t.Errorf("%q is recognised as an interpreter", id)
		}
	}
	// An ordinary build can still be allowed by cdhash.
	if _, ok := mustAllow(t, Rule{Name: "build", CDHash: someHash, Why: "w"}).Allowed(adhoc("mytool")); !ok {
		t.Error("a cdhash rule doesn't allow its build")
	}
}

// An all-zero cdhash is what unsigned code reports, so a rule for it would
// allow every unsigned program.
func TestZeroCDHashRuleIsRefused(t *testing.T) {
	r := Rule{Name: "x", CDHash: strings.Repeat("0", 40), Why: "w"}
	if err := r.Validate(); err == nil {
		t.Error("accepted")
	}
}

// TestSeveritiesMatchTheCatalog keeps this package's names in step with the
// bait catalog's, which it doesn't import (it would pull in SQLite).
func TestSeveritiesMatchTheCatalog(t *testing.T) {
	if string(SeverityAlert) != string(bait.SeverityAlert) || string(SeverityFreeze) != string(bait.SeverityFreeze) {
		t.Error("severity names differ from the bait catalog's")
	}
	for _, c := range bait.Catalog() {
		if s := Severity(c.Severity); s != SeverityAlert && s != SeverityFreeze {
			t.Errorf("category %s has severity %q, which the policy doesn't know", c.Name, s)
		}
	}
}
