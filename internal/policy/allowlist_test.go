package policy

import (
	"strings"
	"testing"

	"github.com/Mmolokii/trapline/internal/event"
)

const mdsPath = "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/mds"

func apple(signingID string) event.Process {
	return event.Process{PID: 363, PIDVersion: 1, Executable: "/System/x", SigningID: signingID, PlatformBinary: true, SignatureValid: true}
}

func TestDefaultAllowlistCoversAppleServicesThatReadEveryFile(t *testing.T) {
	a := DefaultAllowlist()
	// Signing IDs read with codesign on macOS 27.2.1 (see defaults.go).
	for _, id := range []string{
		"com.apple.mds", "com.apple.mds_stores", "com.apple.mdworker", "com.apple.mdworker_shared", "com.apple.mdsync", // Spotlight
		"com.apple.backupd", "com.apple.backupd-helper", // Time Machine
		"com.apple.quicklook.ThumbnailsAgent", "com.apple.QuickLookDaemon", // QuickLook thumbnails
		"com.apple.bird", "com.apple.fileproviderd", "com.apple.cloudd", // iCloud Drive and file providers
	} {
		if r, ok := a.Allowed(apple(id)); !ok {
			t.Errorf("%s isn't allowed", id)
		} else if r.Name == "" || r.Why == "" {
			t.Errorf("%s: rule %+v has no name or reason", id, r)
		}
	}
}

func TestAllowlistNeverMatchesByPathOrName(t *testing.T) {
	a := DefaultAllowlist()
	cases := map[string]event.Process{
		// The ADR 0005 case: a non-platform binary dressed up as Spotlight.
		"mds's path, not a platform binary":            {Executable: mdsPath, SigningID: "com.apple.mds", SignatureValid: true},
		"mds's name, ad-hoc signed":                    {Executable: "/private/tmp/mds", SigningID: "mds", SignatureValid: true},
		"Apple's ID with a team, not platform":         {Executable: "/Applications/X.app/x", SigningID: "com.apple.mds", TeamID: "ABCDE12345", SignatureValid: true},
		"a platform binary that isn't on the list":     apple("com.apple.osascript"),
		"the spacebar preview (reported, not ignored)": apple("com.apple.quicklook.QuickLookUIService"),
		"unsigned": {Executable: mdsPath},
	}
	for name, p := range cases {
		if r, ok := a.Allowed(p); ok {
			t.Errorf("%s: allowed by %+v", name, r)
		}
	}
}

func TestRuleMatching(t *testing.T) {
	team := Rule{Name: "1Password", SigningID: "com.1password.1password", TeamID: "2BUA8C4S2C", Why: "reads its own vault"}
	hash := Rule{Name: "my script", CDHash: "ABCDEF0123456789abcdef0123456789abcdef01", Why: "user allowed this build"}
	cases := []struct {
		r    Rule
		p    event.Process
		want bool
	}{
		{team, event.Process{SigningID: "com.1password.1password", TeamID: "2BUA8C4S2C", SignatureValid: true}, true},
		{team, event.Process{SigningID: "com.1password.1password", TeamID: "OTHERTEAM1", SignatureValid: true}, false},
		{team, event.Process{SigningID: "com.1password.1password", SignatureValid: true}, false}, // ad-hoc copy of the ID
		{team, event.Process{SigningID: "com.other", TeamID: "2BUA8C4S2C", SignatureValid: true}, false},
		{hash, event.Process{CDHash: "abcdef0123456789abcdef0123456789abcdef01", SignatureValid: true}, true}, // hex case doesn't matter
		{hash, event.Process{CDHash: "0000000000000000000000000000000000000000", SignatureValid: true}, false},
		{hash, event.Process{}, false},
		// Tampered with while running: the identity is there but not valid.
		{team, event.Process{SigningID: "com.1password.1password", TeamID: "2BUA8C4S2C"}, false},
		{hash, event.Process{CDHash: "abcdef0123456789abcdef0123456789abcdef01"}, false},
		{Rule{Name: "Spotlight", SigningID: "com.apple.mds", PlatformBinary: true}, event.Process{SigningID: "com.apple.mds", PlatformBinary: true}, false},
		{Rule{Name: "empty"}, event.Process{}, false},
		{Rule{Name: "ID only", SigningID: "x"}, event.Process{SigningID: "x", SignatureValid: true}, false},
	}
	for i, c := range cases {
		if got := c.r.Matches(c.p); got != c.want {
			t.Errorf("case %d (%s): got %v", i, c.r.Name, got)
		}
	}
}

func TestRuleValidate(t *testing.T) {
	good := []Rule{
		{Name: "a", SigningID: "com.apple.mds", PlatformBinary: true, Why: "w"},
		{Name: "b", SigningID: "x", TeamID: "ABCDE12345", Why: "w"},
		{Name: "c", CDHash: "abcdef0123456789abcdef0123456789abcdef01", Why: "w"},
	}
	for _, r := range good {
		if err := r.Validate(); err != nil {
			t.Errorf("%s: %v", r.Name, err)
		}
	}
	bad := map[string]Rule{
		"no name":                {SigningID: "x", PlatformBinary: true, Why: "w"},
		"no reason":              {Name: "x", SigningID: "x", PlatformBinary: true},
		"signing ID alone":       {Name: "x", SigningID: "x", Why: "w"},
		"platform without ID":    {Name: "x", PlatformBinary: true, Why: "w"},
		"team without ID":        {Name: "x", TeamID: "ABCDE12345", Why: "w"},
		"platform and team":      {Name: "x", SigningID: "x", PlatformBinary: true, TeamID: "ABCDE12345", Why: "w"},
		"cdhash not hex":         {Name: "x", CDHash: "not-a-hash", Why: "w"},
		"cdhash with other keys": {Name: "x", CDHash: "abcdef0123456789abcdef0123456789abcdef01", SigningID: "x", Why: "w"},
	}
	for name, r := range bad {
		if err := r.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, r := range DefaultAllowlist().Rules() {
		if err := r.Validate(); err != nil {
			t.Errorf("default rule %s: %v", r.Name, err)
		}
		if !r.PlatformBinary || !strings.HasPrefix(r.SigningID, "com.apple.") {
			t.Errorf("default rule %s must be an Apple platform binary", r.Name)
		}
	}
}

func TestNewAllowlistRejectsInvalidRules(t *testing.T) {
	if _, err := NewAllowlist([]Rule{{Name: "bad"}}); err == nil {
		t.Error("an invalid rule was accepted")
	}
	a, err := NewAllowlist([]Rule{{Name: "ok", SigningID: "s", TeamID: "ABCDE12345", Why: "w"}})
	if err != nil || len(a.Rules()) != 1 {
		t.Errorf("%v %v", a, err)
	}
}
