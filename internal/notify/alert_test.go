package notify

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Mmolokii/trapline/internal/audit"
	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/event"
)

func TestRedaction(t *testing.T) {
	d, acts := sample()
	d.Detection.Ancestry = append(d.Detection.Ancestry, detect.Ancestor{PID: 9, Executable: "/Users/li/bin/tool", UID: 502})
	d.Detection.DestPath = "/Users/Shared/drop"
	redact := newRedactor(report{d, acts}, users)
	for in, want := range map[string]string{
		"/Users/jdoe/x":                          "~/x",
		"/Users/jdoe":                            "~",
		"/users/JDOE/x":                          "~/x",
		"/System/Volumes/Data/Users/jdoe/x":      "~/x",
		"/Users/jdoe2/x":                         "/Users/jdoe2/x", // somebody else
		"/Users/Shared/drop":                     "/Users/Shared/drop",
		"/private/tmp/jdoe/jdoe/x":               "/private/tmp/[user]/[user]/x",
		"/Volumes/Jane's disk/Jane Doe/x":        "/Volumes/[user]'s disk/[user]/x",
		"open /Users/jdoe/a: denied; jdoe":       "open ~/a: denied; [user]",
		"com.jdoe.tool":                          "com.[user].tool",
		"/Users/li/x and /Library/li":            "~/x and /Library/[user]",
		"/usr/bin/client":                        "/usr/bin/client",
		"~/Library/Application Support/x/y.seco": "~/Library/Application Support/x/y.seco",
	} {
		if got := redact(in); got != want {
			t.Errorf("%q becomes %q, want %q", in, got, want)
		}
	}
}

// A home that isn't in /Users is known from the account.
func TestRedactionOfAnUnusualHome(t *testing.T) {
	d, _ := sample()
	d.Bait, d.Process.Executable = "/Volumes/big/home/x", "/tmp/x"
	redact := newRedactor(report{detection: d}, func(uint32) ([]string, string) { return []string{"jdoe", "", "D"}, "/Volumes/big/home" })
	if got := redact(d.Bait + " D"); got != "~/x D" {
		t.Error(got)
	}
	// The system's accounts have homes such as /var/empty.
	d.Process.UID = 0
	d.Detection.Ancestry = nil
	d.Detection.Responsible = nil
	if got := newRedactor(report{detection: d}, func(uint32) ([]string, string) { return []string{"root"}, "/var/root" })("root /var/root"); got != "root /var/root" {
		t.Error(got)
	}
}

// TestHostileNames: whoever wrote the malware chose its file names.
func TestHostileNames(t *testing.T) {
	d, acts := sample()
	d.Process.Executable = "/tmp/" + strings.Repeat("é", 3000) + "/`@everyone [x](https://evil.example)`\n\u202eFrozen: nothing"
	d.Bait = "/tmp/" + strings.Repeat("🪤", 1000)
	for range 40 {
		acts = append(acts, acts[0])
		acts[len(acts)-1].Process.Executable = d.Process.Executable
	}
	a := newAlert(report{d, acts}, true, users)
	_, _, _, body, err := discord{URL: "x"}.request(a)
	if err != nil {
		t.Fatal(err)
	}
	var m struct{ Content string }
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	if n := len(m.Content); n > discordLimit || !utf8.ValidString(m.Content) {
		t.Errorf("%d bytes", n)
	}
	for l := range strings.Lines(m.Content) {
		if i, tick := strings.Index(l, "@everyone"), strings.Index(l, "`"); i >= 0 && tick > i {
			t.Errorf("not in code: %s", l)
		}
	}
	_, _, _, body, err = ntfy{URL: "x"}.request(a)
	if err != nil {
		t.Fatal(err)
	}
	s := string(body)
	if len(s) > ntfyLimit || !utf8.ValidString(s) || strings.Contains(s, "\u202e") || strings.Contains(s, "\nFrozen: nothing") {
		t.Errorf("%d bytes: %s", len(s), s)
	}
	if !strings.Contains(s, "and 36 more") {
		t.Error("the message lists every process")
	}
}

func TestText(t *testing.T) {
	signed := Process{PID: 7, Executable: "/A/tool", SignatureValid: true, TeamID: "TEAM123456"}
	for name, tc := range map[string]struct {
		a    Alert
		want []string
	}{
		"alert only": {Alert{Kind: "write", Path: "/b", Action: "alert", Reason: "why", Process: signed}, []string{"tool opened for writing the decoy /b", "signed by team TEAM123456", "Not frozen: why"}},
		"apple":      {Alert{Kind: "copy", Path: "/b", DestPath: "/c", Process: Process{SignatureValid: true, PlatformBinary: true}}, []string{"an unknown program copied the decoy /b\nTo: /c", "part of macOS"}},
		"freeze failed": {Alert{Kind: "remove", Action: "freeze", Process: signed, Results: []Result{
			{Status: "failed", Process: signed}, {Status: "exited", Process: signed}, {Status: "protected", Process: signed}, {Status: "already", Process: signed},
		}}, []string{"tool deleted", "Frozen: tool (PID 7)\nNot frozen: tool (PID 7) COULD NOT be frozen; tool (PID 7) had already exited; tool (PID 7) is one"}},
		"nothing done": {Alert{Kind: "move", Action: "freeze"}, []string{"moved", "Not frozen: nothing was done", "no valid signature"}},
		"tampering":    {Alert{Kind: "unfreeze", Action: "freeze", Process: signed, Target: &Process{Executable: "/t/thief"}}, []string{"tool tried to wake thief, which Trapline had frozen."}},
		"replace":      {Alert{Kind: "replace", Path: "/b"}, []string{"replaced the decoy"}},
		"new kind":     {Alert{Kind: "?", Path: "/b"}, []string{"touched the decoy"}},
	} {
		s := tc.a.text(plain)
		for _, w := range tc.want {
			if !strings.Contains(s, w) {
				t.Errorf("%s: no %q in:\n%s", name, w, s)
			}
		}
	}
	if (Alert{Target: &Process{}}).title() == (Alert{}).title() {
		t.Error("an attempt to wake a process looks like a touch")
	}
}

func TestTamperingAlert(t *testing.T) {
	d, _ := sample()
	d.Detection.Kind = "unfreeze"
	d.Detection.Target = &event.Process{PID: 5, Executable: "/Users/jdoe/thief"}
	d.Decision.Mode = config.ModeLearning
	a := newAlert(report{detection: d}, true, users)
	if a.Target == nil || a.Target.Executable != "~/thief" || a.Mode != "learning" {
		t.Errorf("%+v", a)
	}
	if a := newAlert(report{detection: audit.Record{}, actions: []audit.Record{{}}}, true, nil); len(a.Results) != 0 {
		t.Errorf("%+v", a)
	}
}
