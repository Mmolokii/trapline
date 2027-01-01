package notify

import (
	"strings"
	"testing"

	"github.com/Mmolokii/trapline/internal/audit"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/policy"
	"github.com/Mmolokii/trapline/internal/respond"
)

func TestMessage(t *testing.T) {
	result := func(s ...respond.Status) func(*audit.Record) []audit.Record {
		return func(d *audit.Record) (out []audit.Record) {
			for _, s := range s {
				out = append(out, audit.Record{Process: d.Process, Action: &audit.Action{Type: "freeze", Status: s}})
			}
			return out
		}
	}
	for name, tc := range map[string]struct {
		change      func(*audit.Record) []audit.Record
		title, body string
	}{
		"frozen":       {result(respond.StatusDone), "Trapline froze “x”", "“x” opened the decoy “seed.seco” (wallet). Incident 01234567: sudo trapline logs"},
		"with parents": {result(respond.StatusDone, respond.StatusAlready), "Trapline froze “x” and 1 more", "opened"},
		"failed":       {result(respond.StatusDone, respond.StatusFailed), "Trapline COULDN'T freeze “x”", "1 program(s) still running."},
		"exited":       {result(respond.StatusExited), "Trapline: “x” had already exited", "opened"},
		"alert only": {func(d *audit.Record) []audit.Record {
			d.Decision = &policy.Decision{Action: policy.ActionAlert, Reason: "learning mode only alerts"}
			return nil
		}, "Trapline: not frozen, please check", "(wallet). Learning mode only alerts. Incident"},
		"woken": {func(d *audit.Record) []audit.Record {
			d.Detection.Kind, d.Detection.Target = "unfreeze", &event.Process{Executable: "/t/thief"}
			return result(respond.StatusDone)(d)
		}, "Trapline froze “x”", "“x” tried to wake “thief”, which was frozen."},
		"woken, no target": {func(d *audit.Record) []audit.Record { d.Detection.Kind = "unfreeze"; return nil }, "", "wake a program"},
		"agent":            {func(d *audit.Record) []audit.Record { d.Detection.Kind = "stop-agent"; return nil }, "", "tried to stop Trapline's alerts."},
		"hostile name": {func(d *audit.Record) []audit.Record {
			d.Process.Executable = "/t/" + strings.Repeat("a", 500) + "\n\u202e"
			return nil
		}, "", "“…aaa"},
	} {
		d, _ := sample()
		acts := tc.change(&d)
		m := NewMessage(d, acts)
		if tc.title != "" && m.Title != tc.title || !strings.Contains(m.Body, tc.body) {
			t.Errorf("%s: %q, %q", name, m.Title, m.Body)
		}
		if len(m.Title)+len(m.Body) > 1000 || strings.ContainsAny(m.Title+m.Body, "\n\u202e") {
			t.Errorf("%s: %q, %q", name, m.Title, m.Body)
		}
	}
	if m := NewMessage(audit.Record{ID: "ab"}, nil); !strings.Contains(m.Body, "an unknown program") || !strings.Contains(m.Body, "Incident ab") {
		t.Errorf("%+v", m)
	}
}

func TestStopAgentText(t *testing.T) {
	a := Alert{Kind: "stop-agent", Action: "alert", Target: &Process{}}
	if s := a.text(plain); !strings.Contains(s, "tried to stop the program that shows") || !strings.Contains(a.title(), "stop its alerts") {
		t.Error(s)
	}
}
