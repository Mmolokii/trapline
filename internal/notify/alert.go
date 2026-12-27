package notify

import (
	"fmt"
	"path"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/policy"
	"github.com/Mmolokii/trapline/internal/respond"
)

// Alert is what the webhook sink sends, as JSON (docs/configuration.md). It
// says what happened to which file, never what is in the file.
type Alert struct {
	V        int       `json:"v"`
	ID       string    `json:"id"`
	Time     time.Time `json:"time"`
	Category string    `json:"category"`
	Decoy    string    `json:"decoy"`
	// Kind is what was done to the decoy, as in the audit log. With
	// "unfreeze" no decoy was touched: Process tried to wake Target. With
	// "stop-agent" it tried to stop Trapline's alerts.
	Kind     string `json:"kind"`
	Path     string `json:"path"`
	DestPath string `json:"dest_path,omitempty"`
	// Action is what the policy decided, "alert" or "freeze", and Results is
	// what came of it.
	Action      string    `json:"action"`
	Mode        string    `json:"mode"`
	Reason      string    `json:"reason"`
	Process     Process   `json:"process"`
	Parents     []Process `json:"parents"`
	Responsible *Process  `json:"responsible,omitempty"`
	Target      *Process  `json:"target,omitempty"`
	Results     []Result  `json:"results"`
}

// Process is a program that was running. The signing fields are only set for
// the one that touched the decoy, those acted on, and the target.
type Process struct {
	PID            int    `json:"pid"`
	Executable     string `json:"executable"`
	SigningID      string `json:"signing_id,omitempty"`
	TeamID         string `json:"team_id,omitempty"`
	CDHash         string `json:"cdhash,omitempty"`
	PlatformBinary bool   `json:"platform_binary,omitempty"`
	SignatureValid bool   `json:"signature_valid,omitempty"`
}

// Result is how one action ended, as in the audit log.
type Result struct {
	Action  string  `json:"action"`
	Status  string  `json:"status"`
	Reason  string  `json:"reason,omitempty"`
	Process Process `json:"process"`
}

func newAlert(r report, redactPaths bool, users Users) Alert {
	d := r.detection
	clean := escape
	if redactPaths {
		redact := newRedactor(r, users)
		clean = func(s string) string { return escape(redact(s)) }
	}
	proc := func(p event.Process) Process {
		return Process{
			PID: p.PID, Executable: clean(p.Executable), SigningID: clean(p.SigningID), TeamID: clean(p.TeamID),
			CDHash: clean(p.CDHash), PlatformBinary: p.PlatformBinary, SignatureValid: p.SignatureValid,
		}
	}
	parent := func(a detect.Ancestor) Process {
		p := Process{PID: a.PID, Executable: clean(a.Executable)}
		if p.Executable == "" {
			p.Executable = clean(a.Name)
		}
		return p
	}
	a := Alert{
		V: 1, ID: d.ID, Time: d.Time, Category: d.Category, Decoy: d.Decoy, Path: clean(d.Bait),
		Process: proc(d.Process), Parents: []Process{}, Results: []Result{},
	}
	if t := d.Detection; t != nil {
		a.Kind, a.DestPath = t.Kind, clean(t.DestPath)
		for _, p := range t.Ancestry {
			a.Parents = append(a.Parents, parent(p))
		}
		if t.Responsible != nil {
			p := parent(*t.Responsible)
			a.Responsible = &p
		}
		if t.Target != nil {
			p := proc(*t.Target)
			a.Target = &p
		}
	}
	if v := d.Decision; v != nil {
		a.Action, a.Mode, a.Reason = string(v.Action), string(v.Mode), clean(v.Reason)
	}
	for _, r := range r.actions {
		if r.Action != nil {
			a.Results = append(a.Results, Result{r.Action.Type, string(r.Action.Status), clean(r.Action.Reason), proc(r.Process)})
		}
	}
	return a
}

func (a Alert) title() string {
	if a.Kind == detect.KindStopAgent.String() {
		return "Trapline: attempt to stop its alerts"
	}
	if a.Target != nil {
		return "Trapline: attempt to wake a frozen program"
	}
	return "Trapline: a decoy was touched"
}

// maxValue is how much of one name or path a message shows. An attacker
// chooses their own, and mustn't push the rest out of the message.
const maxValue = 200

// plain and code are how a value from outside is shown in a message.
func plain(s string) string { return cut(s) }

// code is Discord's inline code, in which nothing is a link or a mention.
func code(s string) string { return "`" + strings.ReplaceAll(cut(s), "`", "'") + "`" }

// text describes the alert for people.
func (a Alert) text(show func(string) string) string {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	who := show(name(a.Process))
	switch {
	case a.Kind == detect.KindStopAgent.String():
		line("%s tried to stop the program that shows Trapline's alerts.", who)
	case a.Target != nil:
		line("%s tried to wake %s, which Trapline had frozen.", who, show(name(*a.Target)))
	default:
		line("%s %s the decoy %s", who, verb(a.Kind), show(a.Path))
		if a.DestPath != "" {
			line("To: %s", show(a.DestPath))
		}
	}
	line("Program: %s (PID %d), %s", show(a.Process.Executable), a.Process.PID, signer(a.Process, show))
	if len(a.Parents) > 0 && a.Parents[0].Executable != "" {
		line("Started by: %s", show(a.Parents[0].Executable))
	}
	if r := a.Responsible; r != nil && r.Executable != "" {
		line("On behalf of: %s", show(r.Executable))
	}
	b.WriteString(a.response(show))
	line("Time: %s", a.Time.Local().Format("2006-01-02 15:04:05 MST"))
	line("Incident: %s", a.ID)
	return b.String()
}

// response says what was done, and doesn't claim more than was confirmed.
func (a Alert) response(show func(string) string) string {
	if a.Action != string(policy.ActionFreeze) {
		return fmt.Sprintf("Not frozen: %s\n", show(a.Reason))
	}
	var frozen, other []string
	for i, r := range a.Results {
		if i == 5 {
			other = append(other, fmt.Sprintf("and %d more", len(a.Results)-i))
			break
		}
		p := fmt.Sprintf("%s (PID %d)", show(name(r.Process)), r.Process.PID)
		switch respond.Status(r.Status) {
		case respond.StatusDone, respond.StatusAlready:
			frozen = append(frozen, p)
		case respond.StatusExited:
			other = append(other, p+" had already exited")
		case respond.StatusProtected:
			other = append(other, p+" is one Trapline never freezes")
		default:
			other = append(other, p+" COULD NOT be frozen")
		}
	}
	out := ""
	if len(frozen) > 0 {
		out += "Frozen: " + strings.Join(frozen, ", ") + "\n"
	}
	if len(other) > 0 {
		out += "Not frozen: " + strings.Join(other, "; ") + "\n"
	}
	if out == "" {
		out = "Not frozen: nothing was done\n"
	}
	return out
}

func name(p Process) string {
	if p.Executable == "" {
		return "an unknown program"
	}
	return path.Base(p.Executable)
}

func verb(kind string) string {
	switch kind {
	case detect.KindRead.String():
		return "opened"
	case detect.KindWrite.String():
		return "opened for writing"
	case detect.KindRemove.String():
		return "deleted"
	case detect.KindMove.String():
		return "moved"
	case detect.KindCopy.String():
		return "copied"
	case detect.KindReplace.String():
		return "replaced"
	}
	return "touched"
}

func signer(p Process, show func(string) string) string {
	switch {
	case !p.SignatureValid:
		return "no valid signature"
	case p.PlatformBinary:
		return "part of macOS"
	case p.TeamID == "":
		return "ad-hoc signed, so by nobody known"
	}
	return "signed by team " + show(p.TeamID)
}

// cut shortens s to maxValue characters. The end of a path says more than
// its start.
func cut(s string) string { return cutTo(s, maxValue) }

func cutTo(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return "…" + string(r[len(r)-n+1:])
}

// cutBytes shortens s to at most n bytes.
func cutBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	n -= len("…")
	for !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}
