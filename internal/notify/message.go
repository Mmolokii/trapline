package notify

import (
	"fmt"
	"path"
	"time"

	"github.com/Mmolokii/trapline/internal/audit"
	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/policy"
	"github.com/Mmolokii/trapline/internal/respond"
)

// Message is an alert as a notification on this Mac: short, and with every
// name as it is.
type Message struct {
	ID    string    `json:"id"`
	Time  time.Time `json:"time"`
	Title string    `json:"title"`
	Body  string    `json:"body"`
}

// maxShort is how much of a name fits in a notification.
const maxShort = 60

// NewMessage describes a detection and what was done about it.
func NewMessage(detection audit.Record, actions []audit.Record) Message {
	a := newAlert(report{detection, actions}, false, nil)
	short := func(s string) string { return "“" + cutTo(s, maxShort) + "”" }
	who := short(name(a.Process))
	m := Message{ID: a.ID, Time: a.Time}

	switch a.Kind {
	case detect.KindUnfreeze.String():
		target := "a program"
		if a.Target != nil {
			target = short(name(*a.Target))
		}
		m.Body = fmt.Sprintf("%s tried to wake %s, which was frozen.", who, target)
	case detect.KindStopAgent.String():
		m.Body = fmt.Sprintf("%s tried to stop Trapline's alerts.", who)
	default:
		m.Body = fmt.Sprintf("%s %s the decoy %s (%s).", who, verb(a.Kind), short(path.Base(a.Path)), a.Category)
	}

	frozen, running := 0, 0
	for _, r := range a.Results {
		switch respond.Status(r.Status) {
		case respond.StatusDone, respond.StatusAlready:
			frozen++
		case respond.StatusExited:
		default:
			running++
		}
	}
	switch {
	case a.Action != string(policy.ActionFreeze):
		m.Title = "Trapline: not frozen, please check"
		m.Body += " " + upper(cutTo(a.Reason, 2*maxShort)) + "."
	case running > 0:
		m.Title = "Trapline COULDN'T freeze " + who
		m.Body += fmt.Sprintf(" %d program(s) still running.", running)
	case frozen > 0:
		m.Title = "Trapline froze " + who
		if frozen > 1 {
			m.Title += fmt.Sprintf(" and %d more", frozen-1)
		}
	default:
		m.Title = "Trapline: " + who + " had already exited"
	}
	id := a.ID
	if len(id) > 8 {
		id = id[:8]
	}
	m.Body += fmt.Sprintf(" Incident %s: sudo trapline logs", id)
	return m
}

func upper(s string) string {
	if s != "" && s[0] >= 'a' && s[0] <= 'z' {
		return string(s[0]-'a'+'A') + s[1:]
	}
	return s
}
