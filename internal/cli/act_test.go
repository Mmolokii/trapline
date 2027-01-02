package cli

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Mmolokii/trapline/internal/daemon"
	"github.com/Mmolokii/trapline/internal/ipc"
	"github.com/Mmolokii/trapline/internal/respond"
)

func TestResumeAndKill(t *testing.T) {
	one := func(s respond.Status, reason string) []daemon.ActedProcess {
		return []daemon.ActedProcess{{PID: 42, Executable: "/tmp/evil\x1b[2J", Status: s, Reason: reason}}
	}
	const name = `/tmp/evil\x1b[2J (PID 42)`
	for _, tc := range []struct {
		name, method string
		got          []daemon.ActedProcess
		err          error
		out, wantErr string
	}{
		{"resumed", "resume", one(respond.StatusDone, ""), nil, "Resumed " + name + ".\n", ""},
		{"killed", "kill", one(respond.StatusDone, ""), nil, "Ended " + name + ".\n", ""},
		{"gone", "resume", one(respond.StatusExited, "x"), nil, name + " has already exited.\n", ""},
		{"replaced itself", "kill", []daemon.ActedProcess{{PID: 42, Executable: "/tmp/evil", Status: respond.StatusExited, PIDInUse: true}}, nil, "Couldn't end /tmp/evil (PID 42): that PID is another program now. It may be the same one, which replaced itself: see ps -p 42.\n", "couldn't end every process"},
		{"failed", "resume", one(respond.StatusFailed, "no\neffect"), nil, "Couldn't resume " + name + `: no\neffect.` + "\n", "couldn't resume every process"},
		{"protected", "kill", one(respond.StatusProtected, "protected"), nil, "Couldn't end " + name + ": protected.\n", "couldn't end every process"},
		{"one of two failed", "kill", append(one(respond.StatusFailed, "no"), one(respond.StatusDone, "")...), nil, "Couldn't end " + name + ": no.\nEnded " + name + ".\n", "couldn't end every process"},
		{"nothing frozen", "resume", nil, nil, "", "nothing is frozen for incident 0123abcd; if its program is, that was for an earlier one (see sudo trapline logs)"},
		{"not root", "kill", nil, ipc.Errorf(ipc.CodeForbidden, "x"), "", errNeedsRoot.Error()},
		{"unknown", "kill", nil, ipc.Errorf(ipc.CodeNotFound, "no incident"), "", "no incident; sudo trapline logs lists them all"},
		{"no daemon", "resume", nil, ipc.ErrNotRunning, "", ipc.ErrNotRunning.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var asked []string
			act := func(ctx context.Context, method, incident string) (daemon.Acted, error) {
				if _, ok := ctx.Deadline(); !ok {
					t.Error("no time limit")
				}
				asked = append(asked, method, incident)
				return daemon.Acted{Processes: tc.got}, tc.err
			}
			cmd := newResumeCommand(act)
			if tc.method == "kill" {
				cmd = newKillCommand(act)
			}
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SilenceErrors, cmd.SilenceUsage = true, true
			cmd.SetArgs([]string{"0123abcd"})
			err := cmd.Execute()
			if out.String() != tc.out || (err == nil) != (tc.wantErr == "") || err != nil && err.Error() != tc.wantErr {
				t.Errorf("%q, %v", out.String(), err)
			}
			if !slices.Equal(asked, []string{tc.method, "0123abcd"}) {
				t.Errorf("asked %v", asked)
			}
		})
	}
}

func TestResumeAndKillNeedOneIncident(t *testing.T) {
	act := func(context.Context, string, string) (daemon.Acted, error) {
		t.Error("asked")
		return daemon.Acted{}, errors.New("x")
	}
	for _, args := range [][]string{{}, {"a", "b"}} {
		for _, cmd := range []interface {
			SetArgs([]string)
			Execute() error
		}{newResumeCommand(act), newKillCommand(act)} {
			cmd.SetArgs(args)
			if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "1 arg") {
				t.Errorf("%v: %v", args, err)
			}
		}
	}
}
