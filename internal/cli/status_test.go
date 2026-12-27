package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/daemon"
	"github.com/Mmolokii/trapline/internal/ipc"
	"github.com/Mmolokii/trapline/internal/source"
)

func TestStatus(t *testing.T) {
	up := time.Date(2026, 12, 26, 9, 0, 0, 0, time.Local)
	base := daemon.Status{
		Version: "v1", Protected: true, Mode: config.ModeLearning, Baits: 9, Agent: true, Started: up,
		Source: source.Health{State: source.StateHealthy}, LastDetection: up.Add(time.Hour),
	}
	problems := func(codes ...daemon.ProblemCode) (out []daemon.Problem) {
		for _, c := range codes {
			out = append(out, daemon.Problem{Code: c, Detail: "detail"})
		}
		return out
	}
	for name, tc := range map[string]struct {
		change    func(st *daemon.Status)
		err       error
		want, not []string
		fails     error
	}{
		"protected": {
			func(*daemon.Status) {}, nil,
			[]string{"PROTECTED\n", "learning", " 9\n", "2026-12-26 10:00:00", "v1, since 2026-12-26 09:00", "shown on this Mac's screen"},
			[]string{"NOT PROTECTED", "Problems"},
			nil,
		},
		"no agent": {
			func(st *daemon.Status) { st.Agent, st.Problems = false, problems(daemon.ProblemAgent) }, nil,
			[]string{"PROTECTED\n", "not shown: no agent is connected"},
			[]string{"NOT PROTECTED", "detail"},
			nil,
		},
		"nothing yet": {
			func(st *daemon.Status) { st.LastDetection = time.Time{} }, nil,
			[]string{"none since the daemon started"},
			[]string{"0001"},
			nil,
		},
		"not running": {func(st *daemon.Status) { *st = daemon.Status{} }, ipc.ErrNotRunning, []string{"NOT PROTECTED: the daemon isn't running"}, []string{"Mode"}, errNotProtected},
		"no access": {
			func(st *daemon.Status) {
				st.Protected, st.Source = false, source.Health{State: source.StateFailed, Reason: source.ReasonFDAMissing}
				st.Baits, st.Problems = 0, problems(daemon.ProblemSource, daemon.ProblemNoBaits)
			}, nil,
			[]string{"NOT PROTECTED: Full Disk Access is missing", "  no decoys are planted"},
			[]string{"may be missed"},
			errNotProtected,
		},
		"starting": {
			func(st *daemon.Status) { st.Protected, st.Source.State = false, source.StateStarting }, nil,
			[]string{"NOT PROTECTED: the daemon is starting"},
			nil, errNotProtected,
		},
		"stopped": {
			func(st *daemon.Status) {
				st.Protected, st.Source = false, source.Health{State: source.StateFailed, Reason: source.ReasonNotRoot}
			}, nil,
			[]string{"NOT PROTECTED: no file events arrive (failed not-root)"},
			nil, errNotProtected,
		},
		"no decoys": {
			func(st *daemon.Status) {
				st.Protected, st.Baits, st.Problems = false, 0, problems(daemon.ProblemNoBaits)
			}, nil,
			[]string{"NOT PROTECTED: no decoys are planted"},
			[]string{"Problems"},
			errNotProtected,
		},
		"degraded": {
			func(st *daemon.Status) {
				st.Source = source.Health{State: source.StateDegraded, Reason: source.ReasonDropped, Detail: "3 lost\x1b[2J"}
				st.Problems = problems(daemon.ProblemSource, daemon.ProblemBacklog, daemon.ProblemAudit)
			}, nil,
			[]string{"PROTECTED\n", "may be missed: 3 lost", "came faster", "audit-log: detail"},
			[]string{"NOT PROTECTED", "\x1b"},
			nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			st := base
			tc.change(&st)
			var out bytes.Buffer
			err := runStatus(t.Context(), &out, func(context.Context) (daemon.Status, error) { return st, tc.err }, false)
			if !errors.Is(err, tc.fails) {
				t.Errorf("error %v, want %v", err, tc.fails)
			}
			for _, s := range tc.want {
				if !strings.Contains(out.String(), s) {
					t.Errorf("no %q in:\n%s", s, out.String())
				}
			}
			for _, s := range tc.not {
				if strings.Contains(out.String(), s) {
					t.Errorf("%q in:\n%s", s, out.String())
				}
			}
		})
	}
}

func TestStatusUnknown(t *testing.T) {
	var out bytes.Buffer
	err := runStatus(t.Context(), &out, func(context.Context) (daemon.Status, error) { return daemon.Status{}, ipc.ErrNotDaemon }, false)
	if !errors.Is(err, ipc.ErrNotDaemon) || !strings.Contains(err.Error(), "isn't known") || out.Len() != 0 {
		t.Errorf("%v, %q", err, out.String())
	}
}

// Over a real socket, as JSON.
func TestStatusJSON(t *testing.T) {
	deps, handles := daemonRig(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runDaemon(ctx, &bytes.Buffer{}, deps) }()
	<-handles
	ask := askDaemon(deps.socket)
	var out bytes.Buffer
	if err := runStatus(ctx, &out, ask, true); !errors.Is(err, errNotProtected) { // nothing is planted
		t.Errorf("%v", err)
	}
	var st daemon.Status
	if err := json.Unmarshal(out.Bytes(), &st); err != nil || st.Mode != config.ModeEnforcing || st.Protected {
		t.Errorf("%v: %s", err, out.String())
	}
	cancel()
	<-done
	out.Reset()
	if err := runStatus(t.Context(), &out, ask, true); !errors.Is(err, ipc.ErrNotRunning) || out.Len() != 0 {
		t.Errorf("stopped: %v, %q", err, out.String())
	}
}

func TestCompletion(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish"} {
		var out bytes.Buffer
		root := NewRootCommand(&out, &out)
		root.SetArgs([]string{"completion", shell})
		if err := root.Execute(); err != nil || !strings.Contains(out.String(), "trapline") {
			t.Errorf("%s: %v", shell, err)
		}
	}
}
