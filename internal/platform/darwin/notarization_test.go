package darwin

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/policy"
)

var _ policy.NotarizationChecker = Notarization{}

func TestCheckNotarization(t *testing.T) {
	boom := errors.New("boom")
	cases := []struct {
		name     string
		statuses []int // one per question
		checkErr error
		fetchErr error
		want     policy.Notarization
		wantErr  string
		fetches  int
	}{
		{name: "known offline", statuses: []int{codeOK}, want: policy.Notarized},
		{name: "ticket found online", statuses: []int{codeReqFailed, codeOK}, want: policy.Notarized, fetches: 1},
		{name: "no ticket", statuses: []int{codeReqFailed, codeReqFailed}, want: policy.NotNotarized, fetches: 1},
		{name: "exited", statuses: []int{codeNoSuchCode}, wantErr: "exited"},
		{name: "exited during the lookup", statuses: []int{codeReqFailed, codeNoSuchCode}, wantErr: "exited", fetches: 1},
		{name: "another error", statuses: []int{-67061}, wantErr: "-67061"},
		{name: "check fails", statuses: []int{codeOK}, checkErr: boom, wantErr: "boom"},
		{name: "lookup fails", statuses: []int{codeReqFailed}, fetchErr: boom, wantErr: "ticket: boom", fetches: 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			asked, fetches := 0, 0
			n := Notarization{
				check: func(pid int, v uint32) (int, error) {
					if pid != 42 || v != 7 {
						t.Errorf("asked about %d.%d", pid, v)
					}
					asked++
					return c.statuses[asked-1], c.checkErr
				},
				fetch: func(_ context.Context, path string) error {
					if path != "/bin/x" {
						t.Errorf("looked up %q", path)
					}
					fetches++
					return c.fetchErr
				},
			}
			got, err := n.CheckNotarization(t.Context(), event.Process{PID: 42, PIDVersion: 7, Executable: "/bin/x"})
			if got != c.want {
				t.Errorf("got %v, want %v", got, c.want)
			}
			if (err == nil) != (c.wantErr == "") || (err != nil && !strings.Contains(err.Error(), c.wantErr)) {
				t.Errorf("err = %v, want %q", err, c.wantErr)
			}
			if asked != len(c.statuses) || fetches != c.fetches {
				t.Errorf("%d questions and %d lookups, want %d and %d", asked, fetches, len(c.statuses), c.fetches)
			}
		})
	}
}
