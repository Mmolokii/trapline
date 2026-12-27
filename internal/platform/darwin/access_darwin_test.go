package darwin

import (
	"errors"
	"os"
	"testing"

	"github.com/Mmolokii/trapline/internal/ipc"
)

func TestUserAccess(t *testing.T) {
	down := errors.New("down")
	groups := func(uid int) ([]string, error) {
		switch uid {
		case 502:
			return []string{"20", "80"}, nil
		case 599:
			return []string{"80"}, down // not to be believed
		}
		return []string{"20", "800", "8"}, nil
	}
	for _, tc := range []struct {
		name       string
		uid        int
		console    int
		consoleErr error
		want       ipc.Access
		err        error
	}{
		{"root", 0, 501, down, ipc.Change, nil},
		{"console user", 501, 501, nil, ipc.Read, nil},
		{"someone else", 501, 505, nil, ipc.None, nil},
		{"nobody logged in", 501, 0, nil, ipc.None, nil},
		{"admin", 502, 501, nil, ipc.Change, nil},
		{"admin, console unknown", 502, 0, down, ipc.Change, nil},
		{"console unknown", 501, 501, down, ipc.None, down},
		{"groups unknown", 599, 501, nil, ipc.None, down},
		{"groups unknown, console user", 599, 599, nil, ipc.Read, nil},
	} {
		got, err := userAccess(tc.uid, func() (int, error) { return tc.console, tc.consoleErr }, groups)
		if got != tc.want || !errors.Is(err, tc.err) {
			t.Errorf("%s: %v, %v", tc.name, got, err)
		}
	}
}

// The real lookups. Whoever runs the tests is in some group.
func TestAccessLookups(t *testing.T) {
	if g, err := groupIDs(os.Getuid()); err != nil || len(g) == 0 {
		t.Errorf("groups = %v, %v", g, err)
	}
	if _, err := groupIDs(987654); err == nil {
		t.Error("found groups for a user that doesn't exist")
	}
	if uid, err := consoleUID(); err != nil || uid < 0 {
		t.Errorf("console = %d, %v", uid, err)
	}
	if a, err := UserAccess(0); a != ipc.Change || err != nil {
		t.Errorf("root = %v, %v", a, err)
	}
}
