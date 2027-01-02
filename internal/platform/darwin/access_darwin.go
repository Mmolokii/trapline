package darwin

import (
	"fmt"
	"os/user"
	"slices"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/Mmolokii/trapline/internal/ipc"
)

const adminGID = "80" // the admin group, fixed on macOS

// UserAccess says what a user may ask the daemon: only root may change
// anything (ADR 0015), and the user at the console and admins may read.
//
// An admin isn't enough for a change. Most people are admins on their own
// Mac, and so is the malware that runs as them.
func UserAccess(uid int) (ipc.Access, error) { return userAccess(uid, consoleUID, groupIDs) }

// ConsoleUser returns the user logged in at the screen, or false if nobody
// is.
func ConsoleUser() (uid int, ok bool) {
	uid, err := consoleUID()
	return uid, err == nil && uid != 0
}

func userAccess(uid int, console func() (int, error), groups func(uid int) ([]string, error)) (ipc.Access, error) {
	if uid == 0 {
		return ipc.Change, nil
	}
	g, errGroups := groups(uid)
	if errGroups == nil && slices.Contains(g, adminGID) {
		return ipc.Read, nil
	}
	c, err := console()
	if err != nil {
		return ipc.None, err
	}
	if c == uid {
		// If the groups are unknown, the console user can still read.
		return ipc.Read, nil
	}
	return ipc.None, errGroups
}

// consoleUID is the user logged in at the screen, or 0 if nobody is:
// loginwindow gives them /dev/console.
func consoleUID() (int, error) {
	var st unix.Stat_t
	if err := unix.Stat("/dev/console", &st); err != nil {
		return 0, fmt.Errorf("finding the console user: %w", err)
	}
	return int(st.Uid), nil
}

// groupIDs asks the directory rather than the connection: the kernel passes
// on at most 16 groups, and only those from when the process logged in.
func groupIDs(uid int) ([]string, error) {
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return nil, err
	}
	return u.GroupIds()
}
