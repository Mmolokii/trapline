package darwin

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Launchd controls launchd jobs through Apple's launchctl.
type Launchd struct {
	run    func(ctx context.Context, args ...string) (out string, exit int, err error)
	domain string // launchctl's name for whose jobs they are
}

// NewLaunchd returns the Mac's own jobs, the daemons. Changing them needs
// root.
func NewLaunchd() Launchd { return Launchd{run: launchctl, domain: "system"} }

// NewUserLaunchd returns the jobs in the session of a user who is logged in
// at the screen, the agents.
func NewUserLaunchd(uid int) Launchd {
	return Launchd{run: launchctl, domain: "gui/" + strconv.Itoa(uid)}
}

// noSuchJob is launchctl's exit code for a job it doesn't know (measured on
// macOS 27.2.1).
const noSuchJob = 113

const (
	launchctlTimeout = 30 * time.Second
	unloadTimeout    = 40 * time.Second // more than the daemon's ExitTimeOut
	unloadPoll       = 100 * time.Millisecond
)

func launchctl(ctx context.Context, args ...string) (string, int, error) {
	ctx, cancel := context.WithTimeout(ctx, launchctlTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/launchctl", args...) //nolint:gosec // G204: fixed program, our own arguments
	cmd.Env = []string{}
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.Exited() {
		return strings.TrimSpace(string(out)), exit.ExitCode(), nil
	}
	return strings.TrimSpace(string(out)), 0, err
}

func (l Launchd) must(args ...string) error {
	out, exit, err := l.run(context.Background(), args...)
	switch {
	case err != nil:
		return fmt.Errorf("launchctl %s: %w", args[0], err)
	case exit != 0:
		return fmt.Errorf("launchctl %s: exit status %d: %s", args[0], exit, out)
	}
	return nil
}

// Loaded reports whether launchd has the job.
func (l Launchd) Loaded(label string) (bool, error) {
	out, exit, err := l.run(context.Background(), "print", l.domain+"/"+label)
	switch {
	case err != nil:
		return false, fmt.Errorf("launchctl print: %w", err)
	case exit == noSuchJob:
		return false, nil
	case exit != 0:
		return false, fmt.Errorf("launchctl print: exit status %d: %s", exit, out)
	}
	return true, nil
}

// Load starts the job in plist, now and at every start or login, even if
// the user had disabled it.
func (l Launchd) Load(label, plist string) error {
	if err := l.must("enable", l.domain+"/"+label); err != nil {
		return err
	}
	return l.must("bootstrap", l.domain, plist)
}

// Unload stops the job and waits until launchd has let go of it.
func (l Launchd) Unload(label string) error {
	// It can report an error while the job is still on its way out, so what
	// counts is whether the job goes.
	stopErr := l.must("bootout", l.domain+"/"+label)
	for end := time.Now().Add(unloadTimeout); ; time.Sleep(unloadPoll) {
		loaded, err := l.Loaded(label)
		switch {
		case err != nil:
			return err
		case !loaded:
			return nil
		case time.Now().After(end):
			return errors.Join(fmt.Errorf("it is still running after %v", unloadTimeout), stopErr)
		}
	}
}
