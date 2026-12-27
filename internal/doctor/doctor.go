//go:build unix

// Package doctor finds out why Trapline isn't protecting a Mac, and says how
// to fix it. It only looks: it changes nothing.
package doctor

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/Mmolokii/trapline/internal/bait"
	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/daemon"
	"github.com/Mmolokii/trapline/internal/install"
	"github.com/Mmolokii/trapline/internal/ipc"
	"github.com/Mmolokii/trapline/internal/source"
)

// State is how a check went.
type State string

// The states.
const (
	OK      State = "ok"
	Warn    State = "warning" // it works, but not fully
	Fail    State = "FAILED"
	Skipped State = "skipped" // it couldn't be checked; Fix says what is needed
)

// Check is the outcome of one check.
type Check struct {
	Name   string
	State  State
	Detail string
	// Fix says exactly what to do. Every check that isn't OK has one.
	Fix string
	// FullDiskAccess is set if the fix is in that pane of System Settings.
	FullDiskAccess bool
}

// Options are what the checks look at.
type Options struct {
	Installer install.Installer
	Socket    ipc.Socket
	// Status asks the running daemon.
	Status     func(ctx context.Context) (daemon.Status, error)
	LoadConfig func() error
	// Baits returns the state of every planted path. An error that is
	// fs.ErrPermission means that it needs root.
	Baits func() ([]bait.CheckResult, error)
	// Version and Build are this program's own.
	Version, Build string
}

const reinstall = "sudo trapline install"

// Run does every check, in the order in which to fix what is wrong.
func Run(ctx context.Context, o Options) []Check {
	out := o.installed()
	loaded, job := o.job()
	out = append(out, job, o.configuration())
	st, answers := o.daemon(ctx, loaded)
	out = append(out, answers)
	running := answers.State != Fail
	if running {
		out = append(out, o.socket(), o.version(st), o.access(st), events(st), alerts(st))
		out = append(out, problems(st, filepath.Join(o.Installer.Logs, install.DaemonLog))...)
	}
	return append(out, o.baits(running, st))
}

// installed checks that only root can change what root runs.
func (o Options) installed() []Check {
	const name = "installed files"
	var out []Check
	missing := false
	for _, p := range o.Installer.Check() {
		c := Check{Name: name, State: Fail, Detail: p.Err.Error(), Fix: reinstall}
		switch {
		case errors.Is(p.Err, fs.ErrNotExist):
			if missing {
				continue // one line is enough
			}
			missing = true
			c.Detail = p.Path + " is missing"
		case errors.Is(p.Err, install.ErrInsecure) && p.Folder:
			c.Fix = fmt.Sprintf("sudo chown root:wheel '%s' && sudo chmod 755 '%s'\nThen install again from a copy you trust, because what is inside may have been changed: %s", p.Path, p.Path, reinstall)
		case errors.Is(p.Err, install.ErrInsecure):
			c.Fix = "Someone may have changed it. Install again from a copy you trust: " + reinstall
		case errors.Is(p.Err, install.ErrDiffers):
			c.State = Warn
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return []Check{{Name: name, State: OK, Detail: "only root can change them"}}
	}
	return out
}

func (o Options) job() (loaded bool, c Check) {
	c = Check{Name: "launchd job", State: OK, Detail: "starts with the Mac"}
	loaded, err := o.Installer.Launchd.Loaded(install.Label)
	switch {
	case err != nil:
		c.State, c.Detail, c.Fix = Fail, err.Error(), "Restart the Mac, then run this again."
	case !loaded:
		c.State, c.Detail, c.Fix = Fail, "launchd doesn't know the daemon", reinstall
	}
	return loaded, c
}

func (o Options) configuration() Check {
	err := o.LoadConfig()
	if errors.Is(err, fs.ErrPermission) { // it holds the address of an alert service
		return Check{Name: "configuration", State: Skipped, Detail: "only root may read it", Fix: "sudo trapline doctor"}
	}
	if err != nil {
		return Check{
			Name: "configuration", State: Fail, Detail: err.Error(),
			Fix: fmt.Sprintf("Correct %s, or remove it to use the defaults. Then: %s", config.DefaultPath, o.restart()),
		}
	}
	return Check{Name: "configuration", State: OK, Detail: "valid"}
}

func (o Options) restart() string { return "sudo launchctl kickstart -k system/" + install.Label }

func (o Options) daemon(ctx context.Context, loaded bool) (daemon.Status, Check) {
	c := Check{Name: "daemon", State: OK}
	st, err := o.Status(ctx)
	var refused *ipc.Error
	switch {
	case err == nil:
		c.Detail = fmt.Sprintf("version %s, running since %s", st.Version, st.Started.Local().Format("2006-01-02 15:04"))
		return st, c
	case errors.Is(err, ipc.ErrNotRunning) && !loaded:
		c.Fix = reinstall
	case errors.Is(err, ipc.ErrNotDaemon):
		c.Fix = fmt.Sprintf("Another program has taken Trapline's socket, %s. Find out which one: sudo lsof '%s'", o.Socket.Path, o.Socket.Path)
	case errors.As(err, &refused) && refused.Code == ipc.CodeForbidden:
		c.Fix = "Only root and the user at the screen may ask. Run it again with sudo."
	default:
		c.Fix = fmt.Sprintf("Its log says why: sudo tail '%s'\nThen: %s", filepath.Join(o.Installer.Logs, install.DaemonLog), o.restart())
	}
	c.State, c.Detail = Fail, err.Error()
	return st, c
}

func (o Options) socket() Check {
	c := Check{Name: "socket", State: OK, Detail: "every user can connect; the daemon decides what each may do"}
	fi, err := os.Lstat(o.Socket.Path)
	switch {
	case err != nil:
		c.State, c.Detail = Fail, err.Error()
	case fi.Mode() != fs.ModeSocket|0o666:
		c.State, c.Detail = Fail, fmt.Sprintf("%s has mode %v, not %v", o.Socket.Path, fi.Mode(), fs.ModeSocket|0o666)
	}
	if c.State == Fail {
		c.Fix = o.restart()
	}
	return c
}

func (o Options) version(st daemon.Status) Check {
	if st.Version == o.Version {
		return Check{Name: "version", State: OK, Detail: "the daemon and this command are the same"}
	}
	return Check{
		Name: "version", State: Warn, Detail: fmt.Sprintf("the daemon is %s, this command is %s", st.Version, o.Version),
		Fix: "Run this from the newer of the two: " + reinstall,
	}
}

func (o Options) access(st daemon.Status) Check {
	c := Check{Name: "Full Disk Access", State: OK, Detail: "granted"}
	switch {
	case st.Source.Reason != source.ReasonFDAMissing && st.Source.State.Protecting():
	case st.Source.Reason != source.ReasonFDAMissing:
		c.State, c.Detail, c.Fix = Skipped, "not known while no events arrive", "Fix the check below first."
	case st.GrantedToOlderBuild:
		c = Check{
			Name: c.Name, State: Fail, FullDiskAccess: true,
			Detail: "it was granted to an older build; the switch can still look as if it were on",
			Fix: fmt.Sprintf(`In System Settings > Privacy & Security > Full Disk Access:
  1. Select trapline and click - to remove it. Switching it off and on may not be enough.
  2. Click +, press Command-Shift-G, and enter: %s
  3. Switch it on.
Then: %s`, o.Installer.Program, o.restart()),
		}
	default:
		c = Check{
			Name: c.Name, State: Fail, FullDiskAccess: true, Detail: "missing, so macOS hides all file activity from Trapline",
			Fix: fmt.Sprintf(`In System Settings > Privacy & Security > Full Disk Access:
  1. Click +, press Command-Shift-G, and enter: %s
  2. Switch it on. If trapline is already in the list, remove it with - first.
Then: %s`, o.Installer.Program, o.restart()),
		}
	}
	return c
}

// events reports on eslogger.
func events(st daemon.Status) Check {
	h := st.Source
	c := Check{Name: "file events", Detail: h.State.String()}
	if h.Detail != "" {
		c.Detail += ": " + h.Detail
	}
	switch h.State {
	case source.StateHealthy:
		c.State = OK
		if h.Dropped > 0 {
			c.Detail += fmt.Sprintf(" (%d event(s) lost since the daemon started)", h.Dropped)
		}
		return c
	case source.StateDegraded:
		c.State = Warn
	default:
		c.State = Fail
	}
	const report = "https://github.com/Mmolokii/trapline/issues"
	switch h.Reason {
	case source.ReasonFDAMissing:
		c.Fix = "Grant Full Disk Access, as above."
	case source.ReasonNotRoot:
		c.Fix = "The daemon must run as root: " + reinstall
	case source.ReasonDecodeError, source.ReasonUnknownEvent:
		c.Fix = "This version doesn't know what this macOS reports. Look for a newer one, or report it with the line above: " + report
	case source.ReasonDropped:
		c.Fix = "macOS had more events than eslogger could pass on. It clears up by itself after a minute; if it keeps coming back, find what uses the disk so heavily."
	default:
		c.Fix = "Wait a few seconds and run this again. If it stays: sudo launchctl kickstart -k system/" + install.Label
	}
	return c
}

// alerts checks that somebody is shown them.
func alerts(st daemon.Status) Check {
	if st.Agent {
		return Check{Name: "alerts", State: OK, Detail: "shown on this Mac's screen"}
	}
	return Check{
		Name: "alerts", State: Warn, Detail: "not shown: no agent is connected to the daemon",
		Fix: "Wait half a minute and run this again. If it stays: " + reinstall,
	}
}

// problems reports what the daemon says about its other parts. The source
// and missing baits have checks of their own.
func problems(st daemon.Status, log string) []Check {
	var out []Check
	seeLog := fmt.Sprintf("The daemon's log says why: sudo tail '%s'", log)
	for _, p := range st.Problems {
		c := Check{State: Warn, Detail: p.Detail, Fix: seeLog}
		switch p.Code {
		case daemon.ProblemSource, daemon.ProblemNoBaits, daemon.ProblemAgent:
			continue
		case daemon.ProblemManifest:
			c.Name, c.State = "list of decoys", Fail
		case daemon.ProblemAudit:
			c.Name, c.State = "audit log", Fail
			c.Fix += "\nA full disk is the usual cause: df -h /"
		case daemon.ProblemBacklog:
			c.Name, c.Detail = "incidents", "they came faster than they could be dealt with in the last minute"
			c.Fix = "Look at what touches the decoys: sudo trapline logs"
		case daemon.ProblemPanic:
			c.Name = "daemon errors"
			c.Fix += "\nThis is a bug. Please report it: https://github.com/Mmolokii/trapline/issues"
		default: // a newer daemon
			c.Name = string(p.Code)
		}
		out = append(out, c)
	}
	return out
}

// baits checks every planted path. That opens the files, so while a daemon
// runs, only the same build may do it: the daemon knows its own.
func (o Options) baits(running bool, st daemon.Status) Check {
	c := Check{Name: "decoys"}
	if running && (o.Build == "" || o.Build != st.Build) {
		c.State, c.Detail = Skipped, "this isn't the installed program, so the daemon would take the check for a theft"
		c.Fix = fmt.Sprintf("Use the installed one: sudo '%s' doctor", o.Installer.Program)
		return c
	}
	results, err := o.Baits()
	switch {
	case errors.Is(err, fs.ErrPermission):
		c.State, c.Detail, c.Fix = Skipped, "only root may know where they are", "sudo trapline doctor"
		return c
	case err != nil:
		c.State, c.Detail = Fail, err.Error()
		c.Fix = "The list of decoys can't be trusted or read. If you didn't change it, someone else may have. Look at it: sudo ls -le '" + bait.DefaultManifestPath + "'"
		return c
	}
	files := 0
	var bad []string
	for _, r := range results {
		if !r.Entry.Dir {
			files++
		}
		if r.State != bait.Intact {
			bad = append(bad, fmt.Sprintf("~/%s: %s", r.Entry.Path, r.State))
		}
	}
	const replant = "sudo trapline baits remove, then sudo trapline baits plant"
	switch {
	case files == 0:
		c.State, c.Detail, c.Fix = Fail, "none are planted", "sudo trapline baits plant"
	case len(bad) > 0:
		c.State, c.Detail, c.Fix = Warn, fmt.Sprintf("%d of %d paths aren't as they were planted:\n  %s", len(bad), len(results), strings.Join(bad, "\n  ")), replant
	case running && st.Baits < files:
		c.State, c.Detail = Fail, fmt.Sprintf("%d are planted, but the daemon watches %d", files, st.Baits)
		c.Fix = "Wait a few seconds and run this again. If it stays: " + o.restart()
	default:
		c.State, c.Detail = OK, fmt.Sprintf("%d files, all as they were planted", files)
	}
	return c
}
