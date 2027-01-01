//go:build unix

// Package install puts the daemon on a Mac and takes it off again (ADR 0004).
//
// launchd starts the daemon as root, so it must run a file that only root can
// change: the program is copied into a folder of root's, and every folder on
// the way is checked first. Installing again replaces an older version.
package install

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Label is the daemon's name in launchd.
const Label = "io.github.mmolokii.trapline.daemon"

// AgentLabel is the agent's.
const AgentLabel = "io.github.mmolokii.trapline.agent"

// Paths are where the parts go.
type Paths struct {
	Support string // the folder with the program, the config and the manifest
	Program string // in Support/bin
	Plist   string
	// AgentPlist has launchd start the agent for each user who logs in.
	AgentPlist string
	Logs       string // the folder with the audit log and the daemon's own log
	// State are the files the daemon and the other commands make outside
	// Logs. Uninstall removes them too.
	State []string
	// LogFiles are the names of the files in Logs.
	LogFiles []string
}

// DaemonLog is the daemon's own log, inside Logs.
const DaemonLog = "daemon.log"

// Default is where everything goes on a real Mac. The caller adds State and
// LogFiles.
func Default() Paths {
	const support = "/Library/Application Support/Trapline"
	return Paths{
		Support:    support,
		Program:    support + "/bin/trapline",
		Plist:      "/Library/LaunchDaemons/" + Label + ".plist",
		AgentPlist: "/Library/LaunchAgents/" + AgentLabel + ".plist",
		Logs:       "/Library/Logs/Trapline",
	}
}

// Launchd starts and stops the daemon.
type Launchd interface {
	Loaded(label string) (bool, error)
	// Load starts the job, now and after every restart of the Mac.
	Load(label, plist string) error
	// Unload stops the job and returns once it has gone.
	Unload(label string) error
}

// Installer installs and uninstalls.
type Installer struct {
	Paths
	Launchd Launchd
	// Session is the launchd of the user at the screen, or nil if nobody is
	// logged in.
	Session Launchd
	// Owner and Group are who everything belongs to: root and wheel.
	Owner, Group int
}

// ErrInsecure means someone other than the owner could change what the
// daemon runs.
var ErrInsecure = errors.New("not safe")

// ErrAgent means that everything is installed and the daemon runs, but the
// agent didn't start. It will when the user logs in again.
var ErrAgent = errors.New("the agent didn't start")

// Install copies the program and starts it as a daemon, and as an agent for
// the user at the screen.
func (in Installer) Install(program io.Reader) error {
	for _, d := range []string{in.Support, filepath.Dir(in.Program), in.Logs, filepath.Dir(in.AgentPlist)} {
		if err := in.folder(d); err != nil {
			return err
		}
	}
	if err := in.trusted(filepath.Dir(in.Plist)); err != nil {
		return err
	}
	if err := in.stop(); err != nil {
		return err
	}
	if err := in.write(in.Program, program, 0o755); err != nil {
		return fmt.Errorf("copy the program: %w", err)
	}
	if err := in.write(in.Plist, bytes.NewReader(in.plist()), 0o644); err != nil {
		return fmt.Errorf("write the launchd job: %w", err)
	}
	if err := in.write(in.AgentPlist, bytes.NewReader(in.agentPlist()), 0o644); err != nil {
		return fmt.Errorf("write the agent's launchd job: %w", err)
	}
	if err := in.Launchd.Load(Label, in.Plist); err != nil {
		return fmt.Errorf("start the daemon: %w", err)
	}
	if in.Session == nil {
		return nil
	}
	if err := errors.Join(unload(in.Session, AgentLabel), in.Session.Load(AgentLabel, in.AgentPlist)); err != nil {
		return fmt.Errorf("%w: %w", ErrAgent, err)
	}
	return nil
}

// stop stops the daemon, if there is one.
func (in Installer) stop() error {
	if err := unload(in.Launchd, Label); err != nil {
		return fmt.Errorf("stop the running daemon: %w", err)
	}
	return nil
}

// unload stops a job, if launchd has it.
func unload(l Launchd, label string) error {
	loaded, err := l.Loaded(label)
	if err != nil || !loaded {
		return err
	}
	return l.Unload(label)
}

// Removal is what became of one path.
type Removal struct {
	Path string
	// Found is false if there was nothing there.
	Found bool
	// Err is why it's still there, or can't be confirmed to be gone.
	Err error
}

// Uninstall stops the daemon and removes what Install and the daemon made.
// The logs stay unless purge is set. removeBaits runs while the daemon is
// stopped; if it fails, the list of baits is kept, because nothing else
// knows where they are.
//
// Files that aren't Trapline's are left alone, and then so is the folder
// they are in.
func (in Installer) Uninstall(purge bool, removeBaits func() error, manifest string) ([]Removal, error) {
	if err := in.stop(); err != nil {
		return nil, err
	}
	errBaits := removeBaits()
	var out []Removal
	if in.Session != nil {
		if err := unload(in.Session, AgentLabel); err != nil {
			out = append(out, Removal{Path: "the running agent", Found: true, Err: err})
		}
	}
	files := append([]string{in.Plist, in.AgentPlist, in.Program}, in.State...)
	folders := []string{filepath.Dir(in.Program), in.Support}
	if purge {
		for _, f := range in.LogFiles {
			files = append(files, filepath.Join(in.Logs, f))
		}
		folders = append(folders, in.Logs)
	}
	for _, p := range append(files, folders...) {
		if errBaits != nil && (p == manifest || p == in.Support) {
			continue
		}
		out = append(out, remove(p))
	}
	return out, errBaits
}

// remove deletes a file or an empty folder, and looks whether it has gone.
func remove(path string) Removal {
	r := Removal{Path: path}
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return r
	}
	r.Found = true
	r.Err = os.Remove(path)
	if _, err := os.Lstat(path); err == nil && r.Err == nil {
		r.Err = errors.New("it is still there")
	}
	return r
}

// folder makes sure that path is a folder only the owner can change.
func (in Installer) folder(path string) error {
	if err := in.trusted(filepath.Dir(path)); err != nil {
		return err
	}
	err := os.Mkdir(path, 0o755) //nolint:gosec // G301: users may read it; what is secret has its own mode
	switch {
	case errors.Is(err, fs.ErrExist):
		return in.trusted(path)
	case err != nil:
		return err
	}
	if err := os.Chown(path, in.Owner, in.Group); err != nil {
		return err
	}
	return os.Chmod(path, 0o755) //nolint:gosec // G302: see above; the umask may have taken bits away
}

// trusted fails unless path is a real folder that only its owner can change,
// and the owner is the installer's or root.
func (in Installer) trusted(path string) error { return in.safe(path, unix.S_IFDIR, "folder") }

// trustedFile is trusted for a file.
func (in Installer) trustedFile(path string) error {
	return in.safe(path, unix.S_IFREG, "regular file")
}

func (in Installer) safe(path string, kind uint32, name string) error {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return &os.PathError{Op: "lstat", Path: path, Err: err}
	}
	switch {
	case uint32(st.Mode)&unix.S_IFMT != kind:
		return fmt.Errorf("%w: %s is not a %s", ErrInsecure, path, name)
	case int(st.Uid) != in.Owner && st.Uid != 0:
		return fmt.Errorf("%w: %s belongs to uid %d", ErrInsecure, path, st.Uid)
	case st.Mode&0o022 != 0:
		return fmt.Errorf("%w: others can write to %s (mode %04o)", ErrInsecure, path, st.Mode&0o7777)
	}
	return nil
}

// Problem is something wrong with one installed path.
type Problem struct {
	Path string
	// Err is fs.ErrNotExist if the path isn't there, and ErrInsecure if
	// someone other than the owner can change it, or could have.
	Err error
	// Folder is true if it is about a folder.
	Folder bool
}

// ErrDiffers means the launchd job isn't what this version writes.
var ErrDiffers = errors.New("is not what this version of Trapline installs")

// Check looks at what Install made and returns what is wrong with it. It
// changes nothing, and needs no root.
func (in Installer) Check() []Problem {
	var out []Problem
	add := func(path string, folder bool, err error) {
		if err != nil {
			out = append(out, Problem{Path: path, Err: err, Folder: folder})
		}
	}
	for _, d := range []string{filepath.Dir(in.Support), in.Support, filepath.Dir(in.Program), filepath.Dir(in.Plist), filepath.Dir(in.AgentPlist), filepath.Dir(in.Logs), in.Logs} {
		add(d, true, in.trusted(d))
	}
	add(in.Program, false, in.trustedFile(in.Program))
	for _, job := range []struct {
		path string
		want []byte
	}{{in.Plist, in.plist()}, {in.AgentPlist, in.agentPlist()}} {
		err := in.trustedFile(job.path)
		if err == nil {
			var b []byte
			if b, err = os.ReadFile(job.path); err == nil && !bytes.Equal(b, job.want) {
				err = fmt.Errorf("%s %w", job.path, ErrDiffers)
			}
		}
		add(job.path, false, err)
	}
	return out
}

// write puts a file at path in one step, so there is never half a file, and
// a link at path is replaced rather than followed.
func (in Installer) write(path string, content io.Reader, mode os.FileMode) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err := io.Copy(tmp, content); err != nil {
		return err
	}
	if err := tmp.Chown(in.Owner, in.Group); err != nil {
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// plist describes the daemon to launchd.
func (in Installer) plist() []byte {
	return fmt.Appendf(nil, `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
		<string>daemon</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<!-- Otherwise launchd slows down its CPU and disk use, and every freeze with it. -->
	<key>ProcessType</key>
	<string>Interactive</string>
	<!-- Time to deal with what it has already found. -->
	<key>ExitTimeOut</key>
	<integer>20</integer>
	<key>Umask</key>
	<string>077</string>
	<key>StandardErrorPath</key>
	<string>%s</string>
</dict>
</plist>
`, esc(Label), esc(in.Program), esc(filepath.Join(in.Logs, DaemonLog)))
}

// agentPlist describes the agent to launchd. Aqua is a login at the screen,
// so there is no agent for an SSH session.
func (in Installer) agentPlist() []byte {
	return fmt.Appendf(nil, `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
		<string>agent</string>
	</array>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ProcessType</key>
	<string>Interactive</string>
</dict>
</plist>
`, esc(AgentLabel), esc(in.Program))
}

func esc(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s)) // a Buffer doesn't fail
	return b.String()
}
