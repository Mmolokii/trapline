//go:build unix

package logfile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// Redirect writes to a descriptor someone else opened on the log, such as
// the standard error launchd gives a daemon, and points it at a new file
// when the log is full. So whatever else writes to the descriptor, such as
// the Go runtime when it panics, ends up in the log too.
type Redirect struct {
	files Files
	fd    int

	mu     sync.Mutex
	failed bool // the last attempt to rotate failed, and the log says so
}

// Redirect takes over fd, which must be open on the file at f.Path. The
// folder must be one that only the owner can change.
func (f Files) Redirect(fd int) (*Redirect, error) {
	r := &Redirect{files: f, fd: fd}
	size, same, err := r.look()
	if err != nil {
		return nil, err
	}
	if !same {
		return nil, fmt.Errorf("descriptor %d isn't open on %s", fd, f.Path)
	}
	if size > f.MaxSize {
		if err := r.rotate(); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// look returns the size of the file behind the descriptor, and whether that
// is still the one at the log's path.
func (r *Redirect) look() (size int64, same bool, err error) {
	var cur, at unix.Stat_t
	if err := unix.Fstat(r.fd, &cur); err != nil {
		return 0, false, fmt.Errorf("look at descriptor %d: %w", r.fd, err)
	}
	err = unix.Lstat(r.files.Path, &at)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return 0, false, &os.PathError{Op: "lstat", Path: r.files.Path, Err: err}
	}
	return cur.Size, err == nil && cur.Dev == at.Dev && cur.Ino == at.Ino, nil
}

// Write appends p. If a new part can't be started p goes to the old one.
func (r *Redirect) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	err := r.prepare(int64(len(p)))
	if err != nil && !r.failed {
		_, _ = r.write(fmt.Appendf(nil, "couldn't start a new part of this log; still writing to the old one: %v\n", err))
	}
	r.failed = err != nil
	return r.write(p)
}

func (r *Redirect) write(p []byte) (int, error) {
	done := 0
	for done < len(p) {
		n, err := unix.Write(r.fd, p[done:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return done, err
		}
		done += n
	}
	return done, nil
}

// prepare makes sure that the descriptor is open on the file at the log's
// path, which it isn't if someone moved or deleted that, and that the file
// has room for n more bytes.
func (r *Redirect) prepare(n int64) error {
	size, same, err := r.look()
	switch {
	case err != nil:
		return err
	case !same:
		return r.reopen()
	case size > 0 && size+n > r.files.MaxSize:
		return r.rotate()
	}
	return nil
}

func (r *Redirect) rotate() error {
	if err := r.files.Shift(); err != nil {
		return err
	}
	return r.reopen()
}

func (r *Redirect) reopen() error {
	f, err := os.OpenFile(r.files.Path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return unix.Dup2(int(f.Fd()), r.fd) //nolint:gosec // G115: a descriptor fits in an int
}
