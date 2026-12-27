//go:build unix

package ipc

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// ErrRunning means another daemon has the socket.
var ErrRunning = errors.New("another Trapline daemon is running")

// Listen creates the socket. A socket that a crashed daemon left behind is
// replaced; anything else at the path is an error. Every user can connect:
// Server decides what they may do.
func (s Socket) Listen() (net.Listener, error) {
	lock, err := lockFile(s.Path + ".lock")
	if err != nil {
		return nil, err
	}
	l, err := s.listen()
	if err != nil {
		_ = lock.Close()
		return nil, err
	}
	return &listener{Listener: l, lock: lock}, nil
}

// lockFile holds an exclusive lock on path until the file is closed, which
// the kernel also does when the process dies. The file itself stays.
func lockFile(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrRunning
		}
		return nil, &os.PathError{Op: "flock", Path: path, Err: err}
	}
	return f, nil
}

func (s Socket) listen() (net.Listener, error) {
	fi, err := os.Lstat(s.Path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, err
	case fi.Mode().Type() != fs.ModeSocket:
		return nil, fmt.Errorf("%s exists and is not a socket", s.Path)
	default: // the lock is ours, so nobody listens on it
		if err := os.Remove(s.Path); err != nil {
			return nil, err
		}
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: s.Path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(s.Path, 0o666); err != nil { //nolint:gosec // G302: connecting needs write permission
		_ = l.Close()
		return nil, err
	}
	return l, nil
}

// listener gives up the lock after the socket is gone.
type listener struct {
	net.Listener
	lock *os.File
}

func (l *listener) Close() error {
	err := l.Listener.Close()
	_ = l.lock.Close()
	return err
}
