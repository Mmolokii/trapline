//go:build unix

package bait

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// openTrustedFile opens path without following a symlink and checks the open
// file: regular, owned by ownerUID, no access for group or others.
func openTrustedFile(path string, ownerUID int) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ELOOP) {
		return nil, fmt.Errorf("%w: %s is a symbolic link", ErrUntrustedManifest, path)
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = f.Close()
		return nil, &os.PathError{Op: "fstat", Path: path, Err: err}
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		err = fmt.Errorf("%w: %s is not a regular file", ErrUntrustedManifest, path)
	case int(st.Uid) != ownerUID:
		err = fmt.Errorf("%w: %s is owned by uid %d, not %d", ErrUntrustedManifest, path, st.Uid, ownerUID)
	case st.Mode&0o077 != 0:
		err = fmt.Errorf("%w: %s has mode %04o; it must be 0600", ErrUntrustedManifest, path, st.Mode&0o7777)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
