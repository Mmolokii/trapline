//go:build unix

package audit

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// openTrusted opens a log file, for appending (and created if missing) or
// for reading. The file must be a regular file only owner can access, not
// reached through a symlink, in a directory only owner can change.
func openTrusted(path string, owner int, write bool) (*os.File, error) {
	dir := filepath.Dir(path)
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); err != nil {
		return nil, &os.PathError{Op: "lstat", Path: dir, Err: err}
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFDIR:
		return nil, fmt.Errorf("%w: %s is not a directory", ErrInsecure, dir)
	case int(st.Uid) != owner:
		return nil, fmt.Errorf("%w: %s is owned by uid %d, not %d", ErrInsecure, dir, st.Uid, owner)
	case st.Mode&0o022 != 0:
		return nil, fmt.Errorf("%w: %s has mode %04o; others can write to it", ErrInsecure, dir, st.Mode&0o7777)
	}

	flags := unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
	if write {
		flags |= unix.O_RDWR | unix.O_APPEND | unix.O_CREAT
	}
	fd, err := unix.Open(path, flags, 0o600)
	if errors.Is(err, unix.ELOOP) {
		return nil, fmt.Errorf("%w: %s is a symbolic link", ErrInsecure, path)
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	if err := unix.Fstat(fd, &st); err != nil {
		_ = f.Close()
		return nil, &os.PathError{Op: "fstat", Path: path, Err: err}
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		err = fmt.Errorf("%w: %s is not a regular file", ErrInsecure, path)
	case int(st.Uid) != owner:
		err = fmt.Errorf("%w: %s is owned by uid %d, not %d", ErrInsecure, path, st.Uid, owner)
	case st.Mode&0o077 != 0:
		err = fmt.Errorf("%w: %s has mode %04o; it must be 0600", ErrInsecure, path, st.Mode&0o7777)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
