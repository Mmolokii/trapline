//go:build unix

package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// openTrusted opens path without following a symlink, then checks the open
// file (not the path, so there is no window to swap it) and its directory:
// both owned by ownerUID and not writable by group or others.
func openTrusted(path string, ownerUID int) (*os.File, error) {
	if err := checkDir(filepath.Dir(path), ownerUID); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, fmt.Errorf("%w: it is a symbolic link", ErrInsecure)
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		_ = f.Close()
		return nil, &os.PathError{Op: "fstat", Path: path, Err: err}
	}
	if err := checkStat(st, ownerUID, false); err != nil {
		_ = f.Close()
		return nil, err
	}
	if st.Size > MaxSize {
		_ = f.Close()
		return nil, ErrTooLarge
	}
	return f, nil
}

func checkDir(dir string, ownerUID int) error {
	var st syscall.Stat_t
	if err := syscall.Lstat(dir, &st); err != nil {
		return &os.PathError{Op: "lstat", Path: dir, Err: err}
	}
	if err := checkStat(st, ownerUID, true); err != nil {
		return fmt.Errorf("directory %s: %w", dir, err)
	}
	return nil
}

func checkStat(st syscall.Stat_t, ownerUID int, wantDir bool) error {
	kind := uint32(st.Mode) & syscall.S_IFMT
	switch {
	case wantDir && kind != syscall.S_IFDIR:
		return fmt.Errorf("%w: not a directory", ErrInsecure)
	case !wantDir && kind != syscall.S_IFREG:
		return fmt.Errorf("%w: not a regular file", ErrInsecure)
	}
	if int(st.Uid) != ownerUID {
		return fmt.Errorf("%w: owned by uid %d, must be owned by uid %d", ErrInsecure, st.Uid, ownerUID)
	}
	if st.Mode&0o022 != 0 {
		return fmt.Errorf("%w: mode %04o is writable by group or others", ErrInsecure, st.Mode&0o7777)
	}
	return nil
}
