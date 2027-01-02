//go:build darwin && cgo

package darwin

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestPathOfFollowsAMovedFolder(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "a", "b"), 0o700); err != nil {
		t.Fatal(err)
	}
	old, now := filepath.Join(dir, "a", "b", "f"), filepath.Join(dir, "moved", "b", "f")
	if err := os.WriteFile(old, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(old)
	if err != nil {
		t.Fatal(err)
	}
	ino := fi.Sys().(*syscall.Stat_t).Ino
	if err := os.Rename(filepath.Join(dir, "a"), filepath.Join(dir, "moved")); err != nil {
		t.Fatal(err)
	}
	if got, err := PathOf(dir, ino); err != nil || got != now {
		t.Errorf("got %q, %v; want %q", got, err, now)
	}
	if err := os.Remove(now); err != nil {
		t.Fatal(err)
	}
	if got, err := PathOf(dir, ino); err == nil {
		t.Errorf("a deleted file was found at %q", got)
	}
	if got, err := PathOf(filepath.Join(dir, "none"), ino); err == nil {
		t.Errorf("found %q on no volume", got)
	}
}
