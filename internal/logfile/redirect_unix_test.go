//go:build unix

package logfile

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// opened returns a log that already holds text, and a descriptor for it as
// launchd would pass it on.
func opened(t *testing.T, text string) (Files, int) {
	t.Helper()
	f := Files{Path: filepath.Join(t.TempDir(), "a.log"), MaxSize: 10, Keep: 2}
	write(t, f.Path, text)
	fd, err := unix.Open(f.Path, unix.O_WRONLY|unix.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return f, fd
}

func redirect(t *testing.T, f Files, fd int) *Redirect {
	t.Helper()
	r, err := f.Redirect(fd)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func put(t *testing.T, r *Redirect, text string) {
	t.Helper()
	if n, err := r.Write([]byte(text)); err != nil || n != len(text) {
		t.Fatalf("wrote %d of %d: %v", n, len(text), err)
	}
}

func check(t *testing.T, f Files, want ...string) {
	t.Helper()
	if got := contents(t, f); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestRotates(t *testing.T) {
	f, fd := opened(t, "")
	r := redirect(t, f, fd)
	put(t, r, "aaaaa\n")
	put(t, r, "bbb\n") // exactly full
	check(t, f, "aaaaa\nbbb\n", "-", "-", "-")
	put(t, r, "c\n")
	check(t, f, "c\n", "aaaaa\nbbb\n", "-", "-")
	put(t, r, "longer than a whole file\n")
	put(t, r, "d\n")
	check(t, f, "d\n", "longer than a whole file\n", "c\n", "-")
	st, err := os.Stat(f.Path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, %v", st.Mode(), err)
	}
}

func TestLongFirstLine(t *testing.T) {
	f, fd := opened(t, "")
	put(t, redirect(t, f, fd), "longer than a whole file\n")
	check(t, f, "longer than a whole file\n", "-", "-", "-") // no empty part
}

// Someone may empty the log while it's open.
func TestEmptied(t *testing.T) {
	f, fd := opened(t, "full enough\n")
	r := redirect(t, f, fd)
	put(t, r, "a\n")
	if err := os.Truncate(f.Path, 0); err != nil {
		t.Fatal(err)
	}
	put(t, r, "b\n")
	check(t, f, "b\n", "full enough\n", "-", "-")
}

// What the runtime writes to the descriptor itself counts, and follows it.
func TestWritesBesideIt(t *testing.T) {
	f, fd := opened(t, "")
	r := redirect(t, f, fd)
	beside := func(s string) {
		if _, err := unix.Write(fd, []byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	beside("123456789\n")
	put(t, r, "a\n")
	beside("b\n")
	check(t, f, "a\nb\n", "123456789\n", "-", "-")
}

// A daemon that crashes before it logs anything must not fill the disk.
func TestTooLargeAtTheStart(t *testing.T) {
	f, fd := opened(t, "printed before\n")
	redirect(t, f, fd)
	check(t, f, "", "printed before\n", "-", "-")
}

func TestKeepsASmallLogAtTheStart(t *testing.T) {
	f, fd := opened(t, "before\n")
	put(t, redirect(t, f, fd), "a\n")
	check(t, f, "before\na\n", "-", "-", "-")
}

func TestMovedOrDeleted(t *testing.T) {
	f, fd := opened(t, "")
	r := redirect(t, f, fd)
	put(t, r, "a\n")
	if err := os.Rename(f.Path, f.Path+".moved"); err != nil {
		t.Fatal(err)
	}
	put(t, r, "b\n")
	check(t, f, "b\n", "-", "-", "-")
	if err := os.Remove(f.Path); err != nil {
		t.Fatal(err)
	}
	put(t, r, "c\n")
	check(t, f, "c\n", "-", "-", "-")
}

// Without this a daemon started by hand would take over the terminal.
func TestRefusesAnotherFile(t *testing.T) {
	f, _ := opened(t, "log")
	_, other := opened(t, "other")
	if _, err := f.Redirect(other); err == nil {
		t.Error("took over a descriptor that isn't the log")
	}
	link := f
	link.Path = f.Path + ".link"
	if err := os.Symlink(f.Path, link.Path); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(f.Path, unix.O_WRONLY|unix.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	if _, err := link.Redirect(fd); err == nil {
		t.Error("followed a symbolic link")
	}
	if _, err := f.Redirect(-1); err == nil {
		t.Error("accepted a closed descriptor")
	}
}

// If it can't rotate it goes on in the full file, and says so once until it works again.
func TestRotationFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write to a read-only folder")
	}
	f, fd := opened(t, "")
	r := redirect(t, f, fd)
	put(t, r, "12345678\n")
	dir := filepath.Dir(f.Path)
	mode := func(m os.FileMode) {
		if err := os.Chmod(dir, m); err != nil {
			t.Fatal(err)
		}
	}
	mode(0o500)
	t.Cleanup(func() { mode(0o700) })
	put(t, r, "a\n")
	put(t, r, "b\n")
	got := contents(t, f)[0]
	if !strings.HasPrefix(got, "12345678\n") || !strings.HasSuffix(got, "a\nb\n") || strings.Count(got, "permission denied") != 1 {
		t.Errorf("got %q", got)
	}
	mode(0o700)
	put(t, r, "c\n")
	check(t, f, "c\n", got, "-", "-")
	mode(0o500)
	put(t, r, "12345678\n")
	if again := contents(t, f)[0]; strings.Count(again, "permission denied") != 1 {
		t.Errorf("the second time: %q", again)
	}
}

const crashEnv = "LOGFILE_TEST_CRASH"

// TestCrashHelper is the child of TestPanicEndsUpInTheLog.
func TestCrashHelper(t *testing.T) {
	path := os.Getenv(crashEnv)
	if path == "" {
		t.Skip("only runs as a child")
	}
	r, err := Files{Path: path, MaxSize: 10, Keep: 2}.Redirect(2)
	if err != nil {
		t.Fatal(err)
	}
	put(t, r, "12345678\n")
	put(t, r, "last\n") // rotates
	go panic("the daemon broke")
	select {}
}

func TestPanicEndsUpInTheLog(t *testing.T) {
	f := Files{Path: filepath.Join(t.TempDir(), "a.log"), Keep: 2}
	log, err := os.OpenFile(f.Path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCrashHelper$")
	cmd.Env = append(os.Environ(), crashEnv+"="+f.Path)
	cmd.Stderr = log
	if err := cmd.Run(); err == nil {
		t.Fatal("the child didn't crash")
	}
	got := contents(t, f)
	if !strings.HasPrefix(got[0], "last\n") || !strings.Contains(got[0], "panic: the daemon broke") || !strings.Contains(got[0], "goroutine ") || got[1] != "12345678\n" {
		t.Errorf("got %q", got)
	}
}
