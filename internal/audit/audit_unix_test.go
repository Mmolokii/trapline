//go:build unix

package audit

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/policy"
)

func TestRefusesAnUnsafeLog(t *testing.T) {
	for name, spoil := range map[string]func(t *testing.T, f *Files){
		"file readable by others":   func(t *testing.T, f *Files) { must(t, os.Chmod(f.Path, 0o644)) },
		"directory others write to": func(t *testing.T, f *Files) { must(t, os.Chmod(filepath.Dir(f.Path), 0o775)) },
		"another owner":             func(_ *testing.T, f *Files) { f.Owner++ },
		"symlink": func(t *testing.T, f *Files) {
			must(t, os.Rename(f.Path, f.Path+".real"))
			must(t, os.Symlink(f.Path+".real", f.Path))
		},
		"fifo": func(t *testing.T, f *Files) {
			must(t, os.Remove(f.Path))
			must(t, syscall.Mkfifo(f.Path, 0o600))
		},
		"directory is a symlink": func(t *testing.T, f *Files) {
			dir := filepath.Dir(f.Path)
			must(t, os.Rename(dir, dir+"2"))
			must(t, os.Symlink(dir+"2", dir))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := testFiles(t)
			add(t, open(t, f), "a")
			spoil(t, &f)
			if _, err := f.Open(slog.New(slog.DiscardHandler)); !errors.Is(err, ErrInsecure) {
				t.Errorf("Open: %v", err)
			}
			if _, err := f.Read(func(Record, []byte) error { return nil }); !errors.Is(err, ErrInsecure) {
				t.Errorf("Read: %v", err)
			}
		})
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

const crashEnv = "TRAPLINE_AUDIT_CRASH_LOG"

// TestCrashWriter is the process TestCrash kills. It prints each record's
// number once Append has returned. In "mid" mode it stops halfway through
// writing the fourth.
func TestCrashWriter(t *testing.T) {
	path := os.Getenv(crashEnv)
	if path == "" {
		t.Skip("only runs as a child of TestCrash")
	}
	mode, path, _ := strings.Cut(path, ":")
	f := Files{Path: path, MaxSize: 4000, Keep: 1000, Owner: os.Getuid()}
	l := open(t, f)
	for i := 0; ; i++ {
		r := NewDetection(incident(fmt.Sprint(i)), policy.Decision{})
		if mode == "mid" && i == 3 {
			b, _ := encode(r)
			_, _ = l.f.Write(b[:len(b)/2])
			fmt.Println("half")
			time.Sleep(time.Minute)
		}
		if err := l.Append(r); err != nil {
			t.Fatal(err)
		}
		fmt.Printf("wrote %d\n", i)
	}
}

// The writer is killed with SIGKILL, once in the middle of a record and
// then at arbitrary moments, rotations included. Every record it had
// reported written is there, in order, and the log can be continued.
func TestCrash(t *testing.T) {
	for i, mode := range []string{"mid", "any", "any", "any", "any", "any"} {
		f := testFiles(t)
		f.MaxSize, f.Keep = 4000, 1000
		//nolint:gosec // G204: this test binary
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCrashWriter$", "-test.v")
		cmd.Env = append(os.Environ(), crashEnv+"="+mode+":"+f.Path)
		out, err := cmd.StdoutPipe()
		must(t, err)
		must(t, cmd.Start())
		written := 0
		kill := func() { _ = cmd.Process.Kill() }
		for sc := bufio.NewScanner(out); sc.Scan(); {
			if strings.HasPrefix(sc.Text(), "wrote ") {
				written++
				if mode == "any" && written == 5 {
					time.AfterFunc(time.Duration(i*7)*time.Millisecond, kill)
				}
			}
			if sc.Text() == "half" {
				kill()
			}
		}
		_ = cmd.Wait()

		got, skipped := ids(t, f)
		n := len(strings.Fields(got))
		var expect []string
		for j := range n {
			expect = append(expect, fmt.Sprint(j))
		}
		if got != strings.Join(expect, " ") || n < written || n > written+1 || skipped > 1 {
			t.Fatalf("%s: %d reported written; read %q, %d skipped", mode, written, got, skipped)
		}
		if mode == "mid" && (written != 3 || n != 3 || skipped != 1) {
			t.Fatalf("mid: %d reported, %d read, %d skipped", written, n, skipped)
		}
		t.Logf("%s: killed after %d records; all read, %d cut line(s)", mode, written, skipped)
		add(t, open(t, f), "after")
		want(t, f, strings.TrimSpace(got+" after"), skipped)
	}
}

// Append may only return nil once the record is flushed and, for a new file,
// the directory that names it.
func TestAppendFlushes(t *testing.T) {
	f := testFiles(t)
	f.MaxSize = 1
	l := open(t, f)
	var synced []string
	l.sync = func(f *os.File) error { synced = append(synced, filepath.Base(f.Name())); return f.Sync() }
	add(t, l, "a")
	add(t, l, "b") // rotates
	f.MaxSize, l.files.MaxSize = 1<<20, 1<<20
	add(t, l, "c")
	if got := strings.Join(synced, " "); got != "audit.jsonl log audit.jsonl log audit.jsonl" {
		t.Errorf("flushed %q", got)
	}
}

// Rotation is wanted for every record here, and the flush of the file or of
// the directory keeps failing. The records are reported as unsafe, but
// every one of them stays readable.
func TestFailingFlushLosesNothing(t *testing.T) {
	for _, broken := range []string{"audit.jsonl", "log"} {
		f := testFiles(t)
		f.MaxSize, f.Keep = 1, 20
		l := open(t, f)
		add(t, l, "0", "1")
		l.sync = func(f *os.File) error {
			if filepath.Base(f.Name()) == broken {
				return errors.New("no")
			}
			return nil
		}
		expect := "0 1"
		for i := 2; i < 12; i++ {
			if err := l.Append(NewDetection(incident(fmt.Sprint(i)), policy.Decision{})); err == nil || !strings.Contains(err.Error(), "flushing") {
				t.Fatalf("%s: err = %v", broken, err)
			}
			expect += fmt.Sprint(" ", i)
		}
		want(t, f, expect, 0)
	}
}

// The file system takes only part of a record, as when the disk fills up.
//
// It runs in a child process: the limit holds for the whole process, and the
// go command has the usual one write a log of its own.
func TestPartialWrite(t *testing.T) {
	const child = "TRAPLINE_TEST_PARTIAL_WRITE"
	if os.Getenv(child) == "" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestPartialWrite$", "-test.v") //nolint:gosec // G204: this test itself
		cmd.Env = append(os.Environ(), child+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil || !bytes.Contains(out, []byte("--- PASS: TestPartialWrite")) {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	line, _ := encode(NewDetection(incident("a"), policy.Decision{Action: policy.ActionFreeze}))
	f := testFiles(t)
	f.MaxSize = int64(9 * len(line))
	l := open(t, f)
	add(t, l, "a")
	var old syscall.Rlimit
	must(t, syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old))
	signal.Ignore(syscall.SIGXFSZ)
	defer signal.Reset(syscall.SIGXFSZ)
	appendUpTo := func(size int) {
		t.Helper()
		must(t, syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: uint64(size), Max: old.Max}))
		err := l.Append(NewDetection(incident("x"), policy.Decision{}))
		must(t, syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old))
		if err == nil {
			t.Fatal("not reported")
		}
	}
	appendUpTo(len(line)) // nothing of it is written
	if l.torn {
		t.Error("counts as cut, but nothing was written")
	}
	appendUpTo(len(line) * 3 / 2) // half of it is
	if fi, _ := os.Stat(f.Path); fi.Size() != l.size || !l.torn || l.size <= int64(len(line)) {
		t.Errorf("file has %d bytes, the log thinks %d, torn %v", fi.Size(), l.size, l.torn)
	}
	add(t, l, "b", "c")
	want(t, f, "a b c", 1)
	if b, _ := os.ReadFile(f.Path); bytes.Contains(b, []byte("\n\n")) {
		t.Error("blank line in the log")
	}
}

// If the log, or its directory, is moved or deleted, the next record goes to
// a new log instead of a file nobody will find.
func TestLogMovedAway(t *testing.T) {
	f := testFiles(t)
	l := open(t, f)
	add(t, l, "a")
	must(t, os.Rename(f.Path, f.Path+".old"))
	add(t, l, "b")
	want(t, f, "b", 0)
	must(t, os.Remove(f.Path))
	add(t, l, "c", "d")
	want(t, f, "c d", 0)
	// Replaced by another file.
	must(t, os.Rename(f.Path, f.Path+".old"))
	must(t, os.WriteFile(f.Path, nil, 0o600))
	add(t, l, "e")
	want(t, f, "e", 0)
	dir := filepath.Dir(f.Path)
	must(t, os.Rename(dir, dir+"2"))
	add(t, l, "f")
	want(t, f, "f", 0)
}
