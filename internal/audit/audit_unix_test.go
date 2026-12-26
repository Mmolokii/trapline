//go:build unix

package audit

import (
	"bufio"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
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

// Append may only return nil once the record is flushed. A pipe takes the
// write but can't be flushed.
func TestAppendReportsAFailedFlush(t *testing.T) {
	r, w, err := os.Pipe()
	must(t, err)
	defer func() { _ = r.Close(); _ = w.Close() }()
	l := &Log{files: testFiles(t), f: w}
	if err := l.Append(NewDetection(incident("a"), policy.Decision{})); err == nil || !strings.Contains(err.Error(), "flushing") {
		t.Errorf("err = %v", err)
	}
}
