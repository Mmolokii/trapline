//go:build e2e && darwin

// Live tests against the real /usr/bin/eslogger (#54). They need root and,
// on a normal Mac, Full Disk Access for the app running them. Run them with:
//
//	make e2e
//
// CI runs them on GitHub's macOS runners (.github/workflows/e2e.yml). Those
// runners have SIP disabled, so TCC (Full Disk Access) isn't enforced there:
// these tests prove eslogger integration, not FDA behaviour, which is only
// tested on real Macs (ADR 0010). Timings on shared VMs are noisy, so the
// tests only bound how long an event may take to arrive; they never check
// latency targets.

package eslogger

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/source"
)

const arriveWithin = 5 * time.Second

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Fatal("e2e tests run the real eslogger and need root: use `make e2e`")
	}
}

// probe creates a uniquely named file and returns its path in the canonical,
// symlink-resolved form the kernel reports.
func probe(t *testing.T, label string) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, fmt.Sprintf("trapline-e2e-%s-%d.dat", label, time.Now().UnixNano()))
	if err := os.WriteFile(p, []byte("probe\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return event.CanonicalPath(p)
}

// startLive starts the real source with a prefilter on the given paths and
// waits until it's delivering events.
func startLive(t *testing.T, cfg Config, paths ...string) *Source {
	t.Helper()
	cfg.Keep = NewPrefilter(true, paths...).Keep
	s, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	deadline := time.Now().Add(15 * time.Second)
	for {
		h := s.Health()
		if h.State == source.StateHealthy {
			return s
		}
		if h.State == source.StateFailed {
			t.Fatalf("eslogger failed to start: %s (%s)", h.Reason, h.Detail)
		}
		if time.Now().After(deadline) {
			t.Fatalf("source not healthy after 15 s: %+v", h)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// awaitOpen waits for an open of path, by pid if pid > 0.
func awaitOpen(t *testing.T, s *Source, path string, pid int, what string) event.Event {
	t.Helper()
	timeout := time.After(arriveWithin)
	for {
		select {
		case e, ok := <-s.Events():
			if !ok {
				t.Fatalf("%s: source stopped: %+v", what, s.Health())
			}
			if e.Op == event.OpOpen && e.File.Path == path && (pid <= 0 || e.Process.PID == pid) {
				return e
			}
		case <-timeout:
			t.Fatalf("%s: no open of %s (pid %d) within %v; health %+v", what, path, pid, arriveWithin, s.Health())
		}
	}
}

func openOnce(t *testing.T, path string) {
	t.Helper()
	f, err := os.Open(path) //nolint:gosec // a test file we created
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
}

// The test process stands in for the daemon. eslogger hides events from its
// own process group (ADR 0010), so these pass only because the source starts
// eslogger in a new one.
func TestE2EDaemonOwnOpenIsSeen(t *testing.T) {
	requireRoot(t)
	p := probe(t, "self")
	s := startLive(t, Config{}, p)
	openOnce(t, p)
	e := awaitOpen(t, s, p, os.Getpid(), "the daemon's own open")
	if e.Process.Executable == "" || e.Process.PIDVersion == 0 {
		t.Errorf("open lacks process identity: %+v", e.Process)
	}
}

func TestE2EChildOfDaemonOpenIsSeen(t *testing.T) {
	requireRoot(t)
	p := probe(t, "child")
	s := startLive(t, Config{}, p)
	cmd := exec.CommandContext(t.Context(), "/bin/cat", p)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	e := awaitOpen(t, s, p, pid, "a child of the daemon")
	if e.Process.SigningID != "com.apple.cat" || !e.Process.PlatformBinary || e.Process.PPID != os.Getpid() {
		t.Errorf("child's identity = %+v", e.Process)
	}
}

func TestE2ERecoversAfterEsloggerIsKilled(t *testing.T) {
	requireRoot(t)
	p := probe(t, "recover")
	s := startLive(t, Config{MinBackoff: 200 * time.Millisecond, MaxBackoff: time.Second}, p)

	first := esloggerChild(t)
	if err := syscall.Kill(first, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	// The source notices the exit, then restarts eslogger.
	waitUntil(t, "a restarted eslogger", func() bool {
		pid, ok := tryEsloggerChild()
		return ok && pid != first && s.Health().State == source.StateHealthy
	})
	openOnce(t, p)
	awaitOpen(t, s, p, os.Getpid(), "an open after the restart")
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func esloggerChild(t *testing.T) int {
	t.Helper()
	pid, ok := tryEsloggerChild()
	if !ok {
		t.Fatal("no eslogger child of this process")
	}
	return pid
}

// tryEsloggerChild finds the eslogger process this test process started.
func tryEsloggerChild() (int, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/pgrep", "-P", strconv.Itoa(os.Getpid()), "-x", "eslogger").Output()
	if err != nil {
		return 0, false // pgrep exits 1 when nothing matches
	}
	fields := strings.Fields(string(out))
	if len(fields) == 0 {
		return 0, false
	}
	pid, err := strconv.Atoi(fields[0])
	return pid, err == nil
}

// Trapline takes a gap in global_seq_num for lost events. This holds only if
// eslogger leaves no gaps of its own, for example for events it hides. A
// loaded runner can really lose some, so a few are logged rather than failed.
func TestE2ENoGapsWithoutLoss(t *testing.T) {
	requireRoot(t)
	p := probe(t, "gaps")
	var lines atomic.Int64
	pf := NewPrefilter(true, p)
	cfg := Config{Keep: func(l []byte) bool { lines.Add(1); return pf.Keep(l) }}
	s, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	go func() {
		for range s.Events() {
		}
	}()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		openOnce(t, p)
	}
	h := s.Health()
	t.Logf("%d lines, %d events missing; %s %s %s", lines.Load(), h.Dropped, h.State, h.Reason, h.Detail)
	if n := lines.Load(); n == 0 || h.Dropped > uint64(n)/100 {
		t.Errorf("%d of %d missing: eslogger's numbers can't be used to find lost events", h.Dropped, n)
	}
}

// Watching the folders that decoys are in (#178) keeps more lines, because
// some have common names, like Library. This counts how many more on this
// machine, over the same lines; it has no limit to pass.
func TestE2ECostOfFolderNames(t *testing.T) {
	requireRoot(t)
	raw, err := os.ReadFile("../../../testdata/scenarios/27.2.1/scenario.json")
	if os.IsNotExist(err) {
		raw, err = os.ReadFile("testdata/scenarios/27.2.1/scenario.json") // make e2e runs in the repository's folder
	}
	if err != nil {
		t.Fatal(err)
	}
	var sc struct{ Baits []struct{ Path string } }
	if err := json.Unmarshal(raw, &sc); err != nil || len(sc.Baits) == 0 {
		t.Fatalf("%d baits, %v", len(sc.Baits), err)
	}
	var files []string
	var baits []detect.Bait
	for _, b := range sc.Baits {
		files = append(files, b.Path)
		baits = append(baits, detect.Bait{Path: b.Path})
	}
	only, both := NewPrefilter(true, files...), NewPrefilter(true, detect.New(baits).Needles()...)
	var lines, keptOnly, keptBoth atomic.Int64
	s, err := Start(t.Context(), Config{Keep: func(line []byte) bool {
		lines.Add(1)
		if only.Keep(line) {
			keptOnly.Add(1)
		}
		if both.Keep(line) {
			keptBoth.Add(1)
		}
		return false
	}})
	if err != nil {
		t.Fatal(err)
	}
	const d = 15 * time.Second
	time.Sleep(d)
	_ = s.Close()
	if lines.Load() == 0 {
		t.Fatal("no lines")
	}
	t.Logf("%d lines in %v; %d names keep %d, %d names with folders keep %d",
		lines.Load(), d, only.Len(), keptOnly.Load(), both.Len(), keptBoth.Load())
}
