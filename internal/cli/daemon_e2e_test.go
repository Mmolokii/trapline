//go:build e2e && darwin && cgo

// Live test of the daemon (#31): the real eslogger reports that a process
// opened a bait, and the daemon freezes and records it. Run it with
// `make e2e-daemon`; it needs sudo and, on a real Mac, Full Disk Access. The
// bait, the log and the socket are in a temporary directory, and it only
// freezes a process it starts itself.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/audit"
	"github.com/Mmolokii/trapline/internal/bait"
	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/daemon"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/ipc"
	"github.com/Mmolokii/trapline/internal/respond"
	"github.com/Mmolokii/trapline/internal/source"
	"github.com/Mmolokii/trapline/internal/source/eslogger"
)

func TestE2EDaemon(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("needs root: use `make e2e-daemon`")
	}
	dir, err := os.MkdirTemp("/private/tmp", "e2e")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	const name = "e2e-seed-7f3a91.seco"
	if err := os.WriteFile(filepath.Join(dir, name), []byte("not a secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	deps := liveDaemonDeps()
	deps.manifestPath = filepath.Join(dir, "manifest.json")
	deps.copiesPath = filepath.Join(dir, "copies.json")
	deps.audit.Path = filepath.Join(dir, "log", "audit.jsonl")
	deps.socket = ipc.Socket{Path: filepath.Join(dir, "s"), Owner: 0}
	deps.loadConfig = func() (config.Config, config.Source, error) {
		c := config.Default()
		c.Mode, c.FreezeScope = config.ModeEnforcing, config.FreezeProcess
		return c, config.SourceDefaults, nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- runDaemon(ctx, os.Stderr, deps) }()
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			cancel()
			if err := <-done; err != nil {
				t.Errorf("shutdown: %v", err)
			}
		}
	}
	t.Cleanup(stop)

	var c *ipc.Client
	await(t, "the socket", func() bool { c, err = deps.socket.Dial(ctx); return err == nil })
	defer func() { _ = c.Close() }()
	status := func() (st daemon.Status) {
		if err := c.Call(ctx, daemon.MethodStatus, nil, &st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	if st := status(); st.Protected || st.Baits != 0 {
		t.Errorf("protected without baits: %+v", st)
	}
	// Planted while the daemon runs.
	m := bait.Manifest{V: 1, Home: dir, Baits: []bait.Planted{{
		Decoy: "exodus", Category: "wallet", Severity: bait.SeverityFreeze, Entries: []bait.Entry{{Path: name}},
	}}}
	if err := m.Save(deps.manifestPath); err != nil {
		t.Fatal(err)
	}
	await(t, "protection (on a real Mac, eslogger needs Full Disk Access)", func() bool { return status().Protected })

	thief := exec.CommandContext(t.Context(), "/usr/bin/tail", "-f", filepath.Join(dir, name)) // reads, then stays
	if err := thief.Start(); err != nil {
		t.Fatal(err)
	}
	gone := make(chan struct{})
	go func() { defer close(gone); _ = thief.Wait() }()
	t.Cleanup(func() {
		_ = thief.Process.Kill()
		_ = deps.platform.Unsuspend(thief.Process.Pid)
		<-gone
	})
	await(t, "the incident", func() bool { return status().Incidents == 1 })
	if l, err := deps.platform.Inspect(thief.Process.Pid); err != nil || !l.Suspended {
		t.Errorf("it isn't frozen: %+v, %v", l, err)
	}
	t.Logf("status: %+v", status())

	// Let it go, then end it, as a user would (#33).
	records := func() (recs []audit.Record) {
		if _, err := deps.audit.Read(func(r audit.Record, _ []byte) error { recs = append(recs, r); return nil }); err != nil {
			t.Fatal(err)
		}
		return recs
	}
	await(t, "the records", func() bool { return len(records()) == 2 })
	var out bytes.Buffer
	id := records()[0].ID[:8]
	if err := runAct(ctx, &out, askToAct(deps.socket), daemon.MethodResume, id); err != nil {
		t.Errorf("resume: %v", err)
	}
	if l, err := deps.platform.Inspect(thief.Process.Pid); err != nil || l.Suspended {
		t.Errorf("it isn't running again: %+v, %v", l, err)
	}
	if err := runAct(ctx, &out, askToAct(deps.socket), daemon.MethodKill, id); err != nil {
		t.Errorf("kill: %v", err)
	}
	select {
	case <-gone:
	case <-time.After(5 * time.Second):
		t.Error("it wasn't ended")
	}
	t.Logf("%s", out.String())
	stop()

	recs := records()
	if len(recs) != 4 || recs[0].Process.PID != thief.Process.Pid || recs[0].Bait != event.CanonicalPath(filepath.Join(dir, name)) ||
		recs[1].Action == nil || recs[1].Action.Status != respond.StatusDone {
		t.Fatalf("records: %+v", recs)
	}
	for i, action := range []string{"resume", "kill"} {
		if a := recs[2+i].Action; a == nil || a.Type != action || a.Status != respond.StatusDone || !a.Requested {
			t.Errorf("%s: %+v", action, recs[2+i])
		}
	}
	t.Logf("%s by %s: %s with %s, %.1f ms after the open", recs[0].Detection.Kind, recs[0].Process.SigningID, recs[1].Action.Type, recs[1].Action.Method, recs[1].Action.LatencyMS)
}

// tracing prints what eslogger said about files in the folder called dir, and
// whether the prefilter kept it, if the test fails.
func tracing(t *testing.T, dir string, start startSource) startSource {
	var mu sync.Mutex
	var seen []string
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		if t.Failed() {
			t.Logf("events:\n%s", strings.Join(seen, "\n"))
		}
	})
	return func(ctx context.Context, cfg eslogger.Config) (source.Source, error) {
		keep := cfg.Keep
		cfg.Keep = func(line []byte) bool {
			kept := keep(line)
			if bytes.Contains(line, []byte(dir)) {
				var m struct {
					Event map[string]any `json:"event"`
				}
				_ = json.Unmarshal(line, &m)
				delete(m.Event, "exec") // long, and not about a file's name
				if len(m.Event) > 0 {
					e, _ := json.Marshal(m.Event)
					mu.Lock()
					if len(seen) < 500 {
						seen = append(seen, fmt.Sprintf("kept=%v %s", kept, e))
					}
					mu.Unlock()
				}
			}
			return kept
		}
		return start(ctx, cfg)
	}
}

type startSource = func(ctx context.Context, cfg eslogger.Config) (source.Source, error)

func await(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not within 20 s: %s", what)
		}
	}
}

// TestE2EDaemonMovedFolder is #178 live: one event about a folder is a touch
// of the decoys in it, and a moved decoy is found again after a restart.
func TestE2EDaemonMovedFolder(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("needs root: use `make e2e-daemon`")
	}
	home, err := os.MkdirTemp("/private/tmp", "e2e")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	deps := liveDaemonDeps()
	deps.manifestPath = filepath.Join(home, "manifest.json")
	deps.copiesPath = filepath.Join(home, "copies.json")
	deps.audit.Path = filepath.Join(home, "log", "audit.jsonl")
	deps.socket = ipc.Socket{Path: filepath.Join(home, "s"), Owner: 0}
	deps.loadConfig = func() (config.Config, config.Source, error) {
		c := config.Default()
		c.Mode = config.ModeLearning // freezes only unsigned programs, and these are Apple's
		return c, config.SourceDefaults, nil
	}
	deps.start = tracing(t, filepath.Base(home), deps.start)
	w := bait.Writer{Home: home, UID: os.Getuid(), GID: os.Getgid()}
	m := bait.Manifest{V: 1, Home: home}
	plant := func(decoy string) {
		entries, err := w.Write(bait.Item{
			Category: "wallet", Decoy: decoy, Severity: bait.SeverityFreeze, Root: decoy + "-7f3a91", DirMode: 0o700,
			Files: []bait.File{{Path: "in/seed.seco", Mode: 0o600, Content: []byte("not a secret\n"), ModTime: time.Now().Add(-time.Hour)}},
		})
		if err != nil {
			t.Fatal(err)
		}
		m.Baits = append(m.Baits, bait.Planted{Decoy: decoy, Category: "wallet", Severity: bait.SeverityFreeze, Entries: entries})
	}
	plant("exodus")
	plant("electrum")
	plant("bitcoin")
	plant("atomic")
	if err := m.Save(deps.manifestPath); err != nil {
		t.Fatal(err)
	}

	run := func(steps func(incidents func(n uint64, what string))) {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- runDaemon(ctx, os.Stderr, deps) }()
		defer func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("shutdown: %v", err)
			}
		}()
		var c *ipc.Client
		await(t, "the socket", func() bool { c, err = deps.socket.Dial(ctx); return err == nil })
		defer func() { _ = c.Close() }()
		status := func() (st daemon.Status) {
			if err := c.Call(ctx, daemon.MethodStatus, nil, &st); err != nil {
				t.Fatal(err)
			}
			return st
		}
		await(t, "protection", func() bool { return status().Protected })
		steps(func(n uint64, what string) {
			t.Helper()
			await(t, what, func() bool { return status().Incidents >= n })
			if got := status().Incidents; got != n {
				t.Errorf("%s: %d incidents, want %d", what, got, n)
			}
		})
	}
	do := func(name string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), name, args...)
		cmd.Dir = home
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %v: %s", name, args, err, out)
		}
	}
	const call = `($n, $a, $b, $f) = @ARGV; exit(syscall($n + 0, -2, $a, -2, $b, $f + 0) != 0)` // -2 is AT_FDCWD
	run(func(incidents func(uint64, string)) {
		do("/bin/mv", "exodus-7f3a91", "one")
		incidents(1, "a folder was renamed")
		do("/bin/cat", "one/in/seed.seco")
		incidents(2, "its decoy was read")
		// clonefileat(2) and renameatx_np(2) with RENAME_SWAP.
		do("/usr/bin/perl", "-e", call, "462", "one/in", "two", "0")
		incidents(3, "a folder was cloned")
		do("/bin/cat", "two/seed.seco")
		incidents(4, "the copy was read")
		do("/usr/bin/perl", "-e", call, "488", "one", "electrum-7f3a91", "2")
		incidents(6, "two folders were swapped")
		do("/bin/cat", "one/in/seed.seco")
		incidents(7, "one of them was read")
		do("/bin/cat", "electrum-7f3a91/in/seed.seco")
		incidents(8, "the other was read")
		do("/bin/mv", "one", "four")
		incidents(9, "one of them was moved")
		do("/bin/mv", "electrum-7f3a91", "five")
		incidents(10, "the other was moved")
		harmless := func(name string) {
			if err := os.WriteFile(filepath.Join(home, name), []byte("harmless\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		harmless("note-7f3a91.txt")
		do("/usr/bin/perl", "-e", call, "488", "note-7f3a91.txt", "two/seed.seco", "2")
		incidents(11, "a file was swapped with a copy")
		do("/bin/cat", "note-7f3a91.txt")
		incidents(12, "the copy was read under its new name")
		harmless("plain-7f3a91.txt")
		do("/bin/mv", "-f", "plain-7f3a91.txt", "two/seed.seco") // the harmless file is there now
		harmless("plain-7f3a91.txt")
		do("/bin/mv", "-f", "plain-7f3a91.txt", "atomic-7f3a91/in/seed.seco")
		incidents(13, "a decoy was overwritten")
		harmless("plain-7f3a91.txt")
		do("/bin/cat", "plain-7f3a91.txt") // no swap, so no incident
		harmless("other-7f3a91.txt")
		do("/usr/bin/perl", "-e", call, "488", "other-7f3a91.txt", "bitcoin-7f3a91/in/seed.seco", "2")
		incidents(14, "a file was swapped with a decoy")
		do("/bin/cat", "other-7f3a91.txt")
		incidents(15, "the decoy was read under its new name")
	})
	run(func(incidents func(uint64, string)) { // knows only its files
		do("/bin/mv", "four", "six")
		incidents(1, "after a restart, a moved folder was renamed")
		do("/bin/cat", "six/in/seed.seco")
		incidents(2, "after a restart, a moved decoy was read")
		do("/bin/cat", "five/in/seed.seco")
		incidents(3, "after a restart, the other was read")
		do("/bin/cat", "note-7f3a91.txt")
		incidents(4, "after a restart, the copy was read")
		do("/bin/cat", "other-7f3a91.txt")
		incidents(5, "after a restart, the swapped decoy was read")
	})
	var got []string
	if _, err := deps.audit.Read(func(r audit.Record, _ []byte) error {
		if d := r.Detection; d != nil {
			got = append(got, strings.TrimSuffix(fmt.Sprintf("%s %s: %s > %s", d.Kind, r.Decoy, r.Bait, d.DestPath), " > "))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"move exodus: H/exodus-7f3a91/in/seed.seco > H/one/in/seed.seco",
		"read exodus: H/one/in/seed.seco",
		"copy exodus: H/one/in/seed.seco > H/two/seed.seco",
		"read exodus: H/two/seed.seco",
		"move exodus: H/one/in/seed.seco > H/electrum-7f3a91/in/seed.seco",
		"replace electrum: H/electrum-7f3a91/in/seed.seco > H/one/in/seed.seco",
		"read electrum: H/one/in/seed.seco",
		"read electrum: H/electrum-7f3a91/in/seed.seco", // named after its path, where electrum was planted
		"move electrum: H/one/in/seed.seco > H/four/in/seed.seco",
		"move electrum: H/electrum-7f3a91/in/seed.seco > H/five/in/seed.seco",
		"replace exodus: H/two/seed.seco > H/two/seed.seco", // the swap
		"replace atomic: H/atomic-7f3a91/in/seed.seco > H/atomic-7f3a91/in/seed.seco",
		"replace bitcoin: H/bitcoin-7f3a91/in/seed.seco > H/bitcoin-7f3a91/in/seed.seco",
		"read bitcoin: H/other-7f3a91.txt",
		"read bitcoin: H/other-7f3a91.txt", // by the next daemon
		"read exodus: H/note-7f3a91.txt",
		"read exodus: H/note-7f3a91.txt", // by the next daemon
		"move electrum: H/four/in/seed.seco > H/six/in/seed.seco",
		"read electrum: H/six/in/seed.seco",
		"read exodus: H/five/in/seed.seco",
	}
	for i := range got {
		got[i] = strings.ReplaceAll(got[i], home, "H")
	}
	t.Logf("recorded:\n%s", strings.Join(got, "\n"))
	slices.Sort(got) // the two halves of the swap can be recorded in either order
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("want, sorted:\n%s", strings.Join(want, "\n"))
	}
}
