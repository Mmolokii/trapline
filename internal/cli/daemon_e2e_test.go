//go:build e2e && darwin && cgo

// Live test of the daemon (#31): the real eslogger reports that a process
// opened a bait, and the daemon freezes and records it. Run it with
// `make e2e-daemon`; it needs sudo and, on a real Mac, Full Disk Access. The
// bait, the log and the socket are in a temporary directory, and it only
// freezes a process it starts itself.

package cli

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/audit"
	"github.com/Mmolokii/trapline/internal/bait"
	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/daemon"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/ipc"
	"github.com/Mmolokii/trapline/internal/respond"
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
	t.Cleanup(func() {
		_ = thief.Process.Kill()
		_ = deps.platform.Unsuspend(thief.Process.Pid)
		_ = thief.Wait()
	})
	await(t, "the incident", func() bool { return status().Incidents == 1 })
	if l, err := deps.platform.Inspect(thief.Process.Pid); err != nil || !l.Suspended {
		t.Errorf("it isn't frozen: %+v, %v", l, err)
	}
	t.Logf("status: %+v", status())
	stop()

	var recs []audit.Record
	if _, err := deps.audit.Read(func(r audit.Record, _ []byte) error { recs = append(recs, r); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 || recs[0].Process.PID != thief.Process.Pid || recs[0].Bait != event.CanonicalPath(filepath.Join(dir, name)) ||
		recs[1].Action == nil || recs[1].Action.Status != respond.StatusDone {
		t.Fatalf("records: %+v", recs)
	}
	t.Logf("%s by %s: %s with %s, %.1f ms after the open", recs[0].Detection.Kind, recs[0].Process.SigningID, recs[1].Action.Type, recs[1].Action.Method, recs[1].Action.LatencyMS)
}

func await(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not within 20 s: %s", what)
		}
	}
}
