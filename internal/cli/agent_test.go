package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/daemon"
	"github.com/Mmolokii/trapline/internal/ipc"
	"github.com/Mmolokii/trapline/internal/notify"
)

// TestAgent runs the agent against a real socket.
func TestAgent(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "tl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := ipc.Socket{Path: filepath.Join(dir, "s"), Owner: os.Getuid()}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	var log bytes.Buffer
	shown := make(chan string, 1)
	deps := agentDeps{euid: func() int { return 501 }, socket: sock, show: func(_ context.Context, title, body string) error {
		shown <- title + "|" + body
		return nil
	}}
	done := make(chan error, 1)
	go func() { done <- runAgent(ctx, &log, deps) }() // before there is a daemon

	time.Sleep(50 * time.Millisecond)
	l, err := (&net.ListenConfig{}).Listen(ctx, "unix", sock.Path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sock.Path, 0o666); err != nil { //nolint:gosec // G302: as the daemon does
		t.Fatal(err)
	}
	sent := false
	s := ipc.Server{
		Access: func(int) (ipc.Access, error) { return ipc.Read, nil }, Log: slog.New(slog.DiscardHandler),
		Methods: map[string]ipc.Method{daemon.MethodAlerts: {Needs: ipc.Read, Handle: func(ctx context.Context, _ ipc.Peer, _ json.RawMessage) (any, error) {
			if sent {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			sent = true
			return daemon.Alerts{Alerts: []notify.Message{{Title: "t", Body: "b"}}}, nil
		}}},
	}
	served := make(chan struct{})
	go func() { _ = s.Serve(ctx, l); close(served) }()
	select {
	case got := <-shown:
		if got != "t|b" {
			t.Error(got)
		}
	case <-time.After(10 * time.Second):
		t.Error("nothing shown")
	}
	cancel()
	if err := <-done; err != nil || !strings.Contains(log.String(), "connected") {
		t.Errorf("%v\n%s", err, log.String())
	}
	<-served
}

func TestAgentAsRoot(t *testing.T) {
	if err := runAgent(t.Context(), &bytes.Buffer{}, agentDeps{euid: func() int { return 0 }}); !errors.Is(err, errAgentAsRoot) {
		t.Error(err)
	}
	if d := liveAgentDeps(); d.show == nil || d.socket.Path == "" {
		t.Errorf("%+v", d)
	}
}
