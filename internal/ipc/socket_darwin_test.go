package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testSocket is in /tmp because a socket's path can't be longer than 103
// bytes, which t.TempDir's can.
func testSocket(t *testing.T) Socket {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "ipc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return Socket{Path: filepath.Join(dir, "s"), Owner: os.Getuid()}
}

func listen(t *testing.T, s Socket) net.Listener {
	t.Helper()
	l, err := s.Listen()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

// The real socket, with the kernel's answer to who is connected.
func TestSocket(t *testing.T) {
	sock := testSocket(t)
	l := listen(t, sock)
	if fi, err := os.Lstat(sock.Path); err != nil || fi.Mode() != os.ModeSocket|0o666 {
		t.Errorf("mode %v, %v", fi.Mode(), err)
	}
	s, _ := testServer()
	s.Access = func(uid int) (Access, error) {
		if uid != os.Getuid() {
			t.Errorf("peer uid = %d", uid)
		}
		return Change, nil
	}
	started, release := make(chan struct{}), make(chan struct{})
	s.Methods["slow"] = Method{Needs: Read, Handle: func(ctx context.Context, _ Peer, _ json.RawMessage) (any, error) {
		close(started)
		<-ctx.Done()
		<-release
		return nil, ctx.Err()
	}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- s.Serve(ctx, l) }()

	c, err := sock.Dial(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	var status struct{ UID int }
	if err := c.Call(t.Context(), "status", nil, &status); err != nil || status.UID != os.Getuid() {
		t.Errorf("status = %+v, %v", status, err)
	}
	var killed string
	if err := c.Call(t.Context(), "kill", map[string]string{"id": "a"}, &killed); err != nil || killed != "killed a" {
		t.Errorf("kill = %q, %v", killed, err)
	}
	var refused *Error
	if err := c.Call(t.Context(), "x", nil, nil); !errors.As(err, &refused) || refused.Code != CodeUnknown {
		t.Errorf("err = %v", err)
	}
	if err := c.Call(t.Context(), "status", nil, nil); err != nil {
		t.Errorf("after an error: %v", err)
	}
	if err := c.Call(t.Context(), "status", make(chan int), nil); err == nil {
		t.Error("sent a channel")
	}
	if err := c.Call(t.Context(), "status", strings.Repeat("x", MaxLine), nil); !errors.Is(err, errTooLong) {
		t.Errorf("err = %v", err)
	}

	// Serve waits for its handlers, then the socket is gone.
	go func() { _ = c.Call(context.Background(), "slow", nil, nil) }()
	<-started
	cancel()
	select {
	case err := <-served:
		t.Fatalf("Serve returned %v before its handler", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if err := <-served; err != nil {
		t.Errorf("Serve = %v", err)
	}
	if _, err := sock.Dial(t.Context()); !errors.Is(err, ErrNotRunning) {
		t.Errorf("Dial = %v", err)
	}
}

func TestListen(t *testing.T) {
	sock := testSocket(t)
	l := listen(t, sock)
	if _, err := sock.Listen(); !errors.Is(err, ErrRunning) {
		t.Fatalf("second Listen = %v", err)
	}
	_ = l.Close()

	// What a crash leaves: a socket nobody listens on.
	dead, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock.Path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	dead.SetUnlinkOnClose(false)
	_ = dead.Close()
	if _, err := sock.Dial(t.Context()); !errors.Is(err, ErrNotRunning) {
		t.Errorf("Dial = %v", err)
	}
	_ = listen(t, sock).Close()

	// Anything else is left alone, and the lock isn't kept.
	if err := os.WriteFile(sock.Path, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := sock.Listen(); err == nil || errors.Is(err, ErrRunning) {
			t.Errorf("Listen over a file = %v", err)
		}
	}
	if b, _ := os.ReadFile(sock.Path); string(b) != "mine" {
		t.Errorf("the file now holds %q", b)
	}

	// The lock isn't opened through a link.
	other := testSocket(t)
	target := other.Path + ".target"
	if err := os.Symlink(target, other.Path+".lock"); err != nil {
		t.Fatal(err)
	}
	if _, err := other.Listen(); err == nil {
		t.Error("followed a symlink")
	}
	if _, err := os.Lstat(target); err == nil {
		t.Error("created a symlink's target")
	}
	if _, err := (Socket{Path: "/nonexistent/s"}).Listen(); err == nil {
		t.Error("no error without a directory")
	}
}

// The CLI doesn't talk to just any process that made a socket.
func TestDialChecksTheOwner(t *testing.T) {
	sock := testSocket(t)
	listen(t, sock)
	sock.Owner++
	if _, err := sock.Dial(t.Context()); !errors.Is(err, ErrNotDaemon) {
		t.Errorf("Dial = %v", err)
	}
	if _, err := peerUID(&scripted{}); err == nil {
		t.Error("told the uid of something that isn't a socket")
	}
}

func TestCallFailures(t *testing.T) {
	sock := testSocket(t)
	l := listen(t, sock)
	answer := make(chan string, 1)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				a := <-answer
				if a == "" {
					return // never answers
				}
				_, _ = io.WriteString(c, a)
				_ = c.Close()
			}()
		}
	}()
	for _, tc := range []struct{ answer, want string }{
		{`{"v":1,"id":2,"result":1}` + "\n", "expected version 1, answer 1"},
		{`{"v":2,"id":1,"result":1}` + "\n", "expected version 1, answer 1"},
		{"garbage\n", "invalid character"},
		{`{"v":1,`, "unexpected EOF"},
		{`{"v":1,"id":1,"result":"x"}` + "\n", "cannot unmarshal"},
		{`{"v":1,"id":0,"error":{"code":"busy","message":"too many connections"}}` + "\n", "too many connections"},
	} {
		c, err := sock.Dial(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		answer <- tc.answer
		var n int
		if err := c.Call(t.Context(), "status", nil, &n); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: err = %v", tc.answer, err)
		}
		_ = c.Close()
	}

	c, err := sock.Dial(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	answer <- ""
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := c.Call(ctx, "status", nil, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v", err)
	}
}

func TestDefault(t *testing.T) {
	if s := Default(); s.Path != "/var/run/trapline.sock" || s.Owner != 0 {
		t.Errorf("%+v", s)
	}
}
