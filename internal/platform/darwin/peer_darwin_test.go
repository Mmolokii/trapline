//go:build darwin && cgo

package darwin

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

const peerSocketEnv = "TRAPLINE_TEST_PEER_SOCKET"

// TestPeerChild isn't a test: it connects and leaves the connection to cat.
func TestPeerChild(t *testing.T) {
	path := os.Getenv(peerSocketEnv)
	if path == "" {
		t.Skip("runs only as a child of TestProgram")
	}
	c, err := (&net.Dialer{}).DialContext(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	f, err := c.(*net.UnixConn).File()
	if err != nil {
		t.Fatal(err)
	}
	cat := exec.CommandContext(t.Context(), "/bin/cat")
	cat.Stdin, cat.Stdout = f, f
	if err := cat.Run(); err != nil {
		t.Fatal(err)
	}
}

// TestProgram: the program is the one that sent something last, not the one
// that connected. The key for alerts (package daemon) relies on it.
func TestProgram(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "tl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s")
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()

	child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestPeerChild$")
	child.Env = append(os.Environ(), peerSocketEnv+"="+path)
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = child.Wait() })
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	me, err := (Control{}).Inspect(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	p, err := Program(c)
	if err != nil || p.PID != child.Process.Pid || p.CDHash != me.Process.CDHash || p.Executable != me.Process.Executable {
		t.Fatalf("%+v, %v", p, err)
	}

	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 1)); err != nil { // cat's answer
		t.Fatal(err)
	}
	if p, err = Program(c); err != nil || p.Executable != "/bin/cat" || p.PID == child.Process.Pid {
		t.Errorf("after cat sent something: %+v, %v", p, err)
	}
	_ = c.Close() // ends cat
	if _, err := Program(c); err == nil {
		t.Error("a closed connection has a program")
	}

	a, b := net.Pipe()
	defer func() { _, _ = a.Close(), b.Close() }()
	if _, err := Program(a); err == nil {
		t.Error("a pipe has a program")
	}
}
