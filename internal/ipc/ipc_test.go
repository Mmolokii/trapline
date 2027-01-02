package ipc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

const console, admin, stranger = 501, 502, 503

func access(uid int) (Access, error) {
	return map[int]Access{0: Change, console: Read, admin: Read}[uid], nil
}

// syncBuffer is a log that can be read while the server runs.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func testServer() (*Server, *syncBuffer) {
	var log syncBuffer
	return &Server{
		Access: access,
		Log:    slog.New(slog.NewTextHandler(&log, nil)),
		Methods: map[string]Method{
			"status": {Needs: Read, Handle: func(_ context.Context, peer Peer, _ json.RawMessage) (any, error) {
				return map[string]int{"uid": peer.UID}, nil
			}},
			"kill": {Needs: Change, Handle: func(_ context.Context, _ Peer, p json.RawMessage) (any, error) {
				var q struct {
					ID string `json:"id"`
				}
				if err := Params(p, &q); err != nil {
					return nil, err
				}
				return "killed " + q.ID, nil
			}},
			"forgot": {Handle: func(context.Context, Peer, json.RawMessage) (any, error) { return "ran", nil }},
			"leak": {Needs: Read, Handle: func(context.Context, Peer, json.RawMessage) (any, error) {
				return nil, errors.New("open /Users/x/secret-bait")
			}},
			"panic":  {Needs: Read, Handle: func(context.Context, Peer, json.RawMessage) (any, error) { panic("oh no") }},
			"huge":   {Needs: Read, Handle: func(context.Context, Peer, json.RawMessage) (any, error) { return strings.Repeat("x", MaxLine), nil }},
			"cyclic": {Needs: Read, Handle: func(context.Context, Peer, json.RawMessage) (any, error) { return make(chan int), nil }},
		},
	}, &log
}

// talk sends input as uid and returns everything the server sends back, once
// it has closed the connection or read all of it.
func talk(t testing.TB, s *Server, uid int, input string) []string {
	t.Helper()
	s.peer = func(net.Conn) (int, error) { return uid, nil }
	ours, theirs := net.Pipe()
	go func() {
		_, _ = io.WriteString(ours, input)
		// Let it answer the last request before the end of the input.
		time.Sleep(time.Millisecond)
		_ = ours.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	}()
	done := make(chan struct{})
	go func() { defer close(done); s.conn(context.Background(), theirs) }()
	b, _ := io.ReadAll(ours)
	_ = ours.Close()
	<-done
	if len(b) == 0 {
		return nil
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

func TestRequests(t *testing.T) {
	const ok = `{"v":1,"id":9,"method":"status"}` + "\n"
	const okAnswer = `{"v":1,"id":9,"result":{"uid":501}}`
	pad := func(n int) string { // a valid request of n bytes
		q := `{"v":1,"id":9,"method":"status","params":""}`
		return strings.Replace(q, `""`, `"`+strings.Repeat("x", n-len(q)-1)+`"`, 1) + "\n"
	}
	for _, tc := range []struct {
		name   string
		uid    int
		in     string
		want   []string // parts of each answer
		closes bool     // the request after it isn't answered
	}{
		{"console reads", console, ok, []string{okAnswer}, false},
		{"console can't change", console, `{"v":1,"id":1,"method":"kill","params":{"id":"a"}}` + "\n", []string{`"id":1,"error":{"code":"forbidden"`}, false},
		{"admin can't change", admin, `{"v":1,"id":1,"method":"kill","params":{"id":"a"}}` + "\n", []string{`"id":1,"error":{"code":"forbidden","message":"kill needs root: run it with sudo"}`}, false},
		{"admin reads", admin, ok, []string{`"uid"`}, false},
		{"root changes", 0, `{"v":1,"id":1,"method":"kill","params":{"id":"a"}}` + "\n", []string{`"killed a"`}, false},
		{"stranger", stranger, ok, []string{`"id":0,"error":{"code":"forbidden"`}, true},
		{"stranger's garbage", stranger, "garbage\n", []string{`"forbidden"`}, true},
		{"unmarked method is a change", console, `{"v":1,"id":1,"method":"forgot"}` + "\n", []string{`"forbidden"`}, false},
		{"unmarked method, root", 0, `{"v":1,"id":1,"method":"forgot"}` + "\n", []string{`"ran"`}, false},
		{"unknown method", console, `{"v":1,"id":1,"method":"x"}` + "\n", []string{`"unknown_method"`}, false},
		{"unknown parameter", 0, `{"v":1,"id":1,"method":"kill","params":{"id":"a","all":true}}` + "\n", []string{`"bad_params"`}, false},
		{"no parameters", 0, `{"v":1,"id":1,"method":"kill"}` + "\n", []string{`"bad_params"`}, false},
		{"errors stay inside", console, `{"v":1,"id":1,"method":"leak"}` + "\n", []string{`"error":{"code":"internal"`}, false},
		{"panic", console, `{"v":1,"id":1,"method":"panic"}` + "\n", []string{`"id":1,"error":{"code":"internal"`}, false},
		{"result too long", console, `{"v":1,"id":1,"method":"huge"}` + "\n", []string{`"id":1,"error":{"code":"internal"`}, false},
		{"result not JSON", console, `{"v":1,"id":1,"method":"cyclic"}` + "\n", []string{`"id":1,"error":{"code":"internal"`}, false},
		{"longest line", console, pad(MaxLine), []string{okAnswer}, false},
		{"too long", console, pad(MaxLine + 1), []string{`"bad_request"`}, true},
		{"not JSON", console, "hello\n", []string{`"id":0,"error":{"code":"bad_request"`}, true},
		{"empty line", console, "\n", []string{`"bad_request"`}, true},
		{"two values", console, `{"v":1,"id":1,"method":"status"} {}` + "\n", []string{`"bad_request"`}, true},
		{"unknown field", console, `{"v":1,"id":1,"method":"status","uid":0}` + "\n", []string{`"bad_request"`}, true},
		{"negative ID", console, `{"v":1,"id":-1,"method":"status"}` + "\n", []string{`"bad_request"`}, true},
		{"newer version", console, `{"v":2,"id":7,"method":"status"}` + "\n", []string{`"id":7,"error":{"code":"version"`}, true},
		{"no version", console, `{"id":7,"method":"status"}` + "\n", []string{`"version"`}, true},
		{"cut off", console, `{"v":1,"id":9,"method":"status"}`, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := testServer()
			got := talk(t, s, tc.uid, tc.in)
			if len(got) != len(tc.want) {
				t.Fatalf("got %.300q", got)
			}
			for i, w := range tc.want {
				if !strings.Contains(got[i], w) {
					t.Errorf("got %.300q, want %q", got[i], w)
				}
				if strings.Contains(got[i], "secret-bait") {
					t.Error("an internal error reached the client")
				}
			}
			if tc.want == nil {
				return
			}
			s, _ = testServer()
			if n := len(talk(t, s, tc.uid, tc.in+ok)); (n == 1) != tc.closes {
				t.Errorf("%d answers with another request after it; closes: %v", n, tc.closes)
			}
			if len(s.conns) != 0 {
				t.Errorf("connections still counted: %v", s.conns)
			}
		})
	}
}

// What went wrong is in the log, also when the client isn't told.
func TestLogs(t *testing.T) {
	for method, want := range map[string]string{
		"leak": "secret-bait", "panic": "oh no", "huge": "longer than", "cyclic": "unsupported type",
		"kill": `msg="change requested" uid=0 method=kill`,
	} {
		s, log := testServer()
		talk(t, s, 0, fmt.Sprintf(`{"v":1,"id":1,"method":%q,"params":{"id":"a"}}`+"\n", method))
		if !strings.Contains(log.String(), want) {
			t.Errorf("%s: log %q", method, log)
		}
	}
	for _, uid := range []int{console, admin} {
		s, log := testServer()
		talk(t, s, uid, `{"v":1,"id":1,"method":"kill"}`+"\n")
		if !strings.Contains(log.String(), fmt.Sprintf(`msg="refused a request" uid=%d method=kill`, uid)) {
			t.Errorf("log %q", log)
		}
	}
}

// Access is looked up for every request, and failing to is no access.
func TestAccessChanges(t *testing.T) {
	s, log := testServer()
	n := 0
	s.Access = func(int) (Access, error) {
		if n++; n < 3 {
			return Read, nil
		}
		return Change, errors.New("directory is down")
	}
	got := talk(t, s, console, strings.Repeat(`{"v":1,"id":1,"method":"status"}`+"\n", 4))
	if len(got) != 3 || !strings.Contains(got[1], "result") || !strings.Contains(got[2], "forbidden") {
		t.Errorf("got %q", got)
	}
	if !strings.Contains(log.String(), "directory is down") {
		t.Errorf("log %q", log)
	}
}

func TestUnknownPeer(t *testing.T) {
	s, log := testServer()
	ours, theirs := net.Pipe()
	s.peer = func(net.Conn) (int, error) { return 0, errors.New("no idea") }
	go s.conn(context.Background(), theirs)
	if b, err := io.ReadAll(ours); len(b) != 0 || err != nil {
		t.Errorf("got %q, %v", b, err)
	}
	if !strings.Contains(log.String(), "no idea") {
		t.Errorf("log %q", log)
	}
}

func counted(s *Server) map[int]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.conns)
}

func TestTooManyConnections(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := testServer()
		uid := stranger
		s.peer = func(net.Conn) (int, error) { return uid, nil }
		connect := func() net.Conn {
			ours, theirs := net.Pipe()
			go s.conn(t.Context(), theirs)
			synctest.Wait()
			return ours
		}
		var open []net.Conn
		for range maxPerUser {
			open = append(open, connect())
		}
		refused := connect()
		if b, _ := io.ReadAll(refused); !strings.Contains(string(b), `"busy"`) {
			t.Errorf("got %q", b)
		}
		// Others aren't affected, and it ends when a connection does.
		uid = admin
		other := connect()
		uid = stranger
		_ = open[0].Close()
		synctest.Wait()
		again := connect()
		if n := counted(s); n[stranger] != maxPerUser || n[admin] != 1 {
			t.Errorf("counted %v", n)
		}
		// Idle ones are closed.
		time.Sleep(idleTimeout + time.Second)
		synctest.Wait()
		if n := counted(s); len(n) != 0 {
			t.Errorf("still open: %v", n)
		}
		for _, c := range append(open, other, again) {
			_ = c.Close()
		}
	})
}

// A client that doesn't read its answers can't hold the server up.
func TestClientThatDoesNotRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := testServer()
		s.peer = func(net.Conn) (int, error) { return admin, nil }
		ours, theirs := net.Pipe()
		done := make(chan struct{})
		go func() { defer close(done); s.conn(t.Context(), theirs) }()
		_, _ = io.WriteString(ours, `{"v":1,"id":1,"method":"status"}`+"\n")
		start := time.Now()
		<-done
		if d := time.Since(start); d != writeTimeout {
			t.Errorf("closed after %v", d)
		}
		_ = ours.Close()
	})
}

// flakyListener fails before it works.
type flakyListener struct {
	net.Listener
	fails int
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.fails--; l.fails >= 0 {
		return nil, errors.New("too many open files")
	}
	return l.Listener.Accept()
}

func TestServeSurvivesAcceptErrors(t *testing.T) {
	inner, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s, log := testServer()
	s.peer = func(net.Conn) (int, error) { return admin, nil }
	served := make(chan error, 1)
	go func() { served <- s.Serve(t.Context(), &flakyListener{Listener: inner, fails: 3}) }()
	c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", inner.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_, _ = io.WriteString(c, `{"v":1,"id":1,"method":"status"}`+"\n")
	if line, err := bufio.NewReader(c).ReadString('\n'); err != nil || !strings.Contains(line, "result") {
		t.Errorf("got %q, %v", line, err)
	}
	if n := strings.Count(log.String(), "too many open files"); n != 3 {
		t.Errorf("%d errors logged", n)
	}
	_ = c.Close()
	_ = inner.Close() // not by Serve: that's an error
	if err := <-served; !errors.Is(err, net.ErrClosed) {
		t.Errorf("Serve = %v", err)
	}
}

// Whatever is sent, the server answers with valid lines and doesn't crash,
// and nobody without the right gets a change done.
func FuzzServer(f *testing.F) {
	f.Add([]byte(`{"v":1,"id":1,"method":"status"}` + "\n"))
	f.Add([]byte(`{"v":1,"id":1,"method":"kill","params":{"id":"a"}}` + "\n"))
	f.Add([]byte(`{"v":1,"id":1,"METHOD":"kill","method":"status"}` + "\n{}\n"))
	f.Add([]byte("\x00\xff\n"))
	f.Add([]byte(`{"v":1,"id":18446744073709551615,"method":"\ud800"}` + "\n"))
	f.Fuzz(func(t *testing.T, in []byte) {
		s, _ := testServer()
		s.Log = slog.New(slog.DiscardHandler)
		s.Methods["kill"] = Method{Needs: Change, Handle: func(context.Context, Peer, json.RawMessage) (any, error) {
			t.Error("the console user made a change")
			return nil, nil
		}}
		s.peer = func(net.Conn) (int, error) { return console, nil }
		c := &scripted{in: bytes.NewReader(in)}
		s.conn(t.Context(), c)
		for _, line := range bytes.SplitAfter(c.out.Bytes(), []byte{'\n'}) {
			var r Response
			if len(line) > 0 && (json.Unmarshal(line, &r) != nil || r.V != Version || len(line) > MaxLine) {
				t.Errorf("sent %q", line)
			}
		}
	})
}

// scripted is a connection whose other end has sent everything already.
type scripted struct {
	net.Conn
	in  *bytes.Reader
	out bytes.Buffer
}

func (c *scripted) Read(p []byte) (int, error)       { return c.in.Read(p) }
func (c *scripted) Write(p []byte) (int, error)      { return c.out.Write(p) }
func (c *scripted) Close() error                     { return nil }
func (c *scripted) SetReadDeadline(time.Time) error  { return nil }
func (c *scripted) SetWriteDeadline(time.Time) error { return nil }
