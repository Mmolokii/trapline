package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"runtime/debug"
	"sync"
	"time"
)

// Access is what a user may do.
type Access int

// The levels. Each includes the ones before it.
const (
	None   Access = iota
	Read          // the user at the console and admins: see status and alerts
	Change        // root: everything else (ADR 0015)
)

// Peer is the other end of a connection.
type Peer struct {
	UID  int
	Conn net.Conn // to find out which program it is; handlers mustn't use it
}

// Method is something a client can ask for.
type Method struct {
	Needs Access
	// Handle returns what to send back. Only an *Error is shown to the
	// client: any other error could hold something it may not know, such as
	// where a bait is.
	Handle func(ctx context.Context, peer Peer, params json.RawMessage) (any, error)
}

// Limits of a connection.
const (
	maxPerUser   = 16
	idleTimeout  = time.Minute
	writeTimeout = 5 * time.Second
)

// Server answers requests.
type Server struct {
	Methods map[string]Method
	// Access says what a user may do now. It's asked for every request:
	// another user may have taken over the console since the last one.
	Access func(uid int) (Access, error)
	Log    *slog.Logger

	peer func(net.Conn) (uid int, err error) // peerUID, except in tests

	mu    sync.Mutex
	conns map[int]int // open connections per uid
}

// Serve answers connections on l until ctx ends, and closes l. It returns
// once every handler has.
func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	defer context.AfterFunc(ctx, func() { _ = l.Close() })()
	defer func() { _ = l.Close() }()

	for wait := time.Duration(0); ; {
		c, err := l.Accept()
		if ctx.Err() != nil {
			if err == nil {
				_ = c.Close()
			}
			return nil
		}
		if errors.Is(err, net.ErrClosed) {
			return err
		}
		if err != nil { // too many open files, for example
			wait = min(max(2*wait, 5*time.Millisecond), time.Second)
			s.Log.Warn("couldn't accept a connection", "error", err)
			select {
			case <-time.After(wait):
			case <-ctx.Done():
			}
			continue
		}
		wait = 0
		wg.Go(func() { s.conn(ctx, c) })
	}
}

func (s *Server) conn(ctx context.Context, c net.Conn) {
	defer func() { _ = c.Close() }()
	defer context.AfterFunc(ctx, func() { _ = c.Close() })()

	peer := s.peer
	if peer == nil {
		peer = peerUID
	}
	uid, err := peer(c)
	if err != nil {
		s.Log.Warn("refused a connection: couldn't tell whose it is", "error", err)
		return
	}
	if !s.enter(uid) {
		s.send(c, Response{Error: Errorf(CodeBusy, "too many connections")})
		return
	}
	defer s.leave(uid)

	in := newReader(c)
	for {
		_ = c.SetReadDeadline(time.Now().Add(idleTimeout))
		line, err := readLine(in)
		if err != nil && !errors.Is(err, errTooLong) {
			if !errors.Is(err, io.EOF) {
				s.Log.Debug("a connection ended", "uid", uid, "error", err)
			}
			return
		}
		// Nothing a stranger sends is even parsed.
		access, errAccess := s.Access(uid)
		if errAccess != nil {
			s.Log.Error("couldn't look up a user's access", "uid", uid, "error", errAccess)
			access = None
		}
		if access < Read {
			s.send(c, Response{Error: Errorf(CodeForbidden, "only the user at the console and admins may use Trapline")})
			return
		}
		var q Request
		if err == nil {
			err = decode(line, &q)
		}
		switch {
		case err != nil:
			s.send(c, Response{Error: Errorf(CodeBadRequest, "bad request: %v", err)})
			return
		case q.V != Version:
			s.send(c, Response{ID: q.ID, Error: Errorf(CodeVersion, "the daemon speaks version %d, not %d", Version, q.V)})
			return
		}
		r := Response{ID: q.ID}
		r.Result, r.Error = s.answer(ctx, Peer{uid, c}, access, q)
		if !s.send(c, r) {
			return
		}
	}
}

func (s *Server) answer(ctx context.Context, peer Peer, access Access, q Request) (json.RawMessage, *Error) {
	uid := peer.UID
	m, ok := s.Methods[q.Method]
	if !ok {
		return nil, Errorf(CodeUnknown, "no method %q", q.Method)
	}
	// Fails closed: a method that doesn't say what it needs is a change.
	if need := m.Needs; access < Change && need != Read {
		s.Log.Warn("refused a request", "uid", uid, "method", q.Method)
		return nil, Errorf(CodeForbidden, "%s needs root: run it with sudo", q.Method)
	}
	v, err := s.call(ctx, m, peer, q)
	if m.Needs != Read {
		s.Log.Info("change requested", "uid", uid, "method", q.Method, "error", err)
	}
	var shown *Error
	switch {
	case errors.As(err, &shown):
		return nil, shown
	case err != nil:
		s.Log.Error("a request failed", "method", q.Method, "error", err)
		return nil, errInternal
	}
	b, err := json.Marshal(v)
	if err != nil {
		s.Log.Error("couldn't encode a result", "method", q.Method, "error", err)
		return nil, errInternal
	}
	return b, nil
}

var errInternal = Errorf(CodeInternal, "something went wrong; the daemon's log says what")

var errPanic = errors.New("the handler panicked")

func (s *Server) call(ctx context.Context, m Method, peer Peer, q Request) (v any, err error) {
	defer func() {
		if p := recover(); p != nil {
			s.Log.Error("a handler panicked", "method", q.Method, "panic", p, "stack", string(debug.Stack()))
			v, err = nil, errPanic
		}
	}()
	return m.Handle(ctx, peer, q.Params)
}

func (s *Server) send(c net.Conn, r Response) bool {
	r.V = Version
	b, err := encode(r)
	if err != nil {
		s.Log.Error("couldn't send a result", "error", err)
		b, _ = encode(Response{V: Version, ID: r.ID, Error: errInternal})
	}
	_ = c.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err = c.Write(b)
	return err == nil
}

// enter counts a connection of uid's, unless they have too many. Without a
// limit any user could use up the daemon's file descriptors.
func (s *Server) enter(uid int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conns == nil {
		s.conns = map[int]int{}
	}
	if s.conns[uid] >= maxPerUser {
		return false
	}
	s.conns[uid]++
	return true
}

func (s *Server) leave(uid int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conns[uid]--; s.conns[uid] == 0 {
		delete(s.conns, uid)
	}
}
