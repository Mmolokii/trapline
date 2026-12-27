package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"syscall"
	"time"
)

// Socket is where the daemon listens, and whose it must be.
type Socket struct {
	Path  string
	Owner int // the uid the daemon runs as
}

// Default is the installed daemon's socket. Only root can create files in
// /var/run.
func Default() Socket { return Socket{Path: "/var/run/trapline.sock", Owner: 0} }

// Errors of Dial.
var (
	ErrNotRunning = errors.New("the Trapline daemon isn't running")
	ErrNotDaemon  = errors.New("the socket isn't the Trapline daemon's")
)

// Client sends requests, one at a time. It isn't safe for concurrent use.
type Client struct {
	c    net.Conn
	in   *bufio.Reader
	last uint64
}

// Dial connects to the daemon.
func (s Socket) Dial(ctx context.Context) (*Client, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", s.Path)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
		return nil, fmt.Errorf("%w: %w", ErrNotRunning, err)
	}
	if err != nil {
		return nil, err
	}
	uid, err := peerUID(c)
	if err == nil && uid != s.Owner {
		err = fmt.Errorf("%w: it belongs to uid %d, not %d", ErrNotDaemon, uid, s.Owner)
	}
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	return &Client{c: c, in: newReader(c)}, nil
}

// Close closes the connection.
func (c *Client) Close() error { return c.c.Close() }

// Call sends a request and decodes the result into result, unless that is
// nil. If the daemon answered with an error, that is an *Error. After any
// other error, or once ctx has ended, the client can't be used again.
func (c *Client) Call(ctx context.Context, method string, params, result any) error {
	c.last++
	q := Request{V: Version, ID: c.last, Method: method}
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		q.Params = b
	}
	b, err := encode(q)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = c.c.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	r, err := c.roundTrip(b)
	switch {
	case err != nil && ctx.Err() != nil:
		return ctx.Err()
	case err != nil:
		return fmt.Errorf("talking to the daemon: %w", err)
	case r.Error != nil:
		return r.Error
	case r.V != Version || r.ID != c.last:
		return fmt.Errorf("the daemon sent version %d, answer %d; expected version %d, answer %d", r.V, r.ID, Version, c.last)
	case result == nil:
		return nil
	}
	return json.Unmarshal(r.Result, result)
}

func (c *Client) roundTrip(q []byte) (r Response, err error) {
	// The daemon may refuse and close before it has read the request, so its
	// answer matters more than a failed write.
	_, errWrite := c.c.Write(q)
	line, err := readLine(c.in)
	if err != nil {
		return r, errors.Join(errWrite, err)
	}
	// Unlike the server, accept names from a newer daemon.
	return r, json.Unmarshal(line, &r)
}
