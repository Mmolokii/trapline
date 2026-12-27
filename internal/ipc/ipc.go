// Package ipc is the daemon's only interface (ADR 0004): one Unix socket that
// carries JSON requests, one per line.
//
// The kernel says which user is on the other end of a connection, and what
// they may do is looked up again for every request. A line that isn't a valid
// request closes the connection.
package ipc

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	// Version is the protocol's version, sent in every message.
	Version = 1
	// MaxLine is the most bytes a message may take, its newline included.
	MaxLine = 64 << 10
)

// Request is what a client sends.
type Request struct {
	V      int             `json:"v"`
	ID     uint64          `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

// Response answers the request with the same ID. It has a result or an
// error. An error about a line that wasn't a request has ID 0.
type Response struct {
	V      int             `json:"v"`
	ID     uint64          `json:"id"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *Error          `json:"error,omitempty"`
}

// Code says what kind of error it is.
type Code string

// The codes.
const (
	CodeBadRequest Code = "bad_request" // not a valid request; the connection is closed
	CodeVersion    Code = "version"     // another protocol version; the connection is closed
	CodeForbidden  Code = "forbidden"
	CodeBusy       Code = "busy" // too many connections; the connection is closed
	CodeUnknown    Code = "unknown_method"
	CodeBadParams  Code = "bad_params"
	CodeNotFound   Code = "not_found"
	CodeInternal   Code = "internal"
	// CodeWrongProgram means that only Trapline itself may ask, and the
	// client isn't, or is another build of it.
	CodeWrongProgram Code = "wrong_program"
)

// Error is an error the other side may see.
type Error struct {
	Code    Code   `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Message }

// Errorf returns an Error.
func Errorf(c Code, format string, args ...any) *Error {
	return &Error{Code: c, Message: fmt.Sprintf(format, args...)}
}

// Params decodes a request's parameters into v. Names v doesn't have are
// errors, and so are missing parameters.
func Params(raw json.RawMessage, v any) error {
	if err := decode(raw, v); err != nil {
		return Errorf(CodeBadParams, "bad parameters: %v", err)
	}
	return nil
}

var errTooLong = fmt.Errorf("longer than %d bytes", MaxLine)

func newReader(r io.Reader) *bufio.Reader { return bufio.NewReaderSize(r, MaxLine) }

// readLine returns the next line, which is valid until the next call. The
// error is io.EOF only between two lines.
func readLine(r *bufio.Reader) ([]byte, error) {
	line, err := r.ReadSlice('\n')
	switch {
	case errors.Is(err, bufio.ErrBufferFull):
		return nil, errTooLong
	case errors.Is(err, io.EOF) && len(line) > 0:
		return nil, io.ErrUnexpectedEOF
	}
	return line, err
}

// decode is json.Unmarshal, but refuses unknown names.
func decode(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return errors.New("more than one JSON value")
	}
	return nil
}

func encode(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if len(b)+1 > MaxLine {
		return nil, errTooLong
	}
	return append(b, '\n'), nil
}
