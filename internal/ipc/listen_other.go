//go:build !unix

package ipc

import (
	"errors"
	"net"
)

// Listen isn't supported on this platform.
func (s Socket) Listen() (net.Listener, error) { return nil, errors.ErrUnsupported }
