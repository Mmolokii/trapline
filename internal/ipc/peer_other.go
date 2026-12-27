//go:build !darwin

package ipc

import (
	"errors"
	"net"
)

func peerUID(net.Conn) (int, error) { return 0, errors.ErrUnsupported }
