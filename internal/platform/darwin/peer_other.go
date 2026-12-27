//go:build !darwin || !cgo

package darwin

import (
	"errors"
	"net"

	"github.com/Mmolokii/trapline/internal/event"
)

// Program is unsupported here.
func Program(net.Conn) (event.Process, error) { return event.Process{}, errors.ErrUnsupported }
