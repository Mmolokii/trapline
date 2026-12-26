//go:build !darwin || !cgo

package darwin

import (
	"context"
	"errors"
	"fmt"
)

// checkCode needs Security.framework; elsewhere notarization stays unknown.
func checkCode(pid int, _ uint32) (int, error) {
	return 0, fmt.Errorf("check process %d: %w", pid, errors.ErrUnsupported)
}

func fetchTicket(context.Context, string) error { return errors.ErrUnsupported }

// PIDVersion needs Mach.
func PIDVersion(pid int) (uint32, error) {
	return 0, fmt.Errorf("pidversion of process %d: %w", pid, errors.ErrUnsupported)
}
