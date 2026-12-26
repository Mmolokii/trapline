//go:build !darwin || !cgo

package darwin

import (
	"errors"

	"github.com/Mmolokii/trapline/internal/respond"
)

// Control needs macOS and cgo; elsewhere every action fails.
type Control struct{}

// Inspect is unsupported here.
func (Control) Inspect(int) (respond.Live, error) { return respond.Live{}, errors.ErrUnsupported }

// Suspend is unsupported here.
func (Control) Suspend(int) error { return errors.ErrUnsupported }

// Unsuspend is unsupported here.
func (Control) Unsuspend(int) error { return errors.ErrUnsupported }

// Signal is unsupported here.
func (Control) Signal(int, uint32, respond.Signal) error { return errors.ErrUnsupported }
