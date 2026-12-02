//go:build !darwin

package darwin

import (
	"errors"
	"fmt"

	"github.com/Mmolokii/trapline/internal/detect"
)

// ProcessTable needs macOS's sysctl; elsewhere every lookup fails, and
// incidents record the error instead of an ancestry.
type ProcessTable struct{}

// Lookup is unsupported off macOS.
func (ProcessTable) Lookup(pid int) (detect.ProcInfo, error) {
	return detect.ProcInfo{}, fmt.Errorf("process %d: %w", pid, errors.ErrUnsupported)
}
