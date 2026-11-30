//go:build !darwin || !cgo

// Package darwin holds Trapline's macOS-only integrations.
package darwin

import (
	"errors"
	"fmt"
)

// AppsWithBundleID needs Launch Services, so it fails off macOS or without
// cgo. Installed-app detection then reports an error and the planner skips
// every app decoy, which is the safe outcome.
func AppsWithBundleID(bundleID string) ([]string, error) {
	return nil, fmt.Errorf("launch services lookup of %s: %w", bundleID, errors.ErrUnsupported)
}
