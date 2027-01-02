//go:build !darwin || !cgo

package darwin

import "errors"

// PathOf is unsupported here.
func PathOf(string, uint64) (string, error) { return "", errors.ErrUnsupported }
