//go:build !unix

package config

import "os"

// openTrusted has no ownership model to check off Unix. Trapline only runs
// on macOS; this exists so the package type-checks everywhere
// (`make portable`).
func openTrusted(path string, _ int) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err == nil && fi.Size() > MaxSize {
		_ = f.Close()
		return nil, ErrTooLarge
	}
	return f, nil
}
