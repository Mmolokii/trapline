//go:build !unix

package audit

import "os"

// openTrusted has no ownership model to check off Unix; Trapline only runs
// on macOS.
func openTrusted(path string, _ int, write bool) (*os.File, error) {
	if write {
		return os.OpenFile(path, os.O_RDWR|os.O_APPEND|os.O_CREATE, 0o600)
	}
	return os.Open(path)
}
