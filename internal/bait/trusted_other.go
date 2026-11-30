//go:build !unix

package bait

import "os"

// openTrustedFile has no ownership model to check off Unix; Trapline only
// plants on macOS.
func openTrustedFile(path string, _ int) (*os.File, error) { return os.Open(path) }
