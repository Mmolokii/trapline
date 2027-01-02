//go:build !unix

package bait

// Identify identifies nothing here; Trapline only runs on macOS.
func (c Copy) Identify() (Copy, bool) { return Copy{}, false }

// Find finds nothing here; Trapline only runs on macOS.
func (c Copy) Find(func(folder string, inode uint64) (string, error)) (Copy, bool) {
	return Copy{}, false
}
