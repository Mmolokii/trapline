//go:build unix

package bait

import (
	"path/filepath"

	"golang.org/x/sys/unix"
)

var isLocal = onLocalVolume // replaced in tests

// Identify fills in which file is at c.Path now. It doesn't open the file. A
// file on another computer is never identified: that computer may not answer.
func (c Copy) Identify() (Copy, bool) {
	if !isLocal(c.Path) {
		return Copy{}, false
	}
	var st unix.Stat_t
	if err := unix.Lstat(c.Path, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return Copy{}, false
	}
	c.Dev, c.Inode, c.Birth = devOf(&st), st.Ino, birthOf(&st)
	return c, true
}

// Find returns the copy where it is now: at its path or, if it was moved on
// the same volume, where pathOf finds its inode (see Writer.Locate). It must
// be the same file, not another one that has its name.
func (c Copy) Find(pathOf func(folder string, inode uint64) (string, error)) (Copy, bool) {
	same := func(p string) (Copy, bool) {
		now, ok := Copy{Path: p, Origin: c.Origin}.Identify()
		return now, ok && now.Inode == c.Inode && now.Birth == c.Birth
	}
	if now, ok := same(c.Path); ok {
		// A folder in the path may be a link by now, and events have the real
		// path.
		if pathOf != nil {
			if p, err := pathOf(filepath.Dir(c.Path), c.Inode); err == nil {
				if there, ok := same(p); ok {
					return there, true
				}
			}
		}
		return now, true
	}
	if pathOf == nil || c.Birth == 0 || !isLocal(c.Path) {
		return Copy{}, false
	}
	// Its folder can be gone too; one further up is on the same volume.
	dir := filepath.Dir(c.Path)
	var st unix.Stat_t
	for dir != filepath.Dir(dir) && unix.Lstat(dir, &st) != nil {
		dir = filepath.Dir(dir)
	}
	p, err := pathOf(dir, c.Inode)
	if err != nil {
		return Copy{}, false
	}
	return same(p)
}
