// Package logfile keeps a log file from growing without end: it names the
// older parts and moves them along.
package logfile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// Files says where a log is and how much of it is kept: Path itself, and up
// to Keep older parts named Path.1 (the newest) to Path.Keep.
type Files struct {
	Path    string
	MaxSize int64 // a new part starts before one would grow past this
	Keep    int
}

// Part is the path of the i-th newest part.
func (f Files) Part(i int) string {
	if i == 0 {
		return f.Path
	}
	return fmt.Sprintf("%s.%d", f.Path, i)
}

// Names are the names of the parts the log can consist of.
func (f Files) Names() []string {
	var out []string
	for i := range f.Keep + 1 {
		out = append(out, filepath.Base(f.Part(i)))
	}
	return out
}

// Shift moves every part up by one, the last one falling off the end, so
// that nothing is left at Path. If a crash or an error interrupted an
// earlier Shift there is a gap in the names; parts move only as far as the
// gap, so nothing is dropped early.
func (f Files) Shift() error {
	gap := 0
	for ; gap < f.Keep; gap++ {
		_, err := os.Lstat(f.Part(gap))
		if errors.Is(err, fs.ErrNotExist) {
			break
		}
		if err != nil {
			return err
		}
	}
	for i := gap; i > 0; i-- {
		if err := os.Rename(f.Part(i-1), f.Part(i)); err != nil {
			return err
		}
	}
	return nil
}
