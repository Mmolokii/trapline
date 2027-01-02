//go:build unix

package bait

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLocateFindsOnlyTheSameFile(t *testing.T) {
	home := t.TempDir()
	now := filepath.Join(home, "moved")
	if err := os.WriteFile(now, []byte("fake"), 0o600); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Lstat(now, &st); err != nil {
		t.Fatal(err)
	}
	if birthOf(&st) == 0 {
		t.Skip("no birth times here")
	}
	var dir unix.Stat_t
	if err := unix.Lstat(home, &dir); err != nil {
		t.Fatal(err)
	}
	e := Entry{Path: "old", Inode: st.Ino, Birth: birthOf(&st)}
	found := func(folder string, ino uint64) (string, error) {
		if folder != home || ino != e.Inode {
			t.Errorf("asked for %d in %s", ino, folder)
		}
		return now, nil
	}
	with := func(f func(*Entry)) Entry { x := e; f(&x); return x }
	for name, c := range map[string]struct {
		check CheckResult
		find  func(string, uint64) (string, error)
		want  bool
	}{
		"moved":         {CheckResult{Entry: e, State: Absent}, found, true},
		"replaced":      {CheckResult{Entry: e, State: Replaced}, found, true},
		"still there":   {CheckResult{Entry: e, State: Intact}, found, false},
		"not checked":   {CheckResult{Entry: e, State: Unchecked}, found, false},
		"deleted":       {CheckResult{Entry: e, State: Absent}, func(string, uint64) (string, error) { return "", errors.New("gone") }, false},
		"number reused": {CheckResult{Entry: with(func(e *Entry) { e.Birth++ }), State: Absent}, found, false},
		"no birth time": {CheckResult{Entry: with(func(e *Entry) { e.Birth = 0 }), State: Absent}, found, false},
		"a folder":      {CheckResult{Entry: Entry{Path: "old", Dir: true, Inode: dir.Ino, Birth: birthOf(&dir)}, State: Absent}, func(string, uint64) (string, error) { return home, nil }, false},
		"path is wrong": {CheckResult{Entry: e, State: Absent}, func(string, uint64) (string, error) { return now + "x", nil }, false},
	} {
		checks := []CheckResult{c.check}
		Writer{Home: home}.Locate(checks, c.find)
		if got := checks[0].Moved == now && checks[0].Dev == devOf(&st); got != c.want || (!c.want && checks[0].Moved != "") {
			t.Errorf("%s: %+v", name, checks[0])
		}
	}
}
