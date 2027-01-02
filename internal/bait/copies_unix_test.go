//go:build unix

package bait

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCopiesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "copies.json")
	if got, err := LoadCopies(path, os.Getuid()); err != nil || got != nil {
		t.Errorf("no file: %v, %v", got, err)
	}
	want := []Copy{{Path: "/a", Origin: "/o", Inode: 1, Birth: 2}}
	if err := SaveCopies(path, want); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadCopies(path, os.Getuid()); err != nil || !slices.Equal(got, want) {
		t.Errorf("got %v, %v", got, err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, %v", fi.Mode(), err)
	}
	if left, _ := os.ReadDir(filepath.Dir(path)); len(left) != 1 {
		t.Errorf("left behind: %v", left)
	}
	if _, err := LoadCopies(path, os.Getuid()+1); !errors.Is(err, ErrUntrustedManifest) {
		t.Errorf("another owner: %v", err)
	}
	for _, bad := range []string{"{", `{"v":2,"copies":[]}`, `{"v":1,"more":1}`} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadCopies(path, os.Getuid()); err == nil || !strings.Contains(err.Error(), path) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestFindACopy(t *testing.T) {
	dir := t.TempDir()
	path, moved := filepath.Join(dir, "in", "copy"), filepath.Join(dir, "moved")
	if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("fake"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, ok := Copy{Path: path, Origin: "/o"}.Identify()
	if !ok || c.Inode == 0 || c.Dev == 0 || c.Origin != "/o" {
		t.Fatalf("%+v, %v", c, ok)
	}
	if c.Birth == 0 {
		t.Skip("no birth times here")
	}
	nowhere := func(string, uint64) (string, error) { return "", errors.New("deleted") }
	if got, ok := c.Find(nowhere); !ok || got != c {
		t.Errorf("at its path: %+v, %v", got, ok)
	}
	if _, ok := (Copy{Path: filepath.Dir(path)}).Identify(); ok {
		t.Error("a folder passed for a copy")
	}

	wrong := c
	wrong.Inode++
	if _, ok := wrong.Find(nowhere); ok {
		t.Error("a file made at the same moment passed for it")
	}

	if err := os.Rename(path, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}
	there := func(folder string, ino uint64) (string, error) {
		if folder != dir || ino != c.Inode {
			t.Errorf("asked for %d in %s", ino, folder)
		}
		return moved, nil
	}
	if got, ok := c.Find(there); !ok || got.Path != moved || got.Inode != c.Inode || got.Origin != "/o" {
		t.Errorf("moved: %+v, %v", got, ok)
	}
	if _, ok := c.Find(nowhere); ok {
		t.Error("found a deleted copy")
	}
	if _, ok := c.Find(nil); ok {
		t.Error("found a moved copy without a way to")
	}
	other := c
	other.Birth++
	if _, ok := other.Find(there); ok {
		t.Error("another file with its number passed for it")
	}
	// Another file has its name now.
	if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, ok := c.Find(nowhere); ok {
		t.Errorf("another file passed for the copy: %+v", got)
	}
}

func TestFilesOnOtherComputersArentLookedAt(t *testing.T) {
	defer func() { isLocal = onLocalVolume }()
	isLocal = func(string) bool { return false }
	path := filepath.Join(t.TempDir(), "copy")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	c := Copy{Path: path, Inode: 1, Birth: 1}
	if _, ok := c.Identify(); ok {
		t.Error("identified")
	}
	if _, ok := c.Find(func(string, uint64) (string, error) { t.Error("searched"); return path, nil }); ok {
		t.Error("found")
	}
}

// Events have the real path, so that is the one to watch.
func TestFindSeesThroughALinkedFolder(t *testing.T) {
	dir := t.TempDir()
	d, e := filepath.Join(dir, "d"), filepath.Join(dir, "e")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "copy"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	c, _ := Copy{Path: filepath.Join(d, "copy")}.Identify()
	if err := os.Rename(d, e); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(e, d); err != nil {
		t.Fatal(err)
	}
	now, ok := c.Find(func(string, uint64) (string, error) { return filepath.Join(e, "copy"), nil })
	if !ok || now.Path != filepath.Join(e, "copy") {
		t.Errorf("%v %+v", ok, now)
	}
	// If that leads nowhere, where it was seen is still right.
	now, ok = c.Find(func(string, uint64) (string, error) { return filepath.Join(e, "other"), nil })
	if !ok || now.Path != c.Path {
		t.Errorf("%v %+v", ok, now)
	}
}
