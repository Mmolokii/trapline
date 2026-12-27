//go:build unix

package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The daemon runs as root and trusts this file's mode and categories, so a
// file anyone else can change must be refused (threat model: an unprivileged
// stealer must not be able to switch Trapline off by editing its config).

func TestLoadRefusesGroupOrWorldWritable(t *testing.T) {
	for _, perm := range []os.FileMode{0o664, 0o646, 0o666} {
		p := writeConfig(t, "mode: learning\n", perm)
		if _, _, err := load(p, os.Getuid()); !errors.Is(err, ErrInsecure) {
			t.Errorf("perm %o: err = %v, want ErrInsecure", perm, err)
		}
	}
}

func TestLoadRefusesWrongOwner(t *testing.T) {
	p := writeConfig(t, "mode: learning\n", 0o644)
	if _, _, err := load(p, os.Getuid()+1); !errors.Is(err, ErrInsecure) {
		t.Errorf("err = %v, want ErrInsecure", err)
	}
}

func TestLoadPublicRequiresRoot(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("running as root: a temp file is root-owned, so Load would accept it")
	}
	p := writeConfig(t, "mode: learning\n", 0o644)
	if _, _, err := Load(p); !errors.Is(err, ErrInsecure) {
		t.Errorf("Load of a file owned by uid %d: err = %v, want ErrInsecure", os.Getuid(), err)
	}
}

func TestLoadRefusesSymlink(t *testing.T) {
	target := writeConfig(t, "mode: enforcing\n", 0o644)
	link := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := load(link, os.Getuid()); !errors.Is(err, ErrInsecure) {
		t.Errorf("err = %v, want ErrInsecure for a symlink", err)
	}
}

func TestLoadRefusesNonRegularFile(t *testing.T) {
	if _, _, err := load(t.TempDir(), os.Getuid()); !errors.Is(err, ErrInsecure) {
		t.Errorf("err = %v, want ErrInsecure for a directory", err)
	}
}

func TestLoadRefusesOversizedFile(t *testing.T) {
	p := writeConfig(t, "", 0o644)
	if err := os.Truncate(p, MaxSize+1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := load(p, os.Getuid()); !errors.Is(err, ErrTooLarge) {
		t.Errorf("err = %v, want ErrTooLarge", err)
	}
}

func TestLoadUnreadable(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can read a 0200 file")
	}
	p := writeConfig(t, "mode: learning\n", 0o200)
	if _, _, err := load(p, os.Getuid()); err == nil || errors.Is(err, ErrInsecure) {
		t.Errorf("err = %v, want a read error", err)
	}
}

func TestLoadRefusesWritableDirectory(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(p, []byte("mode: learning\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, _, err := load(p, os.Getuid()); !errors.Is(err, ErrInsecure) {
		t.Errorf("err = %v, want ErrInsecure for a world-writable directory", err)
	}
}

func TestLoadMissingDirectory(t *testing.T) {
	p := filepath.Join(t.TempDir(), "no", "config.yaml")
	c, src, err := load(p, os.Getuid())
	if err != nil || src != SourceDefaults || c.Mode != ModeLearning {
		t.Errorf("got %+v, %q, %v; want defaults", c, src, err)
	}
}

// Whoever can read a sink's url or token can read the alerts or stop them.
func TestLoadRefusesReadableSecrets(t *testing.T) {
	const sink = "sinks:\n  ntfy: {url: https://ntfy.sh/hunter2}\n"
	for _, perm := range []os.FileMode{0o644, 0o640, 0o604} {
		p := writeConfig(t, sink, perm)
		if _, _, err := load(p, os.Getuid()); !errors.Is(err, ErrInsecure) || !strings.Contains(err.Error(), "chmod 600") || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("perm %o: %v", perm, err)
		}
	}
	if _, _, err := load(writeConfig(t, sink, 0o600), os.Getuid()); err != nil {
		t.Error(err)
	}
	if _, _, err := load(writeConfig(t, "sinks: {redact_paths: false}\n", 0o644), os.Getuid()); err != nil {
		t.Errorf("no secret, no reason to refuse: %v", err)
	}
}
