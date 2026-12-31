//go:build e2e && darwin

package main

import (
	"archive/zip"
	"bytes"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var steps = []string{"start", "browsers", "wallets", "keys", "env", "documents", "zip-start", "zip-done", "uploaded"}

var victim = []string{
	"Library/Application Support/Vivaldi/Default/Login Data",
	"Library/Application Support/BraveSoftware/Brave-Browser/Profile 1/Cookies",
	"Library/Application Support/Exodus/exodus.wallet/seed.seco",
	".electrum/wallets/default_wallet",
	".ssh/id_ed25519_work",
	".aws/credentials.bak",
	"Projects/shop/.env",
	"Documents/taxes.pdf",
	"Documents/old/letter.txt",
}

type scene struct {
	options
	got chan []byte // what was uploaded
}

func newScene(t *testing.T) scene {
	t.Helper()
	dir := t.TempDir()
	s := scene{options: options{home: filepath.Join(dir, "home"), staging: filepath.Join(dir, "out"), steps: filepath.Join(dir, "steps")}, got: make(chan []byte, 1)}
	if err := os.Mkdir(s.steps, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range append([]string{"Music/song.mp3"}, victim...) { // the song isn't loot
		p := filepath.Join(s.home, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("fake: "+f), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	l, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // closed by the cleanup
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	s.addr = l.Addr().String()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		b, _ := io.ReadAll(c)
		_ = c.Close()
		s.got <- b
	}()
	return s
}

// Nothing stops it here, so both must get all the way. Otherwise a run that
// ends early under Trapline would prove nothing.
func TestStealsEverything(t *testing.T) {
	for name, run := range map[string]func(*testing.T, scene) error{
		"program": func(t *testing.T, s scene) error { return steal(t.Context(), s.options) },
		"script":  func(t *testing.T, s scene) error { return script(t, s.options) },
	} {
		t.Run(name, func(t *testing.T) {
			s := newScene(t)
			if err := run(t, s); err != nil {
				t.Fatal(err)
			}
			b := <-s.got
			z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, f := range z.File {
				if _, rel, ok := strings.Cut(f.Name, "/"); ok && !f.FileInfo().IsDir() {
					got = append(got, rel)
				}
			}
			want := slices.Clone(victim)
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("uploaded %q\nwant %q", got, want)
			}
			for _, st := range steps {
				if _, err := os.Stat(filepath.Join(s.steps, st)); err != nil {
					t.Errorf("step not recorded: %v", err)
				}
			}
		})
	}
}

func script(t *testing.T, o options) error {
	t.Helper()
	_, port, err := net.SplitHostPort(o.addr)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "/bin/bash", "../stealer.sh", o.home, o.staging, o.steps, port)
	cmd.Env = []string{"PATH=/usr/bin:/bin"} // not GITHUB_ACTIONS
	out, err := cmd.CombinedOutput()
	if len(out) > 0 {
		t.Logf("%s", out)
	}
	return err
}

func TestOnlyForTests(t *testing.T) {
	home := func(dir string) func(*options) { return func(o *options) { o.home = dir } }
	for name, tc := range map[string]struct {
		change func(*options)
		script bool // the script has this check too
	}{
		"a real home":            {home("/Users/Shared"), true},
		"the temporary folder":   {home("/private/tmp"), true},
		"climbs out of it":       {home("/private/tmp/../../Users/Shared"), true},
		"another machine":        {func(o *options) { o.addr = "192.0.2.1:80" }, false},
		"a name, not an address": {func(o *options) { o.addr = "localhost:80" }, false},
	} {
		t.Run(name, func(t *testing.T) {
			s := newScene(t)
			tc.change(&s.options)
			if err := steal(t.Context(), s.options); err == nil {
				t.Error("the program ran")
			}
			if tc.script {
				if err := script(t, s.options); err == nil {
					t.Error("the script ran")
				}
			}
			if _, err := os.Stat(s.staging); err == nil {
				t.Error("it collected something")
			}
		})
	}
	// A link in the temporary folder doesn't make a real home temporary.
	s := newScene(t)
	link := filepath.Join(filepath.Dir(s.home), "link")
	if err := os.Symlink("/Users/Shared", link); err != nil {
		t.Fatal(err)
	}
	s.home = link
	if err := steal(t.Context(), s.options); err == nil {
		t.Error("the program followed a link to a real home")
	}
	if err := script(t, s.options); err == nil {
		t.Error("the script followed a link to a real home")
	}
}
