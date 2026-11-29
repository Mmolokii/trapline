package event

import "testing"

func TestCanonicalPath(t *testing.T) {
	tests := []struct{ in, want string }{
		{"/Users/alice/.ssh/id_ed25519_old", "/Users/alice/.ssh/id_ed25519_old"},
		{"/Users/alice//Library/./x/", "/Users/alice/Library/x"},
		{"/Users/alice/a/../b", "/Users/alice/b"},
		{"/tmp", "/private/tmp"},
		{"/tmp/x", "/private/tmp/x"},
		{"/var/folders/ab/x", "/private/var/folders/ab/x"},
		{"/etc/hosts", "/private/etc/hosts"},
		{"/private/tmp/x", "/private/tmp/x"},
		{"/tmpfiles/x", "/tmpfiles/x"},  // a prefix, not the alias
		{"/variable", "/variable"},      // same
		{"/../tmp/x", "/private/tmp/x"}, // cleaned before the alias check
		{"/", "/"},
		{"", ""},
		{"relative/path", ""},
		{"./x", ""},
	}
	for _, tt := range tests {
		if got := CanonicalPath(tt.in); got != tt.want {
			t.Errorf("CanonicalPath(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestCanonicalPathIsIdempotent(t *testing.T) {
	for _, p := range []string{"/tmp/a/../b", "/Users/x//y/", "/var", "/", "/private/etc/../tmp"} {
		once := CanonicalPath(p)
		if twice := CanonicalPath(once); twice != once {
			t.Errorf("CanonicalPath not idempotent for %q: %q then %q", p, once, twice)
		}
		if !IsCanonical(once) {
			t.Errorf("IsCanonical(%q) = false for a canonical path", once)
		}
	}
}

func TestIsCanonical(t *testing.T) {
	for p, want := range map[string]bool{
		"/private/tmp/x": true,
		"/Users/a/b":     true,
		"/tmp/x":         false,
		"/Users/a/":      false,
		"":               false,
		"rel":            false,
	} {
		if got := IsCanonical(p); got != want {
			t.Errorf("IsCanonical(%q) = %v, want %v", p, got, want)
		}
	}
}

func FuzzCanonicalPath(f *testing.F) {
	for _, s := range []string{"/tmp/x", "/Users/a/../b", "", "rel", "/private/var/../etc", "//", "/var/./"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		c := CanonicalPath(p)
		if c == "" {
			return
		}
		if c[0] != '/' {
			t.Fatalf("CanonicalPath(%q) = %q, not absolute", p, c)
		}
		if CanonicalPath(c) != c {
			t.Fatalf("CanonicalPath(%q) = %q, not idempotent", p, c)
		}
	})
}
