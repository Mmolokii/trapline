package logfile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// contents reads the parts, newest first; a missing one is "-".
func contents(t *testing.T, f Files) []string {
	t.Helper()
	var out []string
	for i := range f.Keep + 2 { // one more, which must never exist
		b, err := os.ReadFile(f.Part(i))
		switch {
		case errors.Is(err, fs.ErrNotExist):
			out = append(out, "-")
		case err != nil:
			t.Fatal(err)
		default:
			out = append(out, string(b))
		}
	}
	return out
}

func TestNames(t *testing.T) {
	got := Files{Path: "/logs/a.log", Keep: 2}.Names()
	if want := []string{"a.log", "a.log.1", "a.log.2"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestShift(t *testing.T) {
	for name, tt := range map[string]struct{ before, after []string }{
		"first":                    {[]string{"new", "-", "-", "-"}, []string{"-", "new", "-", "-"}},
		"the last one falls off":   {[]string{"new", "1", "2", "-"}, []string{"-", "new", "1", "-"}},
		"only as far as a gap":     {[]string{"new", "-", "2", "-"}, []string{"-", "new", "2", "-"}},
		"interrupted before a new": {[]string{"-", "1", "2", "-"}, []string{"-", "1", "2", "-"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := Files{Path: filepath.Join(t.TempDir(), "a.log"), Keep: 2}
			for i, text := range tt.before {
				if text != "-" {
					write(t, f.Part(i), text)
				}
			}
			if err := f.Shift(); err != nil {
				t.Fatal(err)
			}
			if got := contents(t, f); !slices.Equal(got, tt.after) {
				t.Errorf("got %q, want %q", got, tt.after)
			}
		})
	}
}
