package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestDefault(t *testing.T) {
	c := Default()
	if err := c.Validate(); err != nil {
		t.Fatalf("defaults don't validate: %v", err)
	}
	want := Config{
		Version:      1,
		Mode:         ModeLearning,
		LearningDays: 7,
		FreezeScope:  FreezeUntrustedAncestors,
		Baits:        Baits{Categories: []Category{CategoryWallet, CategoryBrowser, CategoryFirefox, CategoryMessenger, CategoryAWS, CategoryGCP, CategoryAzure, CategorySSH, CategoryEnv, CategoryDocuments}},
		Sinks:        Sinks{RedactPaths: true},
	}
	if !reflect.DeepEqual(c, want) {
		t.Errorf("Default() = %+v, want %+v", c, want)
	}
	// Each call returns its own slice, so callers can't change the defaults.
	c.Baits.Categories[0] = "changed"
	if Default().Baits.Categories[0] != CategoryWallet {
		t.Error("Default() shares its categories slice")
	}
}

func TestParseEmptyAndCommentsOnlyGiveDefaults(t *testing.T) {
	for _, in := range []string{"", "\n", "# nothing set\n", "---\n"} {
		c, err := Parse([]byte(in))
		if err != nil {
			t.Errorf("Parse(%q): %v", in, err)
			continue
		}
		if !reflect.DeepEqual(c, Default()) {
			t.Errorf("Parse(%q) = %+v, want defaults", in, c)
		}
	}
}

func TestParseFullFile(t *testing.T) {
	in := `
version: 1
mode: enforcing
learning_days: 14
freeze_scope: process
baits:
  categories: [ssh, aws]
`
	c, err := Parse([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		Version: 1, Mode: ModeEnforcing, LearningDays: 14, FreezeScope: FreezeProcess,
		Baits: Baits{Categories: []Category{CategorySSH, CategoryAWS}},
		Sinks: Sinks{RedactPaths: true},
	}
	if !reflect.DeepEqual(c, want) {
		t.Errorf("got %+v, want %+v", c, want)
	}
}

func TestParsePartialKeepsOtherDefaults(t *testing.T) {
	c, err := Parse([]byte("mode: enforcing\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := Default()
	want.Mode = ModeEnforcing
	if !reflect.DeepEqual(c, want) {
		t.Errorf("got %+v, want %+v", c, want)
	}
}

func TestParseRejects(t *testing.T) {
	cases := []struct {
		name, in, wantErr string
	}{
		{"unknown top-level key", "mood: learning\n", "mood"},
		{"unknown nested key", "baits:\n  categorys: [ssh]\n", "categorys"},
		{"duplicate key", "mode: learning\nmode: enforcing\n", "mode"},
		{"two documents", "mode: learning\n---\nmode: enforcing\n", "document"},
		{"wrong type", "learning_days: soon\n", "line 1"},
		{"not a mapping", "- mode\n", "config"},
		{"syntax error", "mode: [learning\n", "config"},
		{"unknown version", "version: 2\n", "version"},
		{"version zero", "version: 0\n", "version"},
		{"unknown mode", "mode: paranoid\n", "mode"},
		{"norway: unquoted no is not a mode", "mode: no\n", "mode"},
		{"empty mode", "mode: \"\"\n", "mode"},
		{"learning days zero", "learning_days: 0\n", "learning_days"},
		{"learning days too many", "learning_days: 91\n", "learning_days"},
		{"unknown freeze scope", "freeze_scope: everything\n", "freeze_scope"},
		{"unknown category", "baits:\n  categories: [ssh, telegram]\n", "telegram"},
		{"duplicate category", "baits:\n  categories: [ssh, ssh]\n", "ssh"},
		{"empty categories", "baits:\n  categories: []\n", "categories"},
		{"null categories", "baits:\n  categories:\n", "categories"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.in))
			if err == nil {
				t.Fatalf("Parse(%q) accepted", tc.in)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error %q doesn't mention %q", err, tc.wantErr)
			}
		})
	}
}

func TestParseRejectsOversizedInput(t *testing.T) {
	big := []byte("# " + strings.Repeat("x", MaxSize) + "\n")
	if _, err := Parse(big); !errors.Is(err, ErrTooLarge) {
		t.Errorf("err = %v, want ErrTooLarge", err)
	}
}

func TestValidationErrorNamesTheKey(t *testing.T) {
	c := Default()
	c.LearningDays = -1
	var ve *ValidationError
	if err := c.Validate(); !errors.As(err, &ve) || ve.Key != "learning_days" {
		t.Fatalf("err = %v, want ValidationError for learning_days", err)
	}
}

// writeConfig writes content to a fresh file with mode perm.
func writeConfig(t *testing.T, content string, perm os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(content), perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, perm); err != nil { // WriteFile's perm is masked by umask
		t.Fatal(err)
	}
	return p
}

func TestLoadMissingFileGivesDefaults(t *testing.T) {
	c, src, err := load(filepath.Join(t.TempDir(), "absent.yaml"), os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	if src != SourceDefaults || !reflect.DeepEqual(c, Default()) {
		t.Errorf("got %+v from %q, want defaults", c, src)
	}
}

func TestLoadReadsFile(t *testing.T) {
	p := writeConfig(t, "mode: enforcing\n", 0o644)
	c, src, err := load(p, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	if src != SourceFile || c.Mode != ModeEnforcing {
		t.Errorf("got mode %q from %q", c.Mode, src)
	}
}

func TestLoadErrorNamesThePath(t *testing.T) {
	p := writeConfig(t, "mood: x\n", 0o644)
	if _, _, err := load(p, os.Getuid()); err == nil || !strings.Contains(err.Error(), p) {
		t.Errorf("err = %v, want it to name %s", err, p)
	}
}
