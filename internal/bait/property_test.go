package bait

import (
	"bytes"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"path"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// testNow is a fixed "now" for deterministic tests.
var testNow = time.Date(2026, 11, 30, 9, 41, 7, 123456789, time.UTC)

// forbidden are byte strings no bait may contain: the project name in ASCII
// (any case is handled by lowering) and in UTF-16LE, the encoding SQLite and
// some binary formats use.
func forbidden() [][]byte {
	out := [][]byte{[]byte("trapline")}
	var le []byte
	for _, u := range utf16.Encode([]rune("trapline")) {
		le = append(le, byte(u), byte(u>>8))
	}
	return append(out, le)
}

// checkInstall reports every way one generated install breaks the contract.
func checkInstall(files []File, now time.Time) []string {
	var probs []string
	if len(files) == 0 {
		return []string{"no files"}
	}
	seenPath := map[string]bool{}
	seenTime := map[time.Time]string{}
	for _, f := range files {
		p := f.Path
		switch {
		case p == "" || path.IsAbs(p) || path.Clean(p) != p || p == "." || p == ".." || strings.HasPrefix(p, "../"):
			probs = append(probs, fmt.Sprintf("%q: path must be relative, clean and inside the root", p))
		case strings.Contains(p, "\\"):
			probs = append(probs, fmt.Sprintf("%q: path must be slash-separated", p))
		}
		if seenPath[p] {
			probs = append(probs, fmt.Sprintf("%q: generated twice", p))
		}
		seenPath[p] = true
		if f.Mode&^fs.ModePerm != 0 {
			probs = append(probs, fmt.Sprintf("%q: mode %v has non-permission bits", p, f.Mode))
		}
		if f.Mode&0o111 != 0 {
			probs = append(probs, fmt.Sprintf("%q: mode %v is executable", p, f.Mode))
		}
		if f.Mode&0o022 != 0 {
			probs = append(probs, fmt.Sprintf("%q: mode %v is group- or world-writable", p, f.Mode))
		}
		if f.Mode&0o400 == 0 {
			probs = append(probs, fmt.Sprintf("%q: mode %v isn't readable by its owner", p, f.Mode))
		}
		if len(f.Content) == 0 {
			probs = append(probs, fmt.Sprintf("%q: empty content", p))
		}
		low := bytes.ToLower(f.Content)
		for _, bad := range forbidden() {
			if bytes.Contains(low, bad) || bytes.Contains(f.Content, bad) {
				probs = append(probs, fmt.Sprintf("%q: content contains the project name", p))
				break
			}
		}
		if strings.Contains(strings.ToLower(p), "trapline") {
			probs = append(probs, fmt.Sprintf("%q: path contains the project name", p))
		}
		age := now.Sub(f.ModTime)
		switch {
		case age < MinAge:
			probs = append(probs, fmt.Sprintf("%q: mtime %v is less than %v old", p, f.ModTime, MinAge))
		case age > MaxAge:
			probs = append(probs, fmt.Sprintf("%q: mtime %v is more than %v old", p, f.ModTime, MaxAge))
		}
		if f.ModTime.Nanosecond() == 0 {
			probs = append(probs, fmt.Sprintf("%q: mtime %v has no sub-second part", p, f.ModTime))
		}
		if other, dup := seenTime[f.ModTime]; dup {
			probs = append(probs, fmt.Sprintf("%q: same mtime as %q", p, other))
		}
		seenTime[f.ModTime] = p
	}
	return probs
}

// checkTwoInstalls reports content or timestamps shared between two installs.
func checkTwoInstalls(a, b []File) []string {
	var probs []string
	byPath := map[string]File{}
	for _, f := range a {
		byPath[f.Path] = f
	}
	for _, f := range b {
		g, ok := byPath[f.Path]
		if !ok {
			continue
		}
		if bytes.Equal(f.Content, g.Content) {
			probs = append(probs, fmt.Sprintf("%q: identical content in two installs", f.Path))
		}
		if f.ModTime.Equal(g.ModTime) {
			probs = append(probs, fmt.Sprintf("%q: identical mtime in two installs", f.Path))
		}
	}
	return probs
}

// checkGenerator runs gen as two independent production installs and reports
// every contract violation.
func checkGenerator(gen Generator) []string {
	a, err := gen(NewRand(), testNow)
	if err != nil {
		return []string{"generate: " + err.Error()}
	}
	b, err := gen(NewRand(), testNow)
	if err != nil {
		return []string{"generate: " + err.Error()}
	}
	probs := checkInstall(a, testNow)
	probs = append(probs, checkInstall(b, testNow)...)
	return append(probs, checkTwoInstalls(a, b)...)
}

// TestEveryGeneratorMeetsTheContract is the property test for #14: every
// generator in the catalog, run as many pairs of installs.
func TestEveryGeneratorMeetsTheContract(t *testing.T) {
	const pairs = 50
	n := 0
	for _, c := range Catalog() {
		for _, d := range c.Decoys {
			if d.Generate == nil {
				continue
			}
			n++
			t.Run(d.Name, func(t *testing.T) {
				// In parts that run at the same time: RSA keys are slow to make.
				for part := range 5 {
					t.Run(fmt.Sprint(part), func(t *testing.T) {
						t.Parallel()
						for range pairs / 5 {
							if probs := checkGenerator(d.Generate); len(probs) > 0 {
								t.Fatalf("contract broken:\n  %s", strings.Join(probs, "\n  "))
							}
						}
					})
				}
			})
		}
	}
	t.Logf("%d generators checked (decoys without one are added by #15, #16, #17)", n)
}

// A generator that meets the contract, used to show the checker accepts good
// output and to build the broken variants below.
func goodGenerator(r *rand.Rand, now time.Time) ([]File, error) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(r.Uint32())
	}
	return []File{
		{Path: "wallet/key.bin", Content: key, Mode: 0o600, ModTime: Backdate(r, now, MinAge, MaxAge)},
		{Path: "wallet/info.json", Content: fmt.Appendf(nil, `{"id":%d}`, r.Uint64()), Mode: 0o644, ModTime: Backdate(r, now, MinAge, MaxAge)},
	}, nil
}

func TestCheckerAcceptsAGoodGenerator(t *testing.T) {
	for range 100 {
		if probs := checkGenerator(goodGenerator); len(probs) > 0 {
			t.Fatalf("good generator rejected: %v", probs)
		}
	}
}

// TestCheckerCatchesEachViolation proves each check fires, so a passing
// property test means something.
func TestCheckerCatchesEachViolation(t *testing.T) {
	mutate := func(f func([]File) []File) Generator {
		return func(r *rand.Rand, now time.Time) ([]File, error) {
			files, _ := goodGenerator(r, now)
			return f(files), nil
		}
	}
	fixed := testNow.Add(-30 * 24 * time.Hour).Add(123 * time.Millisecond)
	cases := map[string]struct {
		gen  Generator
		want string
	}{
		"no files":            {mutate(func([]File) []File { return nil }), "no files"},
		"absolute path":       {mutate(func(f []File) []File { f[0].Path = "/etc/x"; return f }), "relative"},
		"escaping path":       {mutate(func(f []File) []File { f[0].Path = "../x"; return f }), "relative"},
		"unclean path":        {mutate(func(f []File) []File { f[0].Path = "a//b"; return f }), "relative"},
		"backslash path":      {mutate(func(f []File) []File { f[0].Path = `a\b`; return f }), "slash"},
		"duplicate path":      {mutate(func(f []File) []File { f[1].Path = f[0].Path; return f }), "twice"},
		"setuid":              {mutate(func(f []File) []File { f[0].Mode = 0o600 | fs.ModeSetuid; return f }), "non-permission"},
		"executable":          {mutate(func(f []File) []File { f[0].Mode = 0o700; return f }), "executable"},
		"world-writable":      {mutate(func(f []File) []File { f[0].Mode = 0o646; return f }), "writable"},
		"owner can't read":    {mutate(func(f []File) []File { f[0].Mode = 0o200; return f }), "readable"},
		"empty":               {mutate(func(f []File) []File { f[0].Content = nil; return f }), "empty"},
		"name in content":     {mutate(func(f []File) []File { f[0].Content = []byte("x TrApLiNe y"); return f }), "project name"},
		"name in UTF-16":      {mutate(func(f []File) []File { f[0].Content = []byte("t\x00r\x00a\x00p\x00l\x00i\x00n\x00e\x00"); return f }), "project name"},
		"name in path":        {mutate(func(f []File) []File { f[0].Path = "Trapline/key"; return f }), "project name"},
		"dated now":           {mutate(func(f []File) []File { f[0].ModTime = testNow; return f }), "less than"},
		"too old":             {mutate(func(f []File) []File { f[0].ModTime = testNow.AddDate(-5, 0, 0).Add(time.Millisecond); return f }), "more than"},
		"whole-second mtime":  {mutate(func(f []File) []File { f[0].ModTime = f[0].ModTime.Truncate(time.Second); return f }), "sub-second"},
		"shared mtime":        {mutate(func(f []File) []File { f[1].ModTime = f[0].ModTime; return f }), "same mtime"},
		"fixed mtime":         {mutate(func(f []File) []File { f[0].ModTime = fixed; return f }), "identical mtime"},
		"constant content":    {mutate(func(f []File) []File { f[1].Content = []byte(`{"id":1}`); return f }), "identical content"},
		"generator error":     {func(*rand.Rand, time.Time) ([]File, error) { return nil, fs.ErrInvalid }, "generate"},
		"error on second run": {failSecond(), "generate"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			probs := checkGenerator(tc.gen)
			if !strings.Contains(strings.Join(probs, "\n"), tc.want) {
				t.Errorf("checker missed it: got %v, want a problem mentioning %q", probs, tc.want)
			}
		})
	}
}

func failSecond() Generator {
	calls := 0
	return func(r *rand.Rand, now time.Time) ([]File, error) {
		calls++
		if calls == 2 {
			return nil, fs.ErrInvalid
		}
		return goodGenerator(r, now)
	}
}
