package eslogger

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"testing"
)

func TestJSONEscape(t *testing.T) {
	tests := map[string]string{
		"seed.seco":   "seed.seco",
		"Login Data":  "Login Data",
		`a"b`:         `a\"b`,
		`a\b`:         `a\\b`,
		"a/b":         `a\/b`,
		"tab\there":   `tab\there`,
		"nl\nx":       `nl\nx`,
		"cr\rx":       `cr\rx`,
		"ff\fx":       `ff\fx`,
		"bs\bx":       `bs\bx`,
		"bell\x07":    `bell\u0007`,
		"esc\x1f":     `esc\u001f`,
		"café":        "café",
		"漢字.wallet":   "漢字.wallet",
		"bad\xffutf8": "bad\xffutf8",
		".env":        ".env",
	}
	for in, want := range tests {
		if got := string(jsonEscape(in)); got != want {
			t.Errorf("jsonEscape(%q) = %q, want %q", in, got, want)
		}
	}
}

// jsonEscape must agree with encoding/json for everything both escape the
// same way (Go doesn't escape '/', and escapes U+2028/U+2029 and HTML
// characters, which eslogger doesn't).
func TestJSONEscapeAgreesWithEncodingJSON(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for i := 0; i < 5000; i++ {
		name := randomName(r)
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(name); err != nil {
			t.Fatal(err)
		}
		goForm := strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(buf.String(), `"`), "\n"), `"`)
		ours := strings.ReplaceAll(string(jsonEscape(name)), `\/`, "/")
		if goForm != ours {
			t.Fatalf("name %q: encoding/json %q, jsonEscape %q", name, goForm, ours)
		}
	}
}

func TestFoldASCII(t *testing.T) {
	src := []byte("Seed.SECO café ÉÉ")
	if got := string(foldASCII(nil, src)); got != "seed.seco café ÉÉ" {
		t.Errorf("foldASCII = %q", got)
	}
	in := []byte("ABC")
	if got := foldASCII(in, in); string(got) != "abc" || &got[0] != &in[0] {
		t.Errorf("in-place fold = %q (aliased %v)", got, &got[0] == &in[0])
	}
	small := make([]byte, 0, 1)
	if got := foldASCII(small, []byte("XYZ")); string(got) != "xyz" {
		t.Errorf("growing fold = %q", got)
	}
}

func TestSetAddLen(t *testing.T) {
	f := NewPrefilter(false, "/Users/user/Library/Exodus/seed.seco", "/Users/user/.aws/credentials.bak", "", "/", ".")
	if f.Len() != 2 {
		t.Fatalf("Len() = %d, want 2", f.Len())
	}
	f.Add("/private/tmp/elsewhere/seed.seco") // same base name: no new needle
	if f.Len() != 2 {
		t.Errorf("duplicate base name added: Len() = %d", f.Len())
	}
	f.Add("/private/tmp/stolen.zip")
	if f.Len() != 3 {
		t.Errorf("Len() after Add = %d", f.Len())
	}
	f.Set([]string{"/x/only.one"})
	if f.Len() != 1 {
		t.Errorf("Len() after Set = %d", f.Len())
	}
	f.Set(nil)
	if f.Len() != 0 || f.Keep([]byte(`{"event_type":10,"event":{"open":{"file":{"path":"\/x\/only.one"}}}}`)) {
		t.Error("an empty set must keep no file lines")
	}
}

func TestProcessOpsAlwaysKept(t *testing.T) {
	for _, fold := range []bool{false, true} {
		f := NewPrefilter(fold)
		for _, op := range []string{"signal", "proc_suspend_resume"} {
			m := firstLine(t, op)
			if !f.Keep(encode(t, m)) {
				t.Errorf("fold=%v: %s line dropped with an empty needle set", fold, op)
			}
		}
		if f.Keep(encode(t, firstLine(t, "open"))) {
			t.Errorf("fold=%v: open line kept with an empty needle set", fold)
		}
	}
}

func TestFoldingCatchesCaseVariants(t *testing.T) {
	line := []byte(`{"event_type":10,"event":{"open":{"file":{"path":"\/Users\/user\/SEED.SECO"}}}}`)
	if NewPrefilter(false, "seed.seco").Keep(line) {
		t.Error("exact matching kept a case variant (the needle is lower-case)")
	}
	if !NewPrefilter(true, "seed.seco").Keep(line) {
		t.Error("folded matching dropped a case variant")
	}
	if !NewPrefilter(true, "SeEd.SeCo").Keep(line) {
		t.Error("folded matching depends on the needle's case")
	}
}

// eventLine builds an eslogger-shaped line for an open of p, from a recorded
// open event, in eslogger's form (slashes escaped) or plain JSON.
func eventLine(t *testing.T, base map[string]any, p string, escapeSlashes bool) []byte {
	t.Helper()
	base["event"].(map[string]any)["open"].(map[string]any)["file"].(map[string]any)["path"] = p
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(base); err != nil {
		t.Fatal(err)
	}
	line := bytes.TrimRight(buf.Bytes(), "\n")
	if escapeSlashes {
		line = bytes.ReplaceAll(line, []byte("/"), []byte(`\/`))
	}
	return line
}

// randomName returns a file name drawn from an alphabet that includes the
// characters JSON escapes, mixed case and multi-byte UTF-8.
func randomName(r *rand.Rand) string {
	alphabet := []string{
		"a", "b", "z", "A", "Q", "Z", "0", "9", ".", "-", "_", " ",
		`"`, `\`, "\t", "\n", "\x01", "\x1f", "é", "漢", "😀",
	}
	n := 1 + r.IntN(24)
	var sb strings.Builder
	for i := 0; i < n; i++ {
		sb.WriteString(alphabet[r.IntN(len(alphabet))])
	}
	s := sb.String()
	if s == "." || s == ".." {
		return s + "x"
	}
	return s
}

// The property the prefilter exists to keep: a line that decodes to an event
// on a watched name is never dropped, whatever the name contains.
func TestPropertyNeverDropsAWatchedName(t *testing.T) {
	base := firstLine(t, "open")
	for seed := uint64(1); seed <= 4; seed++ {
		r := rand.New(rand.NewPCG(seed, 0x7a11))
		t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) {
			for i := 0; i < 2000; i++ {
				names := make([]string, 1+r.IntN(20))
				for j := range names {
					names[j] = "/Users/user/Library/" + randomName(r)
				}
				target := names[r.IntN(len(names))]
				for _, fold := range []bool{false, true} {
					f := NewPrefilter(fold, names...)
					for _, esc := range []bool{true, false} {
						line := eventLine(t, base, target, esc)
						e, err := Decode(line)
						if err != nil {
							t.Fatalf("built line for %q doesn't decode: %v", target, err)
						}
						if path.Base(e.File.Path) != path.Base(target) {
							t.Fatalf("decoded path %q, built %q", e.File.Path, target)
						}
						if !f.Keep(line) {
							t.Fatalf("seed %d: dropped an event on watched name %q (fold=%v, escaped slashes=%v)",
								seed, path.Base(target), fold, esc)
						}
					}
				}
			}
		})
	}
}

// The same property over real recordings: watch the base names of a random
// subset of recorded paths; every line with an event on one of them is kept.
func TestPropertyFixturesKeepEveryWatchedEvent(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 7))
	for _, fx := range loadFixtures(t) {
		var all []string
		for _, line := range fx.lines {
			e, err := Decode(line)
			if err != nil {
				t.Fatal(err)
			}
			all = append(all, e.Paths()...)
		}
		for round := 0; round < 50; round++ {
			var watched []string
			for _, p := range all {
				// "/" (recorded opens of the root directory) can't be a bait;
				// the prefilter refuses it as a needle by design.
				if b := path.Base(p); b == "/" || b == "." {
					continue
				}
				if r.IntN(4) == 0 {
					watched = append(watched, p)
				}
			}
			names := map[string]bool{}
			for _, p := range watched {
				names[path.Base(p)] = true
			}
			f := NewPrefilter(false, watched...)
			for i, line := range fx.lines {
				e, _ := Decode(line)
				for _, p := range e.Paths() {
					if names[path.Base(p)] && !f.Keep(line) {
						t.Fatalf("%s line %d: event on watched %q dropped", fx.version, i+1, p)
					}
				}
			}
		}
	}
}

func TestDerivativeAddedWhileRunningIsKept(t *testing.T) {
	base := firstLine(t, "open")
	f := NewPrefilter(false, "/Users/user/Library/Exodus/seed.seco")
	stolen := eventLine(t, base, "/private/tmp/x/stolen-copy.bin", true)
	if f.Keep(stolen) {
		t.Fatal("unrelated name kept before it was tracked")
	}
	f.Add("/private/tmp/x/stolen-copy.bin") // e.g. the destination of a clone of the bait
	if !f.Keep(stolen) {
		t.Fatal("tracked derivative dropped")
	}
}

func TestKeepIsSafeDuringUpdates(t *testing.T) {
	base := firstLine(t, "open")
	line := eventLine(t, base, "/Users/user/keep.me", true)
	f := NewPrefilter(true, "/Users/user/keep.me")
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					if !f.Keep(line) {
						t.Error("watched name dropped during concurrent updates")
						return
					}
				}
			}
		}()
	}
	for i := 0; i < 500; i++ {
		f.Add(fmt.Sprintf("/x/extra-%d", i))
		f.Set([]string{"/Users/user/keep.me", fmt.Sprintf("/y/other-%d", i)})
	}
	close(stop)
	wg.Wait()
}

func TestKeepsLinesItCannotClassify(t *testing.T) {
	f := NewPrefilter(false, "/Users/user/seed.seco")
	for _, line := range []string{
		`{"event":{"open":{"file":{"path":"\/x\/other"}}}}`, // no event_type
		`{"event_type":"open"}`,                             // not a number
		``,
	} {
		if !f.Keep([]byte(line)) {
			t.Errorf("dropped unclassifiable line %q", line)
		}
	}
}

func TestOnlyNameFieldsMatch(t *testing.T) {
	f := NewPrefilter(false, "/Users/user/seed.seco")
	keep := map[string]bool{
		`{"event_type":10,"event":{"open":{"file":{"path":"\/Users\/user\/seed.seco"}}}}`:                              true,
		`{"event_type":25,"event":{"rename":{"destination":{"new_path":{"filename":"seed.seco"}}}}}`:                   true,
		`{"event_type":19,"event":{"link":{"target_filename":"seed.seco"}}}`:                                           true,
		`{"event_type":61,"event":{"clone":{"target_name":"seed.seco"}}}`:                                              true,
		`{"event_type":10,"event":{"open":{"file":{"path":"\/Users\/user\/seed.seco.bak"}}}}`:                          false, // a longer name
		`{"event_type":10,"event":{"open":{"file":{"path":"\/Users\/user\/my-seed.seco"}}}}`:                           false,
		`{"event_type":10,"signing_id":"seed.seco","event":{"open":{"file":{"path":"\/x\/y"}}}}`:                       false, // not a name field
		`{"event_type":10,"event":{"open":{"file":{"path":"\/Users\/user\/seed.seco\/"}}}}`:                            false, // trailing slash: no name
		`{"event_type":10,"event":{"open":{"file":{"path":"\/a\/\"quoted\"","x":"y"},"z":{"path":"\/b\/seed.seco"}}}}`: true,  // escaped quotes don't end the value
		`{"event_type":10,"event":{"open":{"file":{"path":"\/a\/unterminated`:                                          false,
	}
	for line, want := range keep {
		if got := f.Keep([]byte(line)); got != want {
			t.Errorf("Keep(%s) = %v, want %v", line, got, want)
		}
	}
}

func TestFoldKeepsOverlongNames(t *testing.T) {
	f := NewPrefilter(true, "/x/seed.seco")
	long := strings.Repeat("a", foldScratch+1)
	line := `{"event_type":10,"event":{"open":{"file":{"path":"\/x\/` + long + `"}}}}`
	if !f.Keep([]byte(line)) {
		t.Error("a name longer than the fold scratch must be kept (errs towards decoding)")
	}
}

func TestEventType(t *testing.T) {
	for line, want := range map[string]int{
		`{"event_type":10}`: 10, `{"x":1,"event_type":93,"y":2}`: 93, `{"event_type":31}`: 31,
	} {
		if got, ok := eventType([]byte(line)); !ok || got != want {
			t.Errorf("eventType(%s) = %d, %v", line, got, ok)
		}
	}
	for _, line := range []string{`{}`, `{"event_type":}`, `{"event_type":"x"}`} {
		if _, ok := eventType([]byte(line)); ok {
			t.Errorf("eventType(%s) ok, want not ok", line)
		}
	}
}

// TestPropertyOnRecordedTraffic checks the never-drop property against
// system-wide traffic (TRAPLINE_TRAFFIC, as for the benchmarks): watch the
// names of a random sample of recorded paths; no line with an event on one
// of them may be dropped, and lines with no such event are counted.
func TestPropertyOnRecordedTraffic(t *testing.T) {
	p := os.Getenv("TRAPLINE_TRAFFIC")
	if p == "" {
		t.Skip("set TRAPLINE_TRAFFIC to a recorded traffic file")
	}
	f, err := os.Open(p)
	must(t, err)
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(p, ".gz") {
		gz, err := gzip.NewReader(f)
		must(t, err)
		r = gz
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 1<<23)
	var lines [][]byte
	var all []string
	for sc.Scan() {
		line := append([]byte(nil), sc.Bytes()...)
		lines = append(lines, line)
		if e, err := Decode(line); err == nil {
			all = append(all, e.Paths()...)
		}
	}
	must(t, sc.Err())

	// Sample uniformly from distinct names, so rare names (like a bait's)
	// are as likely as the hugely common ones.
	byName := map[string]string{}
	for _, q := range all {
		if b := path.Base(q); b != "/" && b != "." {
			byName[b] = q
		}
	}
	distinct := make([]string, 0, len(byName))
	for b := range byName {
		distinct = append(distinct, b)
	}
	sort.Strings(distinct)
	rnd := rand.New(rand.NewPCG(11, 13))
	for _, fold := range []bool{false, true} {
		watched := map[string]bool{}
		var paths []string
		for _, i := range rnd.Perm(len(distinct))[:min(200, len(distinct))] {
			watched[distinct[i]] = true
			paths = append(paths, byName[distinct[i]])
		}
		pf := NewPrefilter(fold, paths...)
		var kept, mustKeep int
		for i, line := range lines {
			k := pf.Keep(line)
			if k {
				kept++
			}
			e, err := Decode(line)
			if err != nil {
				continue
			}
			for _, q := range e.Paths() {
				if watched[path.Base(q)] {
					mustKeep++
					if !k {
						t.Fatalf("fold=%v line %d: event on watched %q dropped", fold, i+1, q)
					}
					break
				}
			}
		}
		t.Logf("fold=%v: %d lines, %d watched names, %d lines with a watched event, %d kept", fold, len(lines), len(paths), mustKeep, kept)
	}
}
