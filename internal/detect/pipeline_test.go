package detect

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/source/eslogger"
)

// fixtureLine returns the first recorded eslogger line of the given type
// from the macOS 27.2.1 fixtures (recorded on a real Mac, scrubbed).
func fixtureLine(t *testing.T, typ string) []byte {
	t.Helper()
	f, err := os.Open("../../testdata/eslogger/27.2.1/events.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var e struct {
			Event map[string]json.RawMessage `json:"event"`
		}
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			if _, ok := e.Event[typ]; ok {
				return append([]byte(nil), sc.Bytes()...)
			}
		}
	}
	t.Fatalf("no %s event in the fixture", typ)
	return nil
}

// withOpenPath rewrites a recorded open line to open p, escaping slashes as
// eslogger does.
func withOpenPath(t *testing.T, line []byte, p string) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(line, &m); err != nil {
		t.Fatal(err)
	}
	m["event"].(map[string]any)["open"].(map[string]any)["file"].(map[string]any)["path"] = p
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		t.Fatal(err)
	}
	return bytes.ReplaceAll(bytes.TrimRight(buf.Bytes(), "\n"), []byte("/"), []byte(`\/`))
}

// TestCopyOfABaitStaysVisibleThroughThePrefilter is BUILD_PROMPT §0.6 end to
// end: a recorded clone whose source is a bait makes its destination a
// derivative; the prefilter, which drops lines by name, keeps an open of the
// copy only once the matcher's Added paths are added as needles.
func TestCopyOfABaitStaysVisibleThroughThePrefilter(t *testing.T) {
	clone, err := eslogger.Decode(fixtureLine(t, "clone"))
	if err != nil {
		t.Fatal(err)
	}
	if clone.Op != event.OpClone || clone.DestPath == "" {
		t.Fatalf("fixture clone: %+v", clone)
	}
	m := New([]Bait{{Path: clone.File.Path, Dev: clone.File.Dev, Inode: clone.File.Inode, Decoy: "exodus"}})
	pf := eslogger.NewPrefilter(true, m.Needles()...)

	openCopy := withOpenPath(t, fixtureLine(t, "open"), clone.DestPath)
	if pf.Keep(openCopy) {
		t.Skip("the fixture's clone destination shares the source's name; the prefilter keeps it anyway")
	}
	hits := m.Match(clone)
	if len(hits) != 1 || hits[0].Kind != KindCopy || len(hits[0].Added) != 1 {
		t.Fatalf("clone: %+v", hits)
	}
	pf.Add(hits[0].Added...)
	if !pf.Keep(openCopy) {
		t.Fatal("open of the copy was dropped after its path became a needle")
	}
	e, err := eslogger.Decode(openCopy)
	if err != nil {
		t.Fatal(err)
	}
	got := m.Match(e)
	if len(got) != 1 || got[0].Bait.Origin != clone.File.Path {
		t.Fatalf("open of the copy: %+v", got)
	}
}
