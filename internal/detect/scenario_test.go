package detect

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/policy"
	"github.com/Mmolokii/trapline/internal/source/eslogger"
)

// The edge-case matrix (#24): real baits planted by `trapline baits plant`
// on a real Mac, touched one way per case, recorded with eslogger by
// scripts/record-scenarios.sh and scrubbed. Each recording is replayed
// through the whole detection path: prefilter, decode, matcher (with
// derivatives fed back into the prefilter), own-process filter, default
// allowlist, dedupe.

type scenario struct {
	MacOS   string `json:"macos"`
	CDHash  string `json:"trapline_cdhash"`
	Baits   []Bait `json:"baits"`
	Windows []struct {
		Case  string    `json:"case"`
		Decoy string    `json:"decoy"`
		Bait  string    `json:"bait"`
		Start time.Time `json:"start"`
		End   time.Time `json:"end"`
	} `json:"cases"`
}

// What each case must produce: an alert of one of these kinds on the case's
// decoy, from a process with this signing ID ("" = any process). Signing
// IDs were read with codesign on macOS 27.2.1 (/bin/ln is com.apple.link,
// /bin/rm is com.apple.unlink; /usr/bin/python3 is a shim that runs
// com.apple.python3).
var caseExpectations = map[string]struct {
	kinds     []Kind
	signingID string
}{
	"cat":                {[]Kind{KindRead}, "com.apple.cat"},
	"python-open":        {[]Kind{KindRead}, "com.apple.python3"},
	"hardlink-then-open": {[]Kind{KindCopy, KindRead}, ""},
	"rename-then-open":   {[]Kind{KindMove, KindRead}, ""},
	"clone":              {[]Kind{KindCopy}, "com.apple.cp"},
	"copyfile":           {[]Kind{KindCopy}, ""},
	"ditto-parent":       {[]Kind{KindRead}, "com.apple.ditto"},
	"zip-parent":         {[]Kind{KindRead}, "com.apple.zip"},
	"quicklook-preview":  {[]Kind{KindRead}, ""},
	"truncate":           {[]Kind{KindWrite}, "com.apple.python3"},
	"unlink":             {[]Kind{KindRemove}, "com.apple.unlink"},
}

type outcome struct {
	alerts  []Hit // incidents: the first hit per (process, bait) per window
	hits    []Hit // every hit that isn't Trapline's or allowed, deduped or not
	allowed []Hit // hits the allowlist allowed
	self    int   // hits by Trapline itself
	dropped []string
}

func loadScenario(t *testing.T, dir string) (scenario, [][]byte) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "scenario.json")) //nolint:gosec // test fixtures
	if err != nil {
		t.Fatal(err)
	}
	var sc scenario
	if err := json.Unmarshal(b, &sc); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filepath.Join(dir, "events.jsonl")) //nolint:gosec // test fixtures
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var lines [][]byte
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 1<<20), 1<<20)
	for s.Scan() {
		lines = append(lines, append([]byte(nil), s.Bytes()...))
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	return sc, lines
}

// replay runs every line through the detection path and buckets the
// results by case window.
func replay(t *testing.T, sc scenario, lines [][]byte) map[string]*outcome {
	t.Helper()
	m := New(sc.Baits)
	pf := eslogger.NewPrefilter(true, m.Needles()...)
	self := policy.NewSelf(policy.Identity{CDHash: sc.CDHash})
	allow := policy.DefaultAllowlist()
	dd := NewDeduper(2 * time.Second)
	out := map[string]*outcome{}
	bucket := func(at time.Time) *outcome {
		name := "between cases"
		for _, w := range sc.Windows {
			if !at.Before(w.Start) && !at.After(w.End) {
				name = w.Case
				break
			}
		}
		if out[name] == nil {
			out[name] = &outcome{}
		}
		return out[name]
	}
	for _, line := range lines {
		kept := pf.Keep(line)
		e, err := eslogger.Decode(line)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		// Recorded before builds were hardened.
		e.Process.Hardened = e.Process.Hardened || strings.EqualFold(e.Process.CDHash, sc.CDHash)
		hits := m.Match(e)
		for _, h := range hits {
			pf.Add(h.Added...)
			o := bucket(e.Time)
			if !kept {
				o.dropped = append(o.dropped, fmt.Sprintf("%s %s by %s", h.Kind, h.Bait.Path, e.Process.Executable))
			}
			switch {
			case self.Is(e.Process):
				o.self++
			case func() bool { _, ok := allow.Allowed(e.Process); return ok }():
				o.allowed = append(o.allowed, h)
			default:
				o.hits = append(o.hits, h)
				if dd.First(h) {
					o.alerts = append(o.alerts, h)
				}
			}
		}
	}
	return out
}

func describe(hs []Hit) string {
	var parts []string
	for _, h := range hs {
		parts = append(parts, fmt.Sprintf("%s %s by %s (%s)", h.Kind, filepath.Base(h.Bait.Path), filepath.Base(h.Event.Process.Executable), h.Event.Process.SigningID))
	}
	return strings.Join(parts, "; ")
}

func TestEdgeCaseMatrixFromRecordings(t *testing.T) {
	recordings, _ := filepath.Glob("../../testdata/scenarios/*/scenario.json")
	var dirs []string
	for _, r := range recordings {
		dirs = append(dirs, filepath.Dir(r))
	}
	if len(dirs) == 0 {
		t.Fatal("no recorded scenarios in testdata/scenarios (scripts/record-scenarios.sh)")
	}
	for _, dir := range dirs {
		t.Run(filepath.Base(dir), func(t *testing.T) {
			sc, lines := loadScenario(t, dir)
			out := replay(t, sc, lines)
			for name, o := range out {
				if len(o.dropped) > 0 {
					t.Errorf("%s: the prefilter dropped lines that touch a bait: %s", name, strings.Join(o.dropped, "; "))
				}
			}
			decoyOf := map[string]string{}
			for _, w := range sc.Windows {
				decoyOf[w.Case] = w.Decoy
			}
			for name, want := range caseExpectations {
				t.Run(name, func(t *testing.T) {
					o := out[name]
					if o == nil || len(o.alerts) == 0 {
						t.Fatalf("no alert (allowed: %v)", o)
					}
					for _, h := range o.alerts {
						if h.Bait.Decoy != decoyOf[name] {
							t.Errorf("alert on %s, the case touched %s: %s", h.Bait.Decoy, decoyOf[name], describe([]Hit{h}))
						}
						if want.signingID != "" && h.Event.Process.SigningID != want.signingID {
							t.Errorf("alert attributed to %s, want %s", h.Event.Process.SigningID, want.signingID)
						}
					}
					// Kinds come from every hit: dedupe folds a process's
					// later touches of the same bait (cp reads, then
					// clones) into its first incident, by design.
					var kinds []Kind
					for _, h := range o.hits {
						kinds = append(kinds, h.Kind)
					}
					for _, k := range want.kinds {
						if !slices.Contains(kinds, k) {
							t.Errorf("no %s hit; got %s", k, describe(o.hits))
						}
					}
					t.Logf("alerts: %s | hits: %d", describe(o.alerts), len(o.hits))
				})
			}
			// Planting: Trapline's own reads (the self-check) and Spotlight's
			// indexing must raise nothing, and Spotlight must actually have
			// looked, or the check proves nothing.
			t.Run("plant-and-spotlight", func(t *testing.T) {
				o := out["plant"]
				if o == nil {
					t.Fatal("no events in the plant window")
				}
				if len(o.alerts) > 0 {
					t.Errorf("alerts while planting: %s", describe(o.alerts))
				}
				spotlight := 0
				for _, h := range o.allowed {
					if strings.HasPrefix(h.Event.Process.SigningID, "com.apple.md") {
						spotlight++
					}
				}
				if spotlight == 0 {
					t.Error("Spotlight didn't open a fresh bait in the plant window, so no-alert proves nothing")
				}
				t.Logf("plant window: %d Spotlight opens allowed, %d by Trapline itself; allowed: %s", spotlight, o.self, describe(o.allowed))
			})
			if o := out["between cases"]; o != nil && len(o.alerts) > 0 {
				t.Logf("alerts between cases (background activity, not a case): %s", describe(o.alerts))
			}
		})
	}
}

// TestAlertsDoNotNeedClose: Trapline doesn't ask eslogger for close events
// (ADR 0014), so the recorded attacks must raise the same alerts without them.
func TestAlertsDoNotNeedClose(t *testing.T) {
	recordings, _ := filepath.Glob("../../testdata/scenarios/*/scenario.json")
	if len(recordings) == 0 {
		t.Fatal("no recorded scenarios")
	}
	for _, r := range recordings {
		sc, lines := loadScenario(t, filepath.Dir(r))
		var without [][]byte
		for _, line := range lines {
			e, err := eslogger.Decode(line)
			if err != nil {
				t.Fatal(err)
			}
			if e.Op != event.OpClose {
				without = append(without, line)
			}
		}
		if len(without) == len(lines) {
			t.Fatalf("%s has no close events, so this proves nothing", r)
		}
		all, fewer := replay(t, sc, lines), replay(t, sc, without)
		alerts := 0
		for name, o := range all {
			want, got := describe(o.alerts), ""
			if fewer[name] != nil {
				got = describe(fewer[name].alerts)
			}
			if got != want {
				t.Errorf("%s: without close %q, with it %q", name, got, want)
			}
			alerts += len(o.alerts)
		}
		t.Logf("%d of %d lines were close events; %d alerts", len(lines)-len(without), len(lines), alerts)
	}
}

// TestScenariosAreScrubbed enforces AGENTS.md never-do #6 for the scenario
// recordings, as TestFixturesAreScrubbed does for the decoder fixtures: no
// home directory but /Users/user, and not the user's or host's name.
func TestScenariosAreScrubbed(t *testing.T) {
	homePath := regexp.MustCompile(`\\?/Users\\?/([^\\/"]+)`)
	var names []string
	if u, err := user.Current(); err == nil && u.Username != "user" && len(u.Username) >= 3 {
		names = append(names, u.Username)
	}
	if h, err := os.Hostname(); err == nil {
		if short, _, _ := strings.Cut(h, "."); len(short) >= 3 && short != "host" {
			names = append(names, short)
		}
	}
	files, _ := filepath.Glob("../../testdata/scenarios/*/*")
	if len(files) == 0 {
		t.Fatal("no scenario files")
	}
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // test fixtures
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range homePath.FindAllSubmatch(b, -1) {
			if string(m[1]) != "user" {
				t.Errorf("%s: unscrubbed home path %q", f, m[0])
			}
		}
		for _, n := range names {
			if regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(n) + `\b`).Match(b) {
				t.Errorf("%s: contains %q", f, n)
			}
		}
	}
}
