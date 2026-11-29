package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const mod = "example.com/m"

// write puts the files a run needs into a temp dir and returns their paths.
func write(t *testing.T, profile, config string) (profilePath, configPath, gomodPath string) {
	t.Helper()
	dir := t.TempDir()
	profilePath = filepath.Join(dir, "coverage.out")
	configPath = filepath.Join(dir, "tiers.json")
	gomodPath = filepath.Join(dir, "go.mod")
	for p, s := range map[string]string{profilePath: profile, configPath: config, gomodPath: "module " + mod + "\n\ngo 1.27.0\n"} {
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return profilePath, configPath, gomodPath
}

func profile(lines ...string) string {
	return "mode: atomic\n" + strings.Join(lines, "\n") + "\n"
}

const baseConfig = `{
  "default": 80,
  "tiers": [{"pattern": "internal/respond/...", "min": 90, "why": "acts as root"}],
  "exempt": {"cmd/app": "main only"}
}`

func runIt(t *testing.T, prof, cfg string) (int, string, string) {
	t.Helper()
	p, c, g := write(t, prof, cfg)
	var out, errOut bytes.Buffer
	code := run(p, c, g, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestPassesWhenEveryPackageMeetsItsMinimum(t *testing.T) {
	code, out, errOut := runIt(t, profile(
		mod+"/internal/respond/r.go:1.1,2.1 9 1", // 90%
		mod+"/internal/respond/r.go:3.1,4.1 1 0",
		mod+"/internal/x/x.go:1.1,2.1 4 1", // 80%
		mod+"/internal/x/x.go:3.1,4.1 1 0",
		mod+"/cmd/app/main.go:1.1,2.1 5 0", // exempt
	), baseConfig)
	if code != 0 {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	if !strings.Contains(out, "✓ every package meets its coverage minimum (3 packages)") ||
		!strings.Contains(out, "exempt: main only") || !strings.Contains(out, "internal/respond") {
		t.Errorf("output:\n%s", out)
	}
}

func TestTierIsStricterThanDefault(t *testing.T) {
	// 85% passes the default but not the 90% tier.
	code, _, errOut := runIt(t, profile(
		mod+"/internal/respond/freeze/f.go:1.1,2.1 17 1",
		mod+"/internal/respond/freeze/f.go:3.1,4.1 3 0",
	), `{"default": 80, "tiers": [{"pattern": "internal/respond/...", "min": 90, "why": "root"}]}`)
	if code != 1 || !strings.Contains(errOut, "internal/respond/freeze: 85.0% is below its 90% minimum") {
		t.Fatalf("exit %d, stderr:\n%s", code, errOut)
	}
}

func TestPackageWithoutTestsFails(t *testing.T) {
	code, out, errOut := runIt(t, profile(mod+"/internal/new/n.go:1.1,2.1 3 0"), `{"default": 80}`)
	if code != 1 || !strings.Contains(errOut, "internal/new: 0.0% is below its 80% minimum") || !strings.Contains(out, "BELOW") {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
}

func TestStaleExemptionFails(t *testing.T) {
	code, _, errOut := runIt(t, profile(mod+"/internal/x/x.go:1.1,2.1 1 1"),
		`{"default": 80, "exempt": {"cmd/gone": "it used to exist"}}`)
	if code != 1 || !strings.Contains(errOut, "exemption for cmd/gone, which isn't in the profile") {
		t.Fatalf("exit %d, stderr:\n%s", code, errOut)
	}
}

func TestBlocksFromSeveralRunsMerge(t *testing.T) {
	// The same block counted 0 by one test binary and 3 by another is covered.
	counts, err := parseProfile(strings.NewReader(profile(
		mod+"/p/a.go:1.1,2.1 2 0",
		mod+"/p/a.go:1.1,2.1 2 3",
		mod+"/p/a.go:3.1,4.1 2 0",
	)), mod)
	if err != nil {
		t.Fatal(err)
	}
	if got := counts["p"]; got.covered != 2 || got.statements != 4 {
		t.Errorf("counts = %+v", got)
	}
}

func TestRootPackage(t *testing.T) {
	counts, err := parseProfile(strings.NewReader(profile(mod+"/main.go:1.1,2.1 1 1")), mod)
	if err != nil || counts["."].statements != 1 {
		t.Fatalf("counts = %+v, %v", counts, err)
	}
}

func TestMalformedProfiles(t *testing.T) {
	for name, prof := range map[string]string{
		"empty":       "",
		"no mode":     mod + "/p/a.go:1.1,2.1 1 1\n",
		"short line":  "mode: set\n" + mod + "/p/a.go:1.1,2.1 1\n",
		"bad numbers": "mode: set\n" + mod + "/p/a.go:1.1,2.1 x y\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseProfile(strings.NewReader(prof), mod); err == nil {
				t.Error("want error")
			}
		})
	}
	if _, err := parseProfile(strings.NewReader("mode: set\n\n"+mod+"/p/a.go:1.1,2.1 1 1\n"), mod); err != nil {
		t.Errorf("blank lines should be skipped: %v", err)
	}
}

func TestLongestPatternWins(t *testing.T) {
	cfg := Config{Default: 80, Tiers: []Tier{
		{Pattern: "./internal/...", Min: 85, Why: "a"},
		{Pattern: "./internal/respond/...", Min: 95, Why: "b"},
		{Pattern: "internal/respond/legacy", Min: 70, Why: "c"},
	}}
	for pkg, want := range map[string]float64{
		"internal/respond":        95,
		"internal/respond/freeze": 95,
		"internal/respond/legacy": 70, // the more specific pattern wins; "./" doesn't count towards length
		"internal/cli":            85,
		"internal":                85,
		"cmd/app":                 80,
		"internal-ish/x":          80,
	} {
		if got := minimumFor(cfg, pkg); got != want {
			t.Errorf("minimumFor(%q) = %v, want %v", pkg, got, want)
		}
	}
}

func TestConfigValidation(t *testing.T) {
	for name, cfg := range map[string]string{
		"not json":      `{`,
		"unknown field": `{"default": 80, "minimum": 90}`,
		"no default":    `{}`,
		"default > 100": `{"default": 101}`,
		"tier no why":   `{"default": 80, "tiers": [{"pattern": "a/...", "min": 90}]}`,
		"tier no min":   `{"default": 80, "tiers": [{"pattern": "a/...", "why": "x"}]}`,
		"empty reason":  `{"default": 80, "exempt": {"cmd/app": " "}}`,
	} {
		t.Run(name, func(t *testing.T) {
			code, _, errOut := runIt(t, profile(mod+"/p/a.go:1.1,2.1 1 1"), cfg)
			if code != 2 || errOut == "" {
				t.Errorf("exit %d, stderr %q", code, errOut)
			}
		})
	}
}

func TestMissingFiles(t *testing.T) {
	p, c, g := write(t, profile(mod+"/p/a.go:1.1,2.1 1 1"), `{"default": 80}`)
	for name, args := range map[string][3]string{
		"profile": {p + ".missing", c, g},
		"config":  {p, c + ".missing", g},
		"go.mod":  {p, c, g + ".missing"},
	} {
		var out, errOut bytes.Buffer
		if code := run(args[0], args[1], args[2], &out, &errOut); code != 2 {
			t.Errorf("%s missing: exit %d", name, code)
		}
	}
	bad := filepath.Join(t.TempDir(), "go.mod")
	if err := os.WriteFile(bad, []byte("go 1.27\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run(p, c, bad, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "no module line") {
		t.Errorf("go.mod without module: exit %d, %q", code, errOut.String())
	}
	empty := filepath.Join(t.TempDir(), "coverage.out")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run(empty, c, g, &out, &errOut); code != 2 {
		t.Errorf("empty profile: exit %d", code)
	}
}

func TestPercent(t *testing.T) {
	if (Result{}).Percent() != 100 {
		t.Error("a package with no statements should count as covered")
	}
	if r := (Result{Covered: 1, Statements: 4, Min: 80}); r.Percent() != 25 || r.OK() {
		t.Errorf("1/4: %v %v", r.Percent(), r.OK())
	}
	if !(Result{Statements: 4, Min: 80, Exempt: "why"}).OK() {
		t.Error("exempt result not OK")
	}
}

// The committed config parses and agrees with the repository's go.mod.
func TestCommittedConfig(t *testing.T) {
	cfg, err := loadConfig("../../coverage-tiers.json")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Default != 80 {
		t.Errorf("default = %v", cfg.Default)
	}
	for _, pkg := range []string{"internal/detect", "internal/policy", "internal/respond", "internal/bait/planner"} {
		if got := minimumFor(cfg, pkg); got != 90 {
			t.Errorf("%s minimum = %v, want 90 (BUILD_PROMPT §0.11)", pkg, got)
		}
	}
	if m, err := modulePath("../../go.mod"); err != nil || m != "github.com/Mmolokii/trapline" {
		t.Errorf("module = %q, %v", m, err)
	}
}
