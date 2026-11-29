// Command covercheck enforces per-package coverage minimums from a committed
// config (BUILD_PROMPT §0.11): stricter tiers for the code that decides and
// acts as root, a default for everything else.
//
//	go run ./tools/covercheck -profile coverage.out -config coverage-tiers.json
//
// It reads a Go coverage profile, computes statement coverage per package,
// and fails if any package is below its minimum. A package with no tests
// shows up at 0% and fails too, unless the config exempts it with a reason.
// An exemption for a package that no longer exists is also an error, so the
// config can't silently go stale.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
)

// Config is the committed coverage policy.
type Config struct {
	// Default is the minimum percentage for packages no tier matches.
	Default float64 `json:"default"`
	// Tiers raise (or lower) the minimum for matching packages. A pattern is
	// a package path relative to the module root, optionally ending in "/..."
	// to match it and everything below. The longest matching pattern wins.
	Tiers []Tier `json:"tiers"`
	// Exempt maps package paths (relative to the module root) to the reason
	// they aren't held to any minimum.
	Exempt map[string]string `json:"exempt"`
}

// Tier is one pattern and its minimum.
type Tier struct {
	Pattern string  `json:"pattern"`
	Min     float64 `json:"min"`
	Why     string  `json:"why"`
}

// Result is one package's verdict.
type Result struct {
	Package    string
	Covered    int
	Statements int
	Min        float64
	Exempt     string // reason, if exempt
}

// Percent is the package's statement coverage. A package with no statements
// counts as fully covered.
func (r Result) Percent() float64 {
	if r.Statements == 0 {
		return 100
	}
	return 100 * float64(r.Covered) / float64(r.Statements)
}

// OK reports whether the package meets its minimum (or is exempt).
func (r Result) OK() bool { return r.Exempt != "" || r.Percent() >= r.Min }

func main() {
	profile := flag.String("profile", "coverage.out", "Go coverage profile")
	config := flag.String("config", "coverage-tiers.json", "coverage policy")
	gomod := flag.String("gomod", "go.mod", "go.mod, for the module path")
	flag.Parse()
	os.Exit(run(*profile, *config, *gomod, os.Stdout, os.Stderr))
}

func run(profilePath, configPath, gomodPath string, out, errOut io.Writer) int {
	module, err := modulePath(gomodPath)
	if err != nil {
		fmt.Fprintln(errOut, "covercheck:", err)
		return 2
	}
	cfg, err := loadConfig(configPath)
	if err != nil {
		fmt.Fprintln(errOut, "covercheck:", err)
		return 2
	}
	f, err := os.Open(profilePath) //nolint:gosec // a path the developer passed
	if err != nil {
		fmt.Fprintln(errOut, "covercheck:", err)
		return 2
	}
	defer f.Close()
	counts, err := parseProfile(f, module)
	if err != nil {
		fmt.Fprintln(errOut, "covercheck:", err)
		return 2
	}
	results, problems := evaluate(cfg, counts)
	report(out, results)
	for _, p := range problems {
		fmt.Fprintln(errOut, "✗", p)
	}
	failed := len(problems)
	for _, r := range results {
		if !r.OK() {
			fmt.Fprintf(errOut, "✗ %s: %.1f%% is below its %.0f%% minimum\n", r.Package, r.Percent(), r.Min)
			failed++
		}
	}
	if failed > 0 {
		return 1
	}
	fmt.Fprintf(out, "✓ every package meets its coverage minimum (%d packages)\n", len(results))
	return 0
}

func loadConfig(p string) (Config, error) {
	b, err := os.ReadFile(p) //nolint:gosec // a path the developer passed
	if err != nil {
		return Config{}, err
	}
	var c Config
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return Config{}, fmt.Errorf("%s: %w", p, err)
	}
	if c.Default <= 0 || c.Default > 100 {
		return Config{}, fmt.Errorf("%s: default must be in (0, 100], got %v", p, c.Default)
	}
	for _, t := range c.Tiers {
		if t.Pattern == "" || t.Min <= 0 || t.Min > 100 || strings.TrimSpace(t.Why) == "" {
			return Config{}, fmt.Errorf("%s: tier %+v needs a pattern, a minimum in (0, 100] and a why", p, t)
		}
	}
	for pkg, why := range c.Exempt {
		if strings.TrimSpace(why) == "" {
			return Config{}, fmt.Errorf("%s: exemption for %s has no reason", p, pkg)
		}
	}
	return c, nil
}

func modulePath(gomod string) (string, error) {
	b, err := os.ReadFile(gomod) //nolint:gosec // a path the developer passed
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "module "); ok {
			return strings.Trim(strings.TrimSpace(rest), `"`), nil
		}
	}
	return "", fmt.Errorf("%s: no module line", gomod)
}

type pkgCount struct{ covered, statements int }

// parseProfile returns covered and total statements per package (relative to
// the module root). A block that appears more than once (profiles from
// several test binaries) counts as covered if any run covered it.
func parseProfile(r io.Reader, module string) (map[string]pkgCount, error) {
	type block struct {
		stmts   int
		covered bool
	}
	blocks := map[string]*block{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	first := true
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if first {
			first = false
			if !strings.HasPrefix(line, "mode: ") {
				return nil, fmt.Errorf("profile line 1: want \"mode: ...\", got %q", line)
			}
			continue
		}
		// file.go:start.col,end.col numStmts count
		fields := strings.Fields(line)
		if len(fields) != 3 {
			return nil, fmt.Errorf("profile line %d: malformed %q", n, line)
		}
		stmts, err1 := strconv.Atoi(fields[1])
		count, err2 := strconv.Atoi(fields[2])
		if err := errors.Join(err1, err2); err != nil {
			return nil, fmt.Errorf("profile line %d: %w", n, err)
		}
		b := blocks[fields[0]]
		if b == nil {
			b = &block{stmts: stmts}
			blocks[fields[0]] = b
		}
		b.covered = b.covered || count > 0
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if first {
		return nil, errors.New("empty profile")
	}
	out := map[string]pkgCount{}
	for key, b := range blocks {
		file, _, _ := strings.Cut(key, ":")
		pkg := strings.TrimPrefix(path.Dir(file), module)
		pkg = strings.TrimPrefix(pkg, "/")
		if pkg == "" {
			pkg = "."
		}
		c := out[pkg]
		c.statements += b.stmts
		if b.covered {
			c.covered += b.stmts
		}
		out[pkg] = c
	}
	return out, nil
}

// minimumFor returns the minimum for pkg: the most specific (longest)
// matching tier, else the default. A tier for one package therefore beats a
// "/..." tier above it; lowering a minimum that way still needs its "why"
// and its own PR (AGENTS.md never-do #9).
func minimumFor(cfg Config, pkg string) float64 {
	best, bestLen := cfg.Default, -1
	for _, t := range cfg.Tiers {
		p := normalize(t.Pattern)
		if matches(p, pkg) && len(p) > bestLen {
			best, bestLen = t.Min, len(p)
		}
	}
	return best
}

func normalize(pattern string) string { return strings.TrimPrefix(pattern, "./") }

func matches(pattern, pkg string) bool {
	pattern = normalize(pattern)
	if base, ok := strings.CutSuffix(pattern, "/..."); ok {
		return pkg == base || strings.HasPrefix(pkg, base+"/")
	}
	return pkg == pattern
}

func evaluate(cfg Config, counts map[string]pkgCount) ([]Result, []string) {
	var results []Result
	for pkg, c := range counts {
		results = append(results, Result{
			Package: pkg, Covered: c.covered, Statements: c.statements,
			Min: minimumFor(cfg, pkg), Exempt: cfg.Exempt[pkg],
		})
	}
	sort.Slice(results, func(i, j int) bool { return results[i].Package < results[j].Package })
	var problems []string
	for pkg := range cfg.Exempt {
		if _, ok := counts[pkg]; !ok {
			problems = append(problems, fmt.Sprintf("exemption for %s, which isn't in the profile: remove it", pkg))
		}
	}
	sort.Strings(problems)
	return results, problems
}

func report(w io.Writer, results []Result) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "PACKAGE\tCOVERAGE\tMINIMUM\t")
	for _, r := range results {
		status, min := "ok", fmt.Sprintf("%.0f%%", r.Min)
		switch {
		case r.Exempt != "":
			status, min = "exempt: "+r.Exempt, "-"
		case !r.OK():
			status = "BELOW"
		}
		fmt.Fprintf(tw, "%s\t%.1f%%\t%s\t%s\n", r.Package, r.Percent(), min, status)
	}
	_ = tw.Flush()
}
