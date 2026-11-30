package bait

import (
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/Mmolokii/trapline/internal/config"
)

// Detector reports whether the app a decoy imitates is installed
// (AppDetector in production).
type Detector interface {
	Detect(d Decoy) ([]Evidence, error)
}

// Planner turns the catalog into a Plan for one user's home directory. It
// reads the filesystem but never writes to it; the Writer does that, and
// checks everything again at write time.
type Planner struct {
	// Home is the target user's home directory (absolute).
	Home string
	// Categories are the enabled categories (config baits.categories).
	Categories []config.Category
	// Detector decides whether imitated apps are installed.
	Detector Detector
	// Rand drives content and PickOne choices (NewRand in production).
	Rand *rand.Rand
	// Now is the time generators back-date from.
	Now time.Time
	// Catalog defaults to Catalog(); tests replace it.
	Catalog []Category
	// Planted names decoys already planted (from the manifest). They are
	// skipped, and a PickOne category that already has one plants no other,
	// so running plant again changes nothing.
	Planted map[string]bool
}

// Item is one decoy to plant.
type Item struct {
	Category config.Category
	Decoy    string
	Severity Severity
	// Root is the chosen root, slash-separated and relative to home.
	Root string
	// DirMode is the permission for directories the writer creates.
	DirMode fs.FileMode
	// Files are relative to Root.
	Files []File
}

// Skip is a decoy that won't be planted, and why.
type Skip struct {
	Category config.Category
	Decoy    string
	Reason   string
	// Evidence is set when the decoy's app is installed.
	Evidence []Evidence
}

// Plan is what would be planted, and everything that wouldn't, with reasons.
type Plan struct {
	Items []Item
	Skips []Skip
}

// Plan builds the plan. It errors only on a bad Planner; every decoy that
// can't be planted becomes a Skip with its reason.
func (p Planner) Plan() (Plan, error) {
	switch {
	case !filepath.IsAbs(p.Home):
		return Plan{}, fmt.Errorf("home %q is not absolute", p.Home)
	case p.Detector == nil:
		return Plan{}, errors.New("no app detector")
	case p.Rand == nil:
		return Plan{}, errors.New("no random source")
	case p.Now.IsZero():
		return Plan{}, errors.New("no current time")
	}
	fi, err := os.Lstat(p.Home)
	if err != nil {
		return Plan{}, fmt.Errorf("home: %w", err)
	}
	if !fi.IsDir() {
		return Plan{}, fmt.Errorf("home %s is not a directory", p.Home)
	}
	catalog := p.Catalog
	if catalog == nil {
		catalog = Catalog()
	}
	enabled := map[config.Category]bool{}
	for _, c := range p.Categories {
		enabled[c] = true
	}

	var plan Plan
	for _, c := range catalog {
		if !enabled[c.Name] {
			for _, d := range c.Decoys {
				plan.Skips = append(plan.Skips, Skip{Category: c.Name, Decoy: d.Name, Reason: "category disabled in the configuration"})
			}
			continue
		}
		var eligible []Item
		var already []string
		for _, d := range c.Decoys {
			if p.Planted[d.Name] {
				already = append(already, d.Name)
			}
		}
		for _, d := range c.Decoys {
			if p.Planted[d.Name] {
				plan.Skips = append(plan.Skips, Skip{Category: c.Name, Decoy: d.Name, Reason: "already planted"})
				continue
			}
			if c.Pick == PickOne && len(already) > 0 {
				plan.Skips = append(plan.Skips, Skip{
					Category: c.Name, Decoy: d.Name,
					Reason: fmt.Sprintf("not chosen: one decoy per category, %s is already planted", already[0]),
				})
				continue
			}
			it, skip := p.planDecoy(c, d)
			if skip != nil {
				plan.Skips = append(plan.Skips, *skip)
				continue
			}
			eligible = append(eligible, it)
		}
		if c.Pick == PickOne && len(eligible) > 1 {
			chosen := eligible[p.Rand.IntN(len(eligible))]
			for _, it := range eligible {
				if it.Decoy != chosen.Decoy {
					plan.Skips = append(plan.Skips, Skip{
						Category: c.Name, Decoy: it.Decoy,
						Reason: fmt.Sprintf("not chosen: one decoy per category, %s was picked", chosen.Decoy),
					})
				}
			}
			eligible = []Item{chosen}
		}
		plan.Items = append(plan.Items, eligible...)
	}
	return plan, nil
}

func (p Planner) planDecoy(c Category, d Decoy) (Item, *Skip) {
	skip := func(format string, args ...any) (Item, *Skip) {
		return Item{}, &Skip{Category: c.Name, Decoy: d.Name, Reason: fmt.Sprintf(format, args...)}
	}
	if d.Generate == nil {
		return skip("no generator yet")
	}
	if d.App != nil {
		ev, err := p.Detector.Detect(d)
		if err != nil {
			return skip("couldn't check whether %s is installed, so it's treated as installed: %v", d.App.Name, err)
		}
		if Installed(ev) {
			parts := make([]string, len(ev))
			for i, e := range ev {
				parts[i] = e.String()
			}
			it, s := skip("%s is installed (%s)", d.App.Name, strings.Join(parts, "; "))
			s.Evidence = ev
			return it, s
		}
	}
	files, err := d.Generate(p.Rand, p.Now)
	if err != nil {
		return skip("generating content: %v", err)
	}
	for _, f := range files {
		if !cleanRel(f.Path) {
			return skip("generated file path %q doesn't stay inside the home directory", f.Path)
		}
	}
	var reasons []string
	for _, root := range d.Roots {
		reason := p.tryRoot(d, root, files)
		if reason == "" {
			mode := d.DirMode
			if mode == 0 {
				mode = 0o755
			}
			return Item{Category: c.Name, Decoy: d.Name, Severity: c.Severity, Root: root, DirMode: mode, Files: files}, nil
		}
		reasons = append(reasons, root+": "+reason)
	}
	if len(d.Roots) == 1 && !d.RootMustExist {
		return skip("%s", strings.TrimPrefix(reasons[0], d.Roots[0]+": "))
	}
	return skip("no usable root among %s (%s)", strings.Join(d.Roots, ", "), strings.Join(reasons, "; "))
}

// tryRoot returns "" if every file of the decoy can go under root, or why not.
func (p Planner) tryRoot(d Decoy, root string, files []File) string {
	if !cleanRel(root) {
		return fmt.Sprintf("root %q is not a clean path inside the home directory", root)
	}
	fi, reason := p.inspect(root)
	switch {
	case reason != "":
		return reason
	case fi != nil && d.App != nil:
		// Rule 3, checked again here in case detection missed the app.
		return "the app's data directory exists: " + filepath.Join(p.Home, filepath.FromSlash(root))
	case fi == nil && d.RootMustExist:
		return "doesn't exist"
	case fi != nil && !fi.IsDir():
		return "is not a directory"
	}
	for _, f := range files {
		rel := path.Join(root, f.Path)
		if reader, denied := autoReadBy(rel); denied {
			return fmt.Sprintf("~/%s would be read automatically by %s (ADR 0007 rule 2)", rel, reader)
		}
		fi, reason := p.inspect(rel)
		if reason != "" {
			return reason
		}
		if fi != nil {
			return fmt.Sprintf("~/%s already exists, and baits never overwrite (ADR 0007 rule 1)", rel)
		}
	}
	return ""
}

// inspect walks rel from home. Every existing ancestor must be a real
// directory, not a symbolic link, and rel itself must not be a symbolic link.
// It returns rel's info (nil if it doesn't exist), or a reason it can't be
// used.
func (p Planner) inspect(rel string) (fs.FileInfo, string) {
	parts := strings.Split(rel, "/")
	cur := p.Home
	var fi fs.FileInfo
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		var err error
		fi, err = os.Lstat(cur)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return nil, ""
		case err != nil:
			return nil, fmt.Sprintf("couldn't check %s: %v", cur, err)
		case fi.Mode()&fs.ModeSymlink != 0:
			return nil, cur + " is a symbolic link"
		case i < len(parts)-1 && !fi.IsDir():
			return nil, cur + " is not a directory"
		}
	}
	return fi, ""
}

// cleanRel reports whether p is a clean, slash-separated path strictly inside
// its base: not absolute, not ".", no "..", no backslashes, no empty parts.
func cleanRel(p string) bool {
	return p != "" && p != "." && !path.IsAbs(p) && path.Clean(p) == p &&
		p != ".." && !strings.HasPrefix(p, "../") && !strings.Contains(p, `\`)
}
