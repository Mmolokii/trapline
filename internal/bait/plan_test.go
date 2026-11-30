package bait

import (
	"errors"
	"math/rand/v2"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/config"
)

// fakeDetector reports apps as installed by decoy name, or fails.
type fakeDetector struct {
	installed map[string]bool
	broken    map[string]bool
}

func (f fakeDetector) Detect(d Decoy) ([]Evidence, error) {
	if f.broken[d.Name] {
		return nil, errors.New("lookup failed")
	}
	if f.installed[d.Name] {
		return []Evidence{{SignalSystemApps, "/Applications/" + d.App.Bundles[0]}}, nil
	}
	return nil, nil
}

// fileGen returns a generator producing the given relative paths.
func fileGen(paths ...string) Generator {
	return func(r *rand.Rand, now time.Time) ([]File, error) {
		out := make([]File, len(paths))
		for i, p := range paths {
			out[i] = File{Path: p, Content: []byte{byte(r.Uint32()), 'x'}, Mode: 0o600, ModTime: Backdate(r, now, MinAge, MaxAge)}
		}
		return out, nil
	}
}

func app(name string) *App { return &App{Name: name, Bundles: []string{name + ".app"}} }

// testCatalog mirrors the real catalog's shape with simple generators.
func testCatalog() []Category {
	return []Category{
		{Name: config.CategoryWallet, Severity: SeverityFreeze, Pick: PickAll, Decoys: []Decoy{
			{Name: "exodus", App: app("Exodus"), Roots: []string{"Library/Application Support/Exodus"}, Generate: fileGen("exodus.wallet/seed.seco", "exodus.wallet/info.seco")},
			{Name: "electrum", App: app("Electrum"), Roots: []string{".electrum"}, DirMode: 0o700, Generate: fileGen("wallets/default_wallet")},
		}},
		{Name: config.CategoryBrowser, Severity: SeverityFreeze, Pick: PickOne, Decoys: []Decoy{
			{Name: "vivaldi", App: app("Vivaldi"), Roots: []string{"Library/Application Support/Vivaldi"}, Generate: fileGen("Default/Login Data")},
			{Name: "opera", App: app("Opera"), Roots: []string{"Library/Application Support/com.operasoftware.Opera"}, Generate: fileGen("Default/Login Data")},
			{Name: "edge", App: app("Microsoft Edge"), Roots: []string{"Library/Application Support/Microsoft Edge"}, Generate: fileGen("Default/Login Data")},
		}},
		{Name: config.CategoryAWS, Severity: SeverityFreeze, Pick: PickAll, Decoys: []Decoy{
			{Name: "aws-credentials", Roots: []string{".aws"}, Generate: fileGen("credentials.bak")},
		}},
		{Name: config.CategorySSH, Severity: SeverityFreeze, Pick: PickAll, Decoys: []Decoy{
			{Name: "ssh-key", Roots: []string{".ssh"}, DirMode: 0o700, Generate: fileGen("id_ed25519_github_old")},
		}},
		{Name: config.CategoryEnv, Severity: SeverityAlert, Pick: PickOne, Decoys: []Decoy{
			{Name: "dotenv", Roots: []string{"Developer", "Projects"}, RootMustExist: true, Generate: fileGen("billing-api/.env")},
		}},
	}
}

func newPlanner(t *testing.T) (Planner, string) {
	t.Helper()
	home := t.TempDir()
	return Planner{
		Home:       home,
		Categories: config.Categories(),
		Detector:   fakeDetector{},
		Rand:       NewSeededRand([32]byte{9}),
		Now:        testNow,
		Catalog:    testCatalog(),
	}, home
}

func mustPlan(t *testing.T, p Planner) Plan {
	t.Helper()
	plan, err := p.Plan()
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	return plan
}

func planned(plan Plan) map[string]Item {
	m := map[string]Item{}
	for _, it := range plan.Items {
		m[it.Decoy] = it
	}
	return m
}

func skipReason(plan Plan, decoy string) string {
	for _, s := range plan.Skips {
		if s.Decoy == decoy {
			return s.Reason
		}
	}
	return ""
}

func TestPlanHappyPath(t *testing.T) {
	p, home := newPlanner(t)
	mkdir(t, filepath.Join(home, "Projects"))
	plan := mustPlan(t, p)
	items := planned(plan)
	for _, want := range []string{"exodus", "electrum", "aws-credentials", "ssh-key", "dotenv"} {
		if _, ok := items[want]; !ok {
			t.Errorf("%s not planned; skips: %+v", want, plan.Skips)
		}
	}
	browsers := 0
	for _, b := range []string{"vivaldi", "opera", "edge"} {
		if _, ok := items[b]; ok {
			browsers++
		} else if !strings.Contains(skipReason(plan, b), "one decoy per category") {
			t.Errorf("%s skipped for %q", b, skipReason(plan, b))
		}
	}
	if browsers != 1 {
		t.Errorf("planned %d browsers, want exactly one (PickOne)", browsers)
	}
	if it := items["dotenv"]; it.Root != "Projects" {
		t.Errorf("dotenv root = %q, want the existing Projects", it.Root)
	}
	if it := items["ssh-key"]; it.DirMode != 0o700 || it.Severity != SeverityFreeze || it.Category != config.CategorySSH {
		t.Errorf("ssh item = %+v", it)
	}
	if it := items["exodus"]; it.DirMode != 0o755 {
		t.Errorf("default dir mode = %v, want 0755", it.DirMode)
	}
	// Planning writes nothing.
	entries, _ := os.ReadDir(home)
	if len(entries) != 1 {
		t.Errorf("Plan touched the home directory: %v", entries)
	}
}

func TestPlanSkipsDisabledCategoriesAndMissingGenerators(t *testing.T) {
	p, _ := newPlanner(t)
	p.Categories = []config.Category{config.CategorySSH, config.CategoryAWS}
	p.Catalog[3].Decoys[0].Generate = nil // ssh
	plan := mustPlan(t, p)
	if len(plan.Items) != 1 || plan.Items[0].Decoy != "aws-credentials" {
		t.Errorf("items = %+v", plan.Items)
	}
	if r := skipReason(plan, "ssh-key"); !strings.Contains(r, "no generator") {
		t.Errorf("ssh skip = %q", r)
	}
	if r := skipReason(plan, "exodus"); !strings.Contains(r, "disabled") {
		t.Errorf("disabled category skip = %q", r)
	}
}

// ADR 0007 rule 1: never overwrite.
func TestRule1NeverOverwrite(t *testing.T) {
	p, home := newPlanner(t)
	mkdir(t, filepath.Join(home, ".aws"))
	if err := os.WriteFile(filepath.Join(home, ".aws", "credentials.bak"), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	plan := mustPlan(t, p)
	if _, ok := planned(plan)["aws-credentials"]; ok {
		t.Fatal("planned over an existing file")
	}
	if r := skipReason(plan, "aws-credentials"); !strings.Contains(r, "exists") {
		t.Errorf("skip reason = %q", r)
	}
}

// ADR 0007 rule 2: never a path a real tool reads automatically, in any case
// (APFS is case-insensitive by default).
func TestRule2AutoReadDenyList(t *testing.T) {
	for _, tc := range []struct{ rel, reader string }{
		{".ssh/id_ed25519", "ssh"},
		{".ssh/ID_RSA", "ssh"},
		{".ssh/config", "ssh"},
		{".ssh/authorized_keys", "sshd"},
		{".aws/credentials", "AWS"},
		{".AWS/Config", "AWS"},
		{".aws/sso/cache/token.json", "AWS"},
		{".netrc", "curl"},
		{".npmrc", "npm"},
		{".docker/config.json", "Docker"},
		{".kube/config", "kubectl"},
		{".config/gh/hosts.yml", "GitHub CLI"},
		{".git-credentials", "git"},
		{".gitconfig", "git"},
	} {
		t.Run(tc.rel, func(t *testing.T) {
			reader, denied := autoReadBy(tc.rel)
			if !denied || !strings.Contains(reader, tc.reader) {
				t.Fatalf("autoReadBy(%q) = %q, %v; want denied, read by %s", tc.rel, reader, denied, tc.reader)
			}
			dir, file := path.Split(tc.rel)
			if dir == "" {
				return // a file directly in home can't be a decoy root (rule 4)
			}
			p, _ := newPlanner(t)
			p.Categories = []config.Category{config.CategorySSH}
			p.Catalog[3].Decoys[0].Roots = []string{strings.TrimSuffix(dir, "/")}
			p.Catalog[3].Decoys[0].Generate = fileGen(file)
			plan := mustPlan(t, p)
			if len(plan.Items) != 0 {
				t.Fatalf("planned %s", tc.rel)
			}
			if r := skipReason(plan, "ssh-key"); !strings.Contains(r, "read automatically") || !strings.Contains(r, tc.reader) {
				t.Errorf("skip reason = %q, want it to name %s", r, tc.reader)
			}
		})
	}
	// A decoy-named key beside the defaults is fine.
	if reader, denied := autoReadBy(".ssh/id_ed25519_github_old"); denied {
		t.Errorf("id_ed25519_github_old denied (read by %s)", reader)
	}
}

func TestDenyListEntriesNameTheirReader(t *testing.T) {
	for _, e := range autoRead {
		if e.path == "" || e.reader == "" || strings.HasPrefix(e.path, "/") || strings.HasSuffix(e.path, "/") {
			t.Errorf("bad deny entry %+v", e)
		}
	}
}

// ADR 0007 rule 3: nothing for an installed app, and never into an existing
// app data directory even if detection missed the app.
func TestRule3NothingInsideInstalledApps(t *testing.T) {
	p, home := newPlanner(t)
	p.Detector = fakeDetector{installed: map[string]bool{"exodus": true, "vivaldi": true, "opera": true}, broken: map[string]bool{"electrum": true}}
	mkdir(t, filepath.Join(home, "Library", "Application Support", "Microsoft Edge"))
	plan := mustPlan(t, p)
	items := planned(plan)
	for _, d := range []string{"exodus", "vivaldi", "opera", "edge", "electrum"} {
		if _, ok := items[d]; ok {
			t.Errorf("%s planned", d)
		}
	}
	if r := skipReason(plan, "exodus"); !strings.Contains(r, "installed") || !strings.Contains(r, "applications: /Applications/Exodus.app") {
		t.Errorf("exodus skip = %q", r)
	}
	if r := skipReason(plan, "electrum"); !strings.Contains(r, "couldn't check") {
		t.Errorf("electrum skip = %q", r)
	}
	if r := skipReason(plan, "edge"); !strings.Contains(r, "data directory exists") {
		t.Errorf("edge skip = %q", r)
	}
}

// ADR 0007 rule 4: only inside the home directory.
func TestRule4OnlyInsideHome(t *testing.T) {
	for name, mutate := range map[string]func(*Decoy){
		"absolute root":  func(d *Decoy) { d.Roots = []string{"/etc"} },
		"escaping root":  func(d *Decoy) { d.Roots = []string{"../other-user"} },
		"unclean root":   func(d *Decoy) { d.Roots = []string{".ssh/../.aws"} },
		"home itself":    func(d *Decoy) { d.Roots = []string{"."}; d.Generate = fileGen("x") },
		"escaping file":  func(d *Decoy) { d.Generate = fileGen("../../etc/passwd") },
		"absolute file":  func(d *Decoy) { d.Generate = fileGen("/etc/passwd") },
		"backslash file": func(d *Decoy) { d.Generate = fileGen(`..\x`) },
	} {
		t.Run(name, func(t *testing.T) {
			p, _ := newPlanner(t)
			p.Categories = []config.Category{config.CategoryAWS}
			mutate(&p.Catalog[2].Decoys[0])
			plan := mustPlan(t, p)
			if len(plan.Items) != 0 {
				t.Errorf("planned %+v", plan.Items)
			}
			if r := skipReason(plan, "aws-credentials"); !strings.Contains(r, "home") && !strings.Contains(r, "path") {
				t.Errorf("skip reason = %q", r)
			}
		})
	}
}

// Symlinks found at planning time disqualify a location (the writer checks
// again at write time, with O_NOFOLLOW).
func TestPlanRefusesSymlinkedComponents(t *testing.T) {
	p, home := newPlanner(t)
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(home, ".aws")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(home, "Developer")); err != nil {
		t.Fatal(err)
	}
	plan := mustPlan(t, p)
	if _, ok := planned(plan)["aws-credentials"]; ok {
		t.Error("planned through a symlinked .aws")
	}
	if r := skipReason(plan, "aws-credentials"); !strings.Contains(r, "symbolic link") {
		t.Errorf("aws skip = %q", r)
	}
	if r := skipReason(plan, "dotenv"); !strings.Contains(r, "no usable") {
		t.Errorf("a symlinked ~/Developer must not count as an existing root: %q", r)
	}
}

func TestPlanRootMustExist(t *testing.T) {
	p, home := newPlanner(t)
	p.Categories = []config.Category{config.CategoryEnv}
	if r := skipReason(mustPlan(t, p), "dotenv"); !strings.Contains(r, "no usable") {
		t.Errorf("no candidate roots: %q", r)
	}
	if err := os.WriteFile(filepath.Join(home, "Developer"), nil, 0o600); err != nil { // a file, not a folder
		t.Fatal(err)
	}
	mkdir(t, filepath.Join(home, "Projects"))
	if it := planned(mustPlan(t, p))["dotenv"]; it.Root != "Projects" {
		t.Errorf("root = %q, want Projects (Developer is a file)", it.Root)
	}
}

// A later candidate root is used when the first would overwrite.
func TestPlanTriesNextRoot(t *testing.T) {
	p, home := newPlanner(t)
	p.Categories = []config.Category{config.CategoryEnv}
	mkdir(t, filepath.Join(home, "Developer", "billing-api"))
	if err := os.WriteFile(filepath.Join(home, "Developer", "billing-api", ".env"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	mkdir(t, filepath.Join(home, "Projects"))
	if it := planned(mustPlan(t, p))["dotenv"]; it.Root != "Projects" {
		t.Errorf("root = %q, want Projects", it.Root)
	}
}

func TestPlanGeneratorError(t *testing.T) {
	p, _ := newPlanner(t)
	p.Categories = []config.Category{config.CategoryAWS}
	p.Catalog[2].Decoys[0].Generate = func(*rand.Rand, time.Time) ([]File, error) { return nil, errors.New("boom") }
	if r := skipReason(mustPlan(t, p), "aws-credentials"); !strings.Contains(r, "boom") {
		t.Errorf("skip = %q", r)
	}
}

func TestPlanPickOneVaries(t *testing.T) {
	seen := map[string]bool{}
	for i := range 40 {
		p, _ := newPlanner(t)
		p.Categories = []config.Category{config.CategoryBrowser}
		p.Rand = NewSeededRand([32]byte{byte(i)})
		for _, it := range mustPlan(t, p).Items {
			seen[it.Decoy] = true
		}
	}
	if len(seen) != 3 {
		t.Errorf("PickOne chose only %v over 40 installs", seen)
	}
}

func TestPlannerConfigErrors(t *testing.T) {
	for name, mutate := range map[string]func(*Planner){
		"relative home": func(p *Planner) { p.Home = "home" },
		"no detector":   func(p *Planner) { p.Detector = nil },
		"no rand":       func(p *Planner) { p.Rand = nil },
		"no time":       func(p *Planner) { p.Now = time.Time{} },
	} {
		p, _ := newPlanner(t)
		mutate(&p)
		if _, err := p.Plan(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	p, home := newPlanner(t)
	p.Home = filepath.Join(home, "missing")
	if _, err := p.Plan(); err == nil {
		t.Error("missing home accepted")
	}
}

func TestPlannerUsesRealCatalogByDefault(t *testing.T) {
	p, _ := newPlanner(t)
	p.Catalog = nil
	plan := mustPlan(t, p)
	// Every decoy in the real catalog is either planned or skipped with a
	// reason: none silently disappears.
	accounted := map[string]bool{}
	for _, it := range plan.Items {
		accounted[it.Decoy] = true
	}
	for _, s := range plan.Skips {
		if s.Reason == "" {
			t.Errorf("%s skipped without a reason", s.Decoy)
		}
		accounted[s.Decoy] = true
	}
	for _, c := range Catalog() {
		for _, d := range c.Decoys {
			if !accounted[d.Name] {
				t.Errorf("%s neither planned nor skipped", d.Name)
			}
		}
	}
}
