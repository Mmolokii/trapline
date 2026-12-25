//go:build unix

package bait

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Mmolokii/trapline/internal/config"
)

type opsEnv struct {
	p            Planner
	w            Writer
	home, mpath  string
	m            Manifest
	saves        int
	failSaveFrom int
}

func newOpsEnv(t *testing.T) *opsEnv {
	t.Helper()
	p, home := newPlanner(t)
	mkdir(t, filepath.Join(home, "Projects"))
	return &opsEnv{
		p: p, w: Writer{Home: home, UID: os.Getuid(), GID: os.Getgid()},
		home: home, mpath: filepath.Join(t.TempDir(), "state", "manifest.json"), m: Manifest{V: 1},
	}
}

func (e *opsEnv) save(m Manifest) error {
	e.saves++
	if e.failSaveFrom > 0 && e.saves >= e.failSaveFrom {
		return errors.New("disk full")
	}
	return m.Save(e.mpath)
}

func TestPlantRecordsEverythingAndIsIdempotent(t *testing.T) {
	e := newOpsEnv(t)
	res, err := Plant(e.p, e.w, &e.m, e.save)
	if err != nil || len(res.Failures) != 0 {
		t.Fatalf("Plant: %v %+v", err, res.Failures)
	}
	if len(res.Planted) != 6 { // exodus, electrum, one browser, aws, ssh, dotenv
		t.Fatalf("planted %d decoys: %+v", len(res.Planted), res.Planted)
	}
	// Every path on disk under home (except the pre-existing Projects) is in
	// the manifest, and vice versa.
	var recorded []string
	for _, en := range e.m.Entries() {
		recorded = append(recorded, filepath.FromSlash(en.Path))
	}
	slices.Sort(recorded)
	onDisk := slices.DeleteFunc(listTree(t, e.home), func(p string) bool { return p == "Projects" })
	if !slices.Equal(recorded, onDisk) {
		t.Errorf("manifest and disk differ:\nmanifest %v\ndisk     %v", recorded, onDisk)
	}
	loaded, err := LoadManifest(e.mpath, os.Getuid())
	if err != nil || len(loaded.Baits) != 6 || loaded.Home != e.home || loaded.UID != os.Getuid() {
		t.Fatalf("saved manifest: %+v, %v", loaded, err)
	}

	// Again: nothing new, nothing changed.
	before := listTree(t, e.home)
	e.p.Rand = NewSeededRand([32]byte{99}) // a different browser would be picked if PickOne weren't respected
	res2, err := Plant(e.p, e.w, &loaded, e.save)
	if err != nil || len(res2.Planted) != 0 || len(res2.Failures) != 0 {
		t.Fatalf("second plant: %v planted %+v failures %+v", err, res2.Planted, res2.Failures)
	}
	for _, s := range res2.Skips {
		if !strings.Contains(s.Reason, "already planted") && !strings.Contains(s.Reason, "no generator") {
			t.Errorf("second plant skipped %s for %q", s.Decoy, s.Reason)
		}
	}
	if after := listTree(t, e.home); !slices.Equal(before, after) {
		t.Errorf("second plant changed the home directory")
	}
}

func TestPlantThenRemoveLeavesNothing(t *testing.T) {
	e := newOpsEnv(t)
	before := listTree(t, e.home)
	if _, err := Plant(e.p, e.w, &e.m, e.save); err != nil {
		t.Fatal(err)
	}
	for _, c := range e.w.Check(e.m.Entries()) {
		if c.State != Intact {
			t.Errorf("self-check %s: %s %v", c.Entry.Path, c.State, c.Err)
		}
	}
	rep, err := RemoveAll(e.w, &e.m, e.save)
	if err != nil || len(rep.Residue) != 0 {
		t.Fatalf("remove: %v residue %+v", err, rep.Residue)
	}
	if after := listTree(t, e.home); !slices.Equal(before, after) {
		t.Errorf("residue:\nbefore %v\nafter  %v", before, after)
	}
	if len(e.m.Baits) != 0 || e.m.Home != "" {
		t.Errorf("manifest after remove = %+v", e.m)
	}
	loaded, _ := LoadManifest(e.mpath, os.Getuid())
	if len(loaded.Baits) != 0 {
		t.Errorf("saved manifest still lists %d baits", len(loaded.Baits))
	}
	// Planting again after a full remove works.
	if res, err := Plant(e.p, e.w, &e.m, e.save); err != nil || len(res.Planted) == 0 {
		t.Errorf("replant: %v %+v", err, res)
	}
}

func TestRemoveReportsResidueAndKeepsItInTheManifest(t *testing.T) {
	e := newOpsEnv(t)
	e.p.Categories = []config.Category{config.CategorySSH}
	if _, err := Plant(e.p, e.w, &e.m, e.save); err != nil {
		t.Fatal(err)
	}
	// The user drops their own file into the .ssh directory we created.
	must(t, os.WriteFile(filepath.Join(e.home, ".ssh", "mine"), nil, 0o600))
	rep, err := RemoveAll(e.w, &e.m, e.save)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Residue) != 1 || rep.Residue[0].Entry.Path != ".ssh" || !rep.Residue[0].Entry.Dir {
		t.Fatalf("residue = %+v", rep.Residue)
	}
	if len(e.m.Baits) != 1 || len(e.m.Baits[0].Entries) != 1 || e.m.Home == "" {
		t.Errorf("manifest should keep just the directory: %+v", e.m)
	}
	// Once the user's file is gone, a second remove finishes the job.
	must(t, os.Remove(filepath.Join(e.home, ".ssh", "mine")))
	rep, err = RemoveAll(e.w, &e.m, e.save)
	if err != nil || len(rep.Residue) != 0 || len(listTree(t, e.home)) != 1 {
		t.Errorf("second remove: %v %+v %v", err, rep.Residue, listTree(t, e.home))
	}
}

func TestSelfCheckStates(t *testing.T) {
	e := newOpsEnv(t)
	e.p.Categories = []config.Category{config.CategoryAWS, config.CategorySSH}
	e.p.Catalog[3].Decoys[0].Generate = fileGen("id_ed25519_github_old", "id_ed25519_github_old.pub")
	if _, err := Plant(e.p, e.w, &e.m, e.save); err != nil {
		t.Fatal(err)
	}
	var aws, key, pub string
	for _, en := range e.m.Entries() {
		switch {
		case strings.HasPrefix(en.Path, ".aws/"):
			aws = en.Path
		case strings.HasSuffix(en.Path, ".pub"):
			pub = en.Path
		case strings.HasPrefix(en.Path, ".ssh/"):
			key = en.Path
		}
	}
	if aws == "" || key == "" || pub == "" {
		t.Fatalf("entries: %+v", e.m.Entries())
	}
	abs := func(p string) string { return filepath.Join(e.home, filepath.FromSlash(p)) }
	f, err := os.OpenFile(abs(aws), os.O_APPEND|os.O_WRONLY, 0)
	must(t, err)
	_, _ = f.WriteString("tampered\n")
	must(t, f.Close())
	must(t, os.Remove(abs(key)))
	must(t, os.Remove(abs(pub)))
	must(t, os.WriteFile(abs(pub), []byte("someone else's"), 0o644))

	states := map[string]State{}
	for _, c := range e.w.Check(e.m.Entries()) {
		states[c.Entry.Path] = c.State
	}
	want := map[string]State{".aws": Intact, aws: Modified, ".ssh": Intact, key: Absent, pub: Replaced}
	for p, s := range want {
		if states[p] != s {
			t.Errorf("%s: %s, want %s", p, states[p], s)
		}
	}
	// A modified bait is still ours: remove deletes it; the replaced .pub
	// isn't ours and stays.
	rep, err := RemoveAll(e.w, &e.m, e.save)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(abs(aws)); !errors.Is(err, os.ErrNotExist) {
		t.Error("modified bait not removed")
	}
	if got, _ := os.ReadFile(abs(pub)); string(got) != "someone else's" {
		t.Error("removed a file that wasn't ours")
	}
	if len(rep.Residue) != 1 || rep.Residue[0].Entry.Path != ".ssh" {
		t.Errorf("residue = %+v (the .ssh dir holds the user's .pub)", rep.Residue)
	}
}

func TestPlantRefusesAnotherUsersManifest(t *testing.T) {
	e := newOpsEnv(t)
	e.m.Home = "/Users/someone-else"
	if _, err := Plant(e.p, e.w, &e.m, e.save); err == nil || !strings.Contains(err.Error(), "remove") {
		t.Errorf("err = %v", err)
	}
	if _, err := RemoveAll(e.w, &e.m, e.save); err == nil {
		t.Error("removed another user's baits")
	}
	e.m.Home = ""
	e.w.Home = "/elsewhere"
	if _, err := Plant(e.p, e.w, &e.m, e.save); err == nil {
		t.Error("planner and writer homes differ, accepted")
	}
}

func TestPlantRollsBackWhenTheManifestCantBeSaved(t *testing.T) {
	e := newOpsEnv(t)
	e.failSaveFrom = 2
	before := listTree(t, e.home)
	res, err := Plant(e.p, e.w, &e.m, e.save)
	if err == nil || !strings.Contains(err.Error(), "removed again") {
		t.Fatalf("err = %v", err)
	}
	if len(res.Planted) != 1 || len(e.m.Baits) != 1 {
		t.Fatalf("planted %d, manifest %d", len(res.Planted), len(e.m.Baits))
	}
	// Only the first decoy (saved) is on disk; the second was rolled back.
	var recorded []string
	for _, en := range e.m.Entries() {
		recorded = append(recorded, filepath.FromSlash(en.Path))
	}
	recorded = append(recorded, before...)
	slices.Sort(recorded)
	if got := listTree(t, e.home); !slices.Equal(got, recorded) {
		t.Errorf("disk %v, want %v", got, recorded)
	}
}

func TestPlantReportsWriterFailures(t *testing.T) {
	e := newOpsEnv(t)
	e.p.Categories = []config.Category{config.CategoryAWS}
	e.w.UID = os.Getuid() + 1 // home not owned by this "user": every write fails
	res, err := Plant(e.p, e.w, &e.m, e.save)
	if err != nil || len(res.Failures) != 1 || len(res.Planted) != 0 || e.saves != 0 {
		t.Errorf("err %v, result %+v, saves %d", err, res, e.saves)
	}
}

func TestPlantPlannerError(t *testing.T) {
	e := newOpsEnv(t)
	e.p.Rand = nil
	if _, err := Plant(e.p, e.w, &e.m, e.save); err == nil {
		t.Error("planner error swallowed")
	}
}

func TestRemoveEmptyManifestDoesNothing(t *testing.T) {
	e := newOpsEnv(t)
	rep, err := RemoveAll(e.w, &e.m, e.save)
	if err != nil || len(rep.Results) != 0 || e.saves != 0 {
		t.Errorf("%v %+v saves %d", err, rep, e.saves)
	}
}

func TestManifestLoadAndSave(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "m.json")
	m, err := LoadManifest(p, os.Getuid())
	if err != nil || m.V != 1 || len(m.Baits) != 0 {
		t.Fatalf("missing manifest: %+v %v", m, err)
	}
	m.Home = "/Users/x"
	m.Baits = []Planted{{Category: config.CategorySSH, Decoy: "ssh-key", Root: ".ssh", Entries: []Entry{{Path: ".ssh/k", Inode: 7}}}}
	must(t, m.Save(p))
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	got, err := LoadManifest(p, os.Getuid())
	if err != nil || !got.Has("ssh-key") || got.Has("dotenv") || got.Entries()[0].Inode != 7 {
		t.Errorf("round trip: %+v %v", got, err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".manifest-*")); len(left) != 0 {
		t.Errorf("temp files left: %v", left)
	}
}

func TestManifestLoadRefusesUntrusted(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "m.json")
	must(t, Manifest{}.Save(good))

	if _, err := LoadManifest(good, os.Getuid()+1); !errors.Is(err, ErrUntrustedManifest) {
		t.Errorf("wrong owner: %v", err)
	}
	must(t, os.Chmod(good, 0o644))
	if _, err := LoadManifest(good, os.Getuid()); !errors.Is(err, ErrUntrustedManifest) {
		t.Errorf("readable by others: %v", err)
	}
	must(t, os.Chmod(good, 0o600))
	link := filepath.Join(dir, "link.json")
	must(t, os.Symlink(good, link))
	if _, err := LoadManifest(link, os.Getuid()); !errors.Is(err, ErrUntrustedManifest) {
		t.Errorf("symlink: %v", err)
	}
	if _, err := LoadManifest(dir, os.Getuid()); err == nil {
		t.Error("directory accepted")
	}
}

func TestManifestLoadRejectsBadContent(t *testing.T) {
	for name, content := range map[string]string{
		"not json":      "{",
		"unknown field": `{"v":1,"baits":[],"extra":true}`,
		"wrong version": `{"v":2,"baits":[]}`,
	} {
		p := filepath.Join(t.TempDir(), "m.json")
		must(t, os.WriteFile(p, []byte(content), 0o600))
		if _, err := LoadManifest(p, os.Getuid()); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	p := filepath.Join(t.TempDir(), "m.json")
	must(t, os.WriteFile(p, make([]byte, manifestMaxSize+1), 0o600))
	if _, err := LoadManifest(p, os.Getuid()); err == nil {
		t.Error("oversized manifest accepted")
	}
}

func TestManifestSaveErrors(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f")
	must(t, os.WriteFile(file, nil, 0o600))
	if err := (Manifest{}).Save(filepath.Join(file, "m.json")); err == nil {
		t.Error("saved below a file")
	}
}

func TestStateAndOutcomeStrings(t *testing.T) {
	for s, want := range map[State]string{Intact: "intact", Modified: "modified", Absent: "missing", Replaced: "replaced", Unchecked: "unchecked", Unverified: "unverified"} {
		if s.String() != want {
			t.Errorf("%d = %q", s, s.String())
		}
	}
	if !Intact.Ours() || !Modified.Ours() || Absent.Ours() || Replaced.Ours() || Unverified.Ours() {
		t.Error("Ours")
	}
	if !Unchecked.Unresolved() || !Unverified.Unresolved() || Replaced.Unresolved() || Absent.Unresolved() {
		t.Error("Unresolved")
	}
	if NotVerified.String() != "unverified" {
		t.Errorf("NotVerified = %q", NotVerified)
	}
	b, _ := json.Marshal(Entry{Path: "a", Dir: true})
	if string(b) != `{"path":"a","dir":true,"dev":0,"inode":0}` {
		t.Errorf("entry JSON = %s", b)
	}
}

func TestCheckBadHomeAndPath(t *testing.T) {
	w := Writer{Home: filepath.Join(t.TempDir(), "gone")}
	if r := w.Check([]Entry{{Path: "x"}}); r[0].State != Unchecked || r[0].Err == nil {
		t.Errorf("%+v", r)
	}
	w, _ = newWriter(t)
	if r := w.Check([]Entry{{Path: "../x"}}); r[0].State != Unchecked {
		t.Errorf("%+v", r)
	}
	if r := w.Check([]Entry{{Path: "no/such/dir/file"}}); r[0].State != Absent {
		t.Errorf("%+v", r)
	}
}

// TestPlantRecordsRollbackLeftovers is #79: what a failed rollback leaves is
// recorded (incomplete) so remove can delete it later, and the failure says
// what was left.
func TestPlantRecordsRollbackLeftovers(t *testing.T) {
	e := newOpsEnv(t)
	must(t, os.MkdirAll(filepath.Join(e.home, ".aws"), 0o755))
	// A group-writable folder: the planner allows it, the writer refuses it,
	// so the failure happens mid-write, after .aws/sub was created.
	must(t, os.Mkdir(filepath.Join(e.home, ".aws", "x"), 0o755))
	must(t, os.Chmod(filepath.Join(e.home, ".aws", "x"), 0o775))
	cat := []Category{{Name: config.CategoryAWS, Severity: SeverityFreeze, Pick: PickAll, Decoys: []Decoy{
		{Name: "two", Roots: []string{".aws"}, Generate: fileGen("sub/a", "x/b")},
	}}}
	p := e.p
	p.Catalog = cat
	p.Categories = []config.Category{config.CategoryAWS}
	beforeRollback = func() { must(t, os.WriteFile(filepath.Join(e.home, ".aws", "sub", "user-file"), []byte("x"), 0o600)) }
	t.Cleanup(func() { beforeRollback = nil })

	var m Manifest
	res, err := Plant(p, e.w, &m, e.save)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Failures) != 1 || len(res.Failures[0].Left) != 1 || res.Failures[0].Left[0].Path != ".aws/sub" {
		t.Fatalf("failures %+v", res.Failures)
	}
	if len(m.Baits) != 1 || !m.Baits[0].Incomplete || len(m.Baits[0].Entries) != 1 {
		t.Fatalf("manifest %+v: the leftover must be recorded, marked incomplete", m.Baits)
	}
	if e.saves == 0 {
		t.Error("the manifest with the leftover was never saved")
	}
	// Once the user's file is gone, remove deletes the leftover.
	must(t, os.Remove(filepath.Join(e.home, ".aws", "sub", "user-file")))
	rep, err := RemoveAll(e.w, &m, e.save)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Residue) != 0 || len(m.Baits) != 0 {
		t.Errorf("residue %+v, manifest %+v", rep.Residue, m.Baits)
	}
	if _, err := os.Stat(filepath.Join(e.home, ".aws", "sub")); !os.IsNotExist(err) {
		t.Errorf(".aws/sub still there: %v", err)
	}
}

// TestPlantReportsLeftoversWhenTheManifestCantBeSaved is #79's other path:
// the manifest save fails and removing the decoy again leaves something.
func TestPlantReportsLeftoversWhenTheManifestCantBeSaved(t *testing.T) {
	e := newOpsEnv(t)
	cat := []Category{{Name: config.CategoryAWS, Severity: SeverityFreeze, Pick: PickAll, Decoys: []Decoy{
		{Name: "one", Roots: []string{".aws"}, Generate: fileGen("sub/a")},
	}}}
	p := e.p
	p.Catalog = cat
	p.Categories = []config.Category{config.CategoryAWS}
	failingSave := func(Manifest) error {
		must(t, os.WriteFile(filepath.Join(e.home, ".aws", "sub", "user-file"), []byte("x"), 0o600))
		return errors.New("disk full")
	}
	var m Manifest
	_, err := Plant(p, e.w, &m, failingSave)
	var rb *RollbackError
	if !errors.As(err, &rb) {
		t.Fatalf("got %v, want a RollbackError", err)
	}
	if !strings.Contains(err.Error(), "disk full") || !strings.Contains(err.Error(), "~/.aws/sub/") {
		t.Errorf("error %q should give the cause and the leftover", err)
	}
	if _, err := os.Stat(filepath.Join(e.home, ".aws", "sub", "a")); !os.IsNotExist(err) {
		t.Errorf("the bait file must still be removed: %v", err)
	}
}
