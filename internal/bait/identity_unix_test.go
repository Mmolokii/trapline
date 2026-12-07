//go:build unix

package bait

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Mmolokii/trapline/internal/config"
)

// plantSSHAndAWS plants two decoys and returns the environment.
func plantSSHAndAWS(t *testing.T) *opsEnv {
	t.Helper()
	e := newOpsEnv(t)
	e.p.Categories = []config.Category{config.CategoryAWS, config.CategorySSH}
	if _, err := Plant(e.p, e.w, &e.m, e.save); err != nil {
		t.Fatal(err)
	}
	return e
}

// editEntries rewrites every manifest entry, as a restart (or an older
// manifest) would present it.
func (e *opsEnv) editEntries(f func(*Entry)) {
	for i := range e.m.Baits {
		for j := range e.m.Baits[i].Entries {
			f(&e.m.Baits[i].Entries[j])
		}
	}
}

func (e *opsEnv) abs(rel string) string { return filepath.Join(e.home, filepath.FromSlash(rel)) }

func (e *opsEnv) firstFile(t *testing.T, prefix string) string {
	t.Helper()
	for _, en := range e.m.Entries() {
		if !en.Dir && strings.HasPrefix(en.Path, prefix) {
			return en.Path
		}
	}
	t.Fatalf("no file under %s in %+v", prefix, e.m.Entries())
	return ""
}

// macOS renumbers volumes across restarts (#91): with every recorded device
// number wrong, Trapline still recognises its files, and remove deletes them
// all and clears the manifest.
func TestIdentitySurvivesAChangedDeviceNumber(t *testing.T) {
	e := plantSSHAndAWS(t)
	e.editEntries(func(en *Entry) { en.Dev++ })
	for _, c := range e.w.Check(e.m.Entries()) {
		if c.State != Intact {
			t.Errorf("%s: %s %v after the device number changed", c.Entry.Path, c.State, c.Err)
		}
	}
	rep, err := RemoveAll(e.w, &e.m, e.save)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rep.Results {
		if r.Outcome != Removed {
			t.Errorf("%s: %s %v", r.Entry.Path, r.Outcome, r.Err)
		}
	}
	if len(rep.Residue) != 0 || len(e.m.Baits) != 0 {
		t.Errorf("residue %+v, manifest %+v", rep.Residue, e.m)
	}
	if got := listTree(t, e.home); len(got) != 1 || got[0] != "Projects" {
		t.Errorf("left on disk: %v", got)
	}
}

// Check reports the device number the entry is on now, for the matcher.
func TestCheckReportsTheCurrentDeviceNumber(t *testing.T) {
	e := plantSSHAndAWS(t)
	want := map[string]uint64{}
	for _, en := range e.m.Entries() {
		want[en.Path] = en.Dev
	}
	e.editEntries(func(en *Entry) { en.Dev += 7 })
	for _, c := range e.w.Check(e.m.Entries()) {
		if c.Dev != want[c.Entry.Path] {
			t.Errorf("%s: Dev %d, want %d", c.Entry.Path, c.Dev, want[c.Entry.Path])
		}
	}
}

// A file at the same path with another inode isn't Trapline's, whatever the
// device number says: it's left alone, and remove forgets the entry.
func TestRemoveLeavesAReplacementAfterADeviceChange(t *testing.T) {
	e := plantSSHAndAWS(t)
	key := e.firstFile(t, ".ssh/")
	must(t, os.Remove(e.abs(key)))
	must(t, os.WriteFile(e.abs(key), []byte("their key"), 0o600))
	e.editEntries(func(en *Entry) { en.Dev++ })
	assertLeftAlone(t, e, key, "their key")
}

// The same inode with another birth time is a reused inode: someone else's
// file, left alone.
func TestRemoveLeavesAReusedInode(t *testing.T) {
	e := plantSSHAndAWS(t)
	key := e.firstFile(t, ".ssh/")
	before, err := os.ReadFile(e.abs(key))
	must(t, err)
	e.editEntries(func(en *Entry) {
		if en.Path == key {
			en.Birth++
		}
	})
	assertLeftAlone(t, e, key, string(before))
}

func assertLeftAlone(t *testing.T, e *opsEnv, rel, content string) {
	t.Helper()
	for _, c := range e.w.Check(e.m.Entries()) {
		if c.Entry.Path == rel && c.State != Replaced {
			t.Errorf("%s: %s, want replaced", rel, c.State)
		}
	}
	rep, err := RemoveAll(e.w, &e.m, e.save)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rep.Results {
		if r.Entry.Path == rel && r.Outcome != Changed {
			t.Errorf("%s: %s, want changed", rel, r.Outcome)
		}
	}
	if got, err := os.ReadFile(e.abs(rel)); err != nil || string(got) != content {
		t.Errorf("removed or changed a file that isn't ours: %q %v", got, err)
	}
	for _, en := range e.m.Entries() {
		if en.Path == rel {
			t.Errorf("a verified replacement stays in the manifest: %+v", en)
		}
	}
}

// A manifest written before #91 has no birth times. Its entries are still
// recognised after a device change: directories by inode, files by inode and
// content hash. A file whose inode matches but whose content doesn't can't be
// told apart from a reused inode, so it's left alone and kept in the
// manifest, never forgotten.
func TestManifestsWithoutBirthTimesStillWork(t *testing.T) {
	e := plantSSHAndAWS(t)
	e.editEntries(func(en *Entry) { en.Dev++; en.Birth = 0 })
	aws := e.firstFile(t, ".aws/")
	f, err := os.OpenFile(e.abs(aws), os.O_APPEND|os.O_WRONLY, 0)
	must(t, err)
	_, _ = f.WriteString("edited\n")
	must(t, f.Close())

	for _, c := range e.w.Check(e.m.Entries()) {
		want := Intact
		if c.Entry.Path == aws {
			want = Unverified
		}
		if c.State != want {
			t.Errorf("%s: %s, want %s", c.Entry.Path, c.State, want)
		}
	}
	rep, err := RemoveAll(e.w, &e.m, e.save)
	if err != nil {
		t.Fatal(err)
	}
	outcomes := map[string]Outcome{}
	for _, r := range rep.Results {
		outcomes[r.Entry.Path] = r.Outcome
	}
	if outcomes[aws] != NotVerified || outcomes[".aws"] != NotEmpty {
		t.Errorf("outcomes %v", outcomes)
	}
	if _, err := os.Lstat(e.abs(aws)); err != nil {
		t.Errorf("deleted a file it couldn't verify: %v", err)
	}
	for p, o := range outcomes {
		if p != aws && p != ".aws" && o != Removed {
			t.Errorf("%s: %s, want removed", p, o)
		}
	}
	kept := map[string]bool{}
	for _, en := range e.m.Entries() {
		kept[en.Path] = true
	}
	if len(kept) != 2 || !kept[aws] || !kept[".aws"] {
		t.Errorf("manifest kept %v, want the unverified file and its folder", kept)
	}
	if len(rep.Residue) != 2 {
		t.Errorf("residue %+v", rep.Residue)
	}
}

// Remove of a legacy file needs its content to match, and reports a read
// failure instead of guessing.
func TestRemoveLegacyFileReadFailure(t *testing.T) {
	e := plantSSHAndAWS(t)
	e.editEntries(func(en *Entry) { en.Birth = 0 })
	aws := e.firstFile(t, ".aws/")
	must(t, os.Chmod(e.abs(aws), 0))
	if os.Getuid() == 0 {
		t.Skip("root reads a mode 0 file")
	}
	for _, r := range e.w.Remove(e.m.Entries()) {
		if r.Entry.Path == aws && (r.Outcome != Failed || r.Err == nil) {
			t.Errorf("%s: %s %v, want failed", aws, r.Outcome, r.Err)
		}
	}
	if _, err := os.Lstat(e.abs(aws)); errors.Is(err, os.ErrNotExist) {
		t.Error("deleted a file it couldn't read")
	}
}
