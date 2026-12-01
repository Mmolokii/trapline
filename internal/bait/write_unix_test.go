//go:build unix

package bait

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Mmolokii/trapline/internal/config"
)

// listTree returns every path under root, relative to it, sorted. Used to
// prove nothing is left behind and nothing was written outside.
func listTree(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p != root {
			rel, _ := filepath.Rel(root, p)
			out = append(out, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return out
}

func newWriter(t *testing.T) (Writer, string) {
	t.Helper()
	home := t.TempDir()
	return Writer{Home: home, UID: os.Getuid(), GID: os.Getgid()}, home
}

func item(root string, mode fs.FileMode, paths ...string) Item {
	files, _ := fileGen(paths...)(NewSeededRand([32]byte{3}), testNow)
	return Item{Category: config.CategoryWallet, Decoy: "test", Root: root, DirMode: mode, Files: files}
}

func TestWriteCreatesFilesAndDirs(t *testing.T) {
	w, home := newWriter(t)
	mkdir(t, filepath.Join(home, "Library"))
	it := item("Library/Application Support/Exodus", 0o755, "exodus.wallet/seed.seco", "exodus.wallet/info.seco")
	entries, err := w.Write(it)
	if err != nil {
		t.Fatal(err)
	}
	// Created directories and files are recorded, in creation order; the
	// existing ~/Library is not.
	var paths []string
	for _, e := range entries {
		paths = append(paths, e.Path)
	}
	want := []string{
		"Library/Application Support",
		"Library/Application Support/Exodus",
		"Library/Application Support/Exodus/exodus.wallet",
		"Library/Application Support/Exodus/exodus.wallet/seed.seco",
		"Library/Application Support/Exodus/exodus.wallet/info.seco",
	}
	if !slices.Equal(paths, want) {
		t.Fatalf("entries = %v\nwant      %v", paths, want)
	}
	for _, e := range entries {
		p := filepath.Join(home, filepath.FromSlash(e.Path))
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		st := fi.Sys().(*syscall.Stat_t)
		if int(st.Uid) != w.UID || st.Ino != e.Inode || uint64(uint32(st.Dev)) != e.Dev {
			t.Errorf("%s: uid %d ino %d dev %d; entry %+v", e.Path, st.Uid, st.Ino, st.Dev, e)
		}
		if e.Dir != fi.IsDir() {
			t.Errorf("%s: Dir = %v", e.Path, e.Dir)
		}
		if e.Dir {
			if fi.Mode().Perm() != 0o755 {
				t.Errorf("%s: dir mode %v", e.Path, fi.Mode().Perm())
			}
			// Directory times are back-dated too, so a fresh directory
			// doesn't date the bait.
			if age := testNow.Sub(fi.ModTime()); age < MinAge {
				t.Errorf("%s: dir mtime %v not back-dated", e.Path, fi.ModTime())
			}
			continue
		}
		var f File
		for _, g := range it.Files {
			if strings.HasSuffix(e.Path, g.Path) {
				f = g
			}
		}
		got, _ := os.ReadFile(p)
		sum := sha256.Sum256(got)
		if !bytes.Equal(got, f.Content) || e.SHA256 != hex.EncodeToString(sum[:]) {
			t.Errorf("%s: content or hash wrong", e.Path)
		}
		if fi.Mode().Perm() != f.Mode {
			t.Errorf("%s: mode %v, want %v", e.Path, fi.Mode().Perm(), f.Mode)
		}
		if !fi.ModTime().Equal(f.ModTime) {
			t.Errorf("%s: mtime %v, want %v (nanoseconds kept)", e.Path, fi.ModTime(), f.ModTime)
		}
	}
}

func TestWriteDirModeIgnoresUmask(t *testing.T) {
	w, home := newWriter(t)
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	if _, err := w.Write(item(".aws", 0o755, "credentials.bak")); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(filepath.Join(home, ".aws"))
	if fi.Mode().Perm() != 0o755 {
		t.Errorf("dir mode %v under umask 077", fi.Mode().Perm())
	}
}

// ADR 0007 rule 1 at write time: a file that appeared after planning is never
// overwritten, and the decoy's other files and directories are rolled back.
func TestWriteNeverOverwritesAndRollsBack(t *testing.T) {
	w, home := newWriter(t)
	mkdir(t, filepath.Join(home, ".electrum", "wallets"))
	victim := filepath.Join(home, ".electrum", "wallets", "z_wallet")
	if err := os.WriteFile(victim, []byte("real data"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := listTree(t, home)
	it := item(".electrum", 0o700, "new/a", "wallets/z_wallet")
	if _, err := w.Write(it); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Fatalf("err = %v, want an exists error", err)
	}
	if got, _ := os.ReadFile(victim); string(got) != "real data" {
		t.Error("existing file was changed")
	}
	if after := listTree(t, home); !slices.Equal(before, after) {
		t.Errorf("rollback left residue:\nbefore %v\nafter  %v", before, after)
	}
}

// Threat model T7: an attacker who can write in the user's home plants a
// symlink so the root writer writes somewhere else. Nothing may be written
// outside the home directory, whatever the symlink points at.
func TestWriteRefusesSymlinks(t *testing.T) {
	cases := map[string]func(home, outside string) Item{
		"root is a symlink": func(home, outside string) Item {
			must(t, os.Symlink(outside, filepath.Join(home, ".ssh")))
			return item(".ssh", 0o700, "id_ed25519_github_old")
		},
		"intermediate dir is a symlink": func(home, outside string) Item {
			must(t, os.Symlink(outside, filepath.Join(home, "Library")))
			return item("Library/Application Support/Exodus", 0o755, "exodus.wallet/seed.seco")
		},
		"target file is a dangling symlink": func(home, outside string) Item {
			mkdir(t, filepath.Join(home, ".aws"))
			must(t, os.Symlink(filepath.Join(outside, "planted"), filepath.Join(home, ".aws", "credentials.bak")))
			return item(".aws", 0o755, "credentials.bak")
		},
		"subdirectory below the root is a symlink": func(home, outside string) Item {
			mkdir(t, filepath.Join(home, ".electrum"))
			must(t, os.Symlink(outside, filepath.Join(home, ".electrum", "wallets")))
			return item(".electrum", 0o700, "wallets/default_wallet")
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			w, home := newWriter(t)
			outside := t.TempDir()
			it := setup(home, outside)
			if _, err := w.Write(it); err == nil {
				t.Fatal("wrote through a symlink")
			}
			if got := listTree(t, outside); len(got) != 0 {
				t.Errorf("wrote outside the home directory: %v", got)
			}
		})
	}
}

// The planner checked a clean tree; the attacker swaps a directory for a
// symlink before the writer runs. The writer's own checks must catch it.
func TestWriteCatchesSymlinkSwappedInAfterPlanning(t *testing.T) {
	p, home := newPlanner(t)
	p.Categories = []config.Category{config.CategorySSH}
	mkdir(t, filepath.Join(home, ".ssh"))
	plan := mustPlan(t, p)
	if len(plan.Items) != 1 {
		t.Fatalf("plan = %+v", plan)
	}
	outside := t.TempDir()
	must(t, os.Remove(filepath.Join(home, ".ssh")))
	must(t, os.Symlink(outside, filepath.Join(home, ".ssh")))
	w := Writer{Home: home, UID: os.Getuid(), GID: os.Getgid()}
	if _, err := w.Write(plan.Items[0]); err == nil {
		t.Fatal("wrote through a symlink swapped in after planning")
	}
	if got := listTree(t, outside); len(got) != 0 {
		t.Errorf("wrote outside: %v", got)
	}
}

func TestWriteRefusesUnsafeHomeAndDirectories(t *testing.T) {
	t.Run("home is a symlink", func(t *testing.T) {
		real := t.TempDir()
		link := filepath.Join(t.TempDir(), "home")
		must(t, os.Symlink(real, link))
		w := Writer{Home: link, UID: os.Getuid(), GID: os.Getgid()}
		if _, err := w.Write(item(".aws", 0o755, "credentials.bak")); err == nil {
			t.Error("followed a symlinked home")
		}
		if got := listTree(t, real); len(got) != 0 {
			t.Errorf("wrote into the link target: %v", got)
		}
	})
	t.Run("home owned by someone else", func(t *testing.T) {
		w, _ := newWriter(t)
		w.UID = os.Getuid() + 1
		if _, err := w.Write(item(".aws", 0o755, "credentials.bak")); err == nil || !strings.Contains(err.Error(), "owned by") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("world-writable directory on the way", func(t *testing.T) {
		w, home := newWriter(t)
		mkdir(t, filepath.Join(home, "Library"))
		must(t, os.Chmod(filepath.Join(home, "Library"), 0o777))
		if _, err := w.Write(item("Library/Application Support/Exodus", 0o755, "a")); err == nil || !strings.Contains(err.Error(), "writable") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("relative home", func(t *testing.T) {
		w := Writer{Home: "home", UID: os.Getuid(), GID: os.Getgid()}
		if _, err := w.Write(item(".aws", 0o755, "a")); err == nil {
			t.Error("relative home accepted")
		}
	})
	t.Run("unclean paths", func(t *testing.T) {
		w, _ := newWriter(t)
		if _, err := w.Write(item("../x", 0o755, "a")); err == nil {
			t.Error("escaping root accepted")
		}
		if _, err := w.Write(item(".aws", 0o755, "../../x")); err == nil {
			t.Error("escaping file accepted")
		}
	})
	t.Run("deny-listed path", func(t *testing.T) {
		w, home := newWriter(t)
		if _, err := w.Write(item(".ssh", 0o700, "id_ed25519")); err == nil || !strings.Contains(err.Error(), "automatically") {
			t.Errorf("err = %v", err)
		}
		if got := listTree(t, home); len(got) != 0 {
			t.Errorf("wrote %v", got)
		}
	})
	t.Run("a file where a directory is needed", func(t *testing.T) {
		w, home := newWriter(t)
		must(t, os.WriteFile(filepath.Join(home, ".aws"), nil, 0o600))
		if _, err := w.Write(item(".aws", 0o755, "credentials.bak")); err == nil {
			t.Error("wrote below a file")
		}
	})
}

// ADR 0007 rule 5: removal deletes exactly what was created and leaves the
// home directory as it was.
func TestRemoveLeavesNoResidue(t *testing.T) {
	w, home := newWriter(t)
	mkdir(t, filepath.Join(home, "Library"))
	must(t, os.WriteFile(filepath.Join(home, "Library", "keep"), []byte("user file"), 0o600))
	before := listTree(t, home)
	var all []Entry
	for _, it := range []Item{
		item("Library/Application Support/Exodus", 0o755, "exodus.wallet/seed.seco", "exodus.wallet/info.seco"),
		item(".ssh", 0o700, "id_ed25519_github_old"),
	} {
		entries, err := w.Write(it)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, entries...)
	}
	results := w.Remove(all)
	for _, r := range results {
		if r.Outcome != Removed {
			t.Errorf("%s: %s %v", r.Entry.Path, r.Outcome, r.Err)
		}
	}
	if after := listTree(t, home); !slices.Equal(before, after) {
		t.Errorf("residue after remove:\nbefore %v\nafter  %v", before, after)
	}
	// Removing again finds nothing to do and no error.
	for _, r := range w.Remove(all) {
		if r.Outcome != Missing {
			t.Errorf("second remove: %s %s", r.Entry.Path, r.Outcome)
		}
	}
}

func TestRemoveLeavesWhatChanged(t *testing.T) {
	w, home := newWriter(t)
	entries, err := w.Write(item(".electrum", 0o700, "wallets/default_wallet", "wallets/other"))
	if err != nil {
		t.Fatal(err)
	}
	// The user replaced one file with their own (new inode) and added a file
	// to a directory we created.
	replaced := filepath.Join(home, ".electrum", "wallets", "default_wallet")
	must(t, os.Remove(replaced))
	must(t, os.WriteFile(replaced, []byte("their wallet"), 0o600))
	must(t, os.WriteFile(filepath.Join(home, ".electrum", "wallets", "theirs"), nil, 0o600))

	outcomes := map[string]Outcome{}
	for _, r := range w.Remove(entries) {
		outcomes[r.Entry.Path] = r.Outcome
	}
	want := map[string]Outcome{
		".electrum":                        NotEmpty,
		".electrum/wallets":                NotEmpty,
		".electrum/wallets/default_wallet": Changed,
		".electrum/wallets/other":          Removed,
	}
	for p, o := range want {
		if outcomes[p] != o {
			t.Errorf("%s: %s, want %s", p, outcomes[p], o)
		}
	}
	if got, _ := os.ReadFile(replaced); string(got) != "their wallet" {
		t.Error("removed a file that wasn't ours any more")
	}
}

// Remove never follows a symlink swapped in for a directory it created.
func TestRemoveDoesNotFollowSymlinks(t *testing.T) {
	w, home := newWriter(t)
	entries, err := w.Write(item(".aws", 0o755, "credentials.bak"))
	if err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	must(t, os.WriteFile(filepath.Join(outside, "credentials.bak"), []byte("outside"), 0o600))
	must(t, os.RemoveAll(filepath.Join(home, ".aws")))
	must(t, os.Symlink(outside, filepath.Join(home, ".aws")))
	results := w.Remove(entries)
	for _, r := range results {
		if r.Outcome == Removed {
			t.Errorf("%s removed through a symlink", r.Entry.Path)
		}
	}
	if got, _ := os.ReadFile(filepath.Join(outside, "credentials.bak")); string(got) != "outside" {
		t.Error("followed the symlink")
	}
	if _, err := os.Lstat(filepath.Join(home, ".aws")); err != nil {
		t.Error("removed the attacker's symlink, which isn't ours")
	}
}

func TestRemoveBadHome(t *testing.T) {
	w := Writer{Home: filepath.Join(t.TempDir(), "gone"), UID: os.Getuid(), GID: os.Getgid()}
	results := w.Remove([]Entry{{Path: ".aws/credentials.bak"}})
	if len(results) != 1 || results[0].Outcome != Failed || results[0].Err == nil {
		t.Errorf("results = %+v", results)
	}
	w.Home = "relative"
	if r := w.Remove([]Entry{{Path: "x"}}); r[0].Outcome != Failed {
		t.Errorf("relative home: %+v", r)
	}
	w, _ = newWriter(t)
	if r := w.Remove([]Entry{{Path: "../x"}}); r[0].Outcome != Failed {
		t.Errorf("unclean entry path: %+v", r)
	}
}

func TestOutcomeString(t *testing.T) {
	for o, s := range map[Outcome]string{Removed: "removed", Missing: "missing", Changed: "changed", NotEmpty: "not empty", Failed: "failed"} {
		if o.String() != s {
			t.Errorf("%d.String() = %q", o, o.String())
		}
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// TestWriteReportsWhatRollbackLeft is #79: on the real Mac, a rollback
// couldn't remove a directory it had created and Write still reported a
// clean failure. Here a file appears in a created directory before the
// rollback, so the directory can't be removed; Write must say so.
func TestWriteReportsWhatRollbackLeft(t *testing.T) {
	w, home := newWriter(t)
	must(t, os.MkdirAll(filepath.Join(home, "r"), 0o755))
	must(t, os.Symlink(t.TempDir(), filepath.Join(home, "r", "bad"))) // the second file's parent: refused
	beforeRollback = func() { must(t, os.WriteFile(filepath.Join(home, "r", "new", "user-file"), []byte("x"), 0o600)) }
	t.Cleanup(func() { beforeRollback = nil })

	_, err := w.Write(item("r", 0o700, "new/a", "bad/b"))
	var rb *RollbackError
	if !errors.As(err, &rb) {
		t.Fatalf("got %v, want a RollbackError", err)
	}
	if len(rb.Left) != 1 || rb.Left[0].Path != "r/new" || !rb.Left[0].Dir {
		t.Fatalf("left %+v, want r/new", rb.Left)
	}
	if !strings.Contains(err.Error(), "~/r/new") || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("error %q should name the leftover and the cause", err)
	}
	if _, err := os.Stat(filepath.Join(home, "r", "new", "a")); !os.IsNotExist(err) {
		t.Errorf("the bait file itself must still be rolled back: %v", err)
	}
}

// oldTimes gives dir distinctive old times with nanoseconds, and returns them.
func oldTimes(t *testing.T, dir string, sec int64) (atime, mtime time.Time) {
	t.Helper()
	atime, mtime = time.Unix(sec, 111111111), time.Unix(sec+60, 222222222)
	must(t, os.Chtimes(dir, atime, mtime))
	return atime, mtime
}

// checkTimes fails unless dir still has exactly the given times.
func checkTimes(t *testing.T, what, dir string, atime, mtime time.Time) {
	t.Helper()
	var st unix.Stat_t
	must(t, unix.Lstat(dir, &st))
	gotA := time.Unix(st.Atim.Unix())
	gotM := time.Unix(st.Mtim.Unix())
	if !gotM.Equal(mtime) || !gotA.Equal(atime) {
		t.Errorf("%s: %s times are atime %v mtime %v, want %v and %v", what, dir, gotA, gotM, atime, mtime)
	}
}

// TestWriteAndRemoveKeepExistingParentTimes is #81: adding a decoy to an
// existing folder (or creating a folder in the home) must not leave today's
// date on that folder, while planted or after removal.
func TestWriteAndRemoveKeepExistingParentTimes(t *testing.T) {
	w, home := newWriter(t)
	ex := filepath.Join(home, ".ssh")
	must(t, os.Mkdir(ex, 0o700))
	exA, exM := oldTimes(t, ex, 1_600_000_000)
	homeA, homeM := oldTimes(t, home, 1_500_000_000)

	sshEntries, err := w.Write(item(".ssh", 0o700, "id_ed25519_work", "id_ed25519_work.pub"))
	must(t, err)
	awsEntries, err := w.Write(item(".aws", 0o755, "credentials.bak")) // creates ~/.aws in the home
	must(t, err)
	checkTimes(t, "after planting into it", ex, exA, exM)
	checkTimes(t, "after creating a folder in it", home, homeA, homeM)

	for _, r := range append(w.Remove(sshEntries), w.Remove(awsEntries)...) {
		if r.Outcome != Removed || r.Err != nil {
			t.Errorf("%s: %v %v", r.Entry.Path, r.Outcome, r.Err)
		}
	}
	checkTimes(t, "after removing from it", ex, exA, exM)
	checkTimes(t, "after removing a folder from it", home, homeA, homeM)
}

func TestWriteRollbackKeepsExistingParentTimes(t *testing.T) {
	w, home := newWriter(t)
	ex := filepath.Join(home, "r")
	must(t, os.Mkdir(ex, 0o755))
	must(t, os.Symlink(t.TempDir(), filepath.Join(ex, "bad")))
	exA, exM := oldTimes(t, ex, 1_600_000_000)
	if _, err := w.Write(item("r", 0o700, "a", "bad/b")); err == nil {
		t.Fatal("write through a symlink succeeded")
	}
	checkTimes(t, "after a rolled-back write", ex, exA, exM)
}

// TestRestoreTimesReportsFailures: putting a folder's times back can fail
// (the folder was replaced or removed); that is reported, never hidden (#81).
func TestRestoreTimesReportsFailures(t *testing.T) {
	w, home := newWriter(t)
	must(t, os.Symlink(t.TempDir(), filepath.Join(home, "link")))
	ts := dirTimes{atime: unix.NsecToTimespec(1), mtime: unix.NsecToTimespec(2)}
	err := w.restoreTimes(map[string]dirTimes{"gone/sub": ts, "link/sub": ts})
	if err == nil || !strings.Contains(err.Error(), "~/gone/sub") || !strings.Contains(err.Error(), "~/link/sub") {
		t.Errorf("got %v, want both folders reported", err)
	}
	if err := w.restoreTimes(nil); err != nil {
		t.Errorf("nothing to restore: %v", err)
	}
	bad := Writer{Home: "relative/home"}
	if err := bad.restoreTimes(map[string]dirTimes{".": ts}); err == nil {
		t.Error("a bad home was accepted")
	}
}
