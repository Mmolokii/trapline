//go:build unix

package bait

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

const (
	dirFlags  = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fileFlags = unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL | unix.O_NOFOLLOW | unix.O_CLOEXEC
)

// devOf encodes st_dev like event.File.Dev.
func devOf(st *unix.Stat_t) uint64 { return uint64(uint32(st.Dev)) } //nolint:gosec // dev_t bit pattern, as in the eslogger decoder

// openHome opens the home directory without following a symlink.
func (w Writer) openHome() (int, error) {
	if !filepath.IsAbs(w.Home) {
		return -1, fmt.Errorf("home %q is not absolute", w.Home)
	}
	fd, err := unix.Open(w.Home, dirFlags, 0)
	if err != nil {
		return -1, fmt.Errorf("opening home %s (symbolic links are refused): %w", w.Home, err)
	}
	return fd, nil
}

// checkExistingDir: owned by the user, not writable by group or others.
func (w Writer) checkExistingDir(fd int, rel string) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("~/%s: %w", rel, err)
	}
	if int(st.Uid) != w.UID {
		return fmt.Errorf("~/%s is owned by uid %d, not the user (uid %d)", rel, st.Uid, w.UID)
	}
	if st.Mode&0o022 != 0 {
		return fmt.Errorf("~/%s is writable by group or others (mode %04o)", rel, st.Mode&0o7777)
	}
	return nil
}

// writeState tracks one Write: open directory descriptors and what was
// created, for rollback and the result.
type writeState struct {
	w       Writer
	it      Item
	fds     map[string]int // "." is home
	created []Entry
	newest  map[string]time.Time // created dir → newest file time below it
	parents map[string]dirTimes  // pre-existing dir → its times before we touched it (#81)
}

func (s *writeState) close() {
	for _, fd := range s.fds {
		_ = unix.Close(fd)
	}
}

// dirTimes are a directory's access and modification times (#81). Its
// change time can't be set by anyone, so it shows when Trapline touched it.
type dirTimes struct{ atime, mtime unix.Timespec }

// snapshotTimes records dir's times (dir open as fd) unless already recorded.
func snapshotTimes(saved map[string]dirTimes, fd int, dir string) error {
	if _, ok := saved[dir]; ok {
		return nil
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("reading the times of ~/%s: %w", dir, err)
	}
	saved[dir] = dirTimes{atime: st.Atim, mtime: st.Mtim}
	return nil
}

// restoreTimes puts saved times back, through each directory's parent and
// without following symlinks. dir "." is the home directory itself.
func (w Writer) restoreTimes(saved map[string]dirTimes) error {
	if len(saved) == 0 {
		return nil
	}
	home, err := w.openHome()
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(home) }()
	var errs []error
	for dir, t := range saved {
		var pfd int
		var name string
		if dir == "." {
			pfd, err = unix.Open(filepath.Dir(w.Home), dirFlags, 0)
			if err != nil {
				errs = append(errs, fmt.Errorf("putting back the times of the home directory: %w", err))
				continue
			}
			name = filepath.Base(w.Home)
		} else {
			var outcome Outcome
			pfd, outcome, err = openParent(home, dir)
			if pfd < 0 {
				if err == nil {
					err = fmt.Errorf("%v on the way", outcome)
				}
				errs = append(errs, fmt.Errorf("putting back the times of ~/%s: %w", dir, err))
				continue
			}
			name = path.Base(dir)
		}
		if err := unix.UtimesNanoAt(pfd, name, []unix.Timespec{t.atime, t.mtime}, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			errs = append(errs, fmt.Errorf("putting back the times of ~/%s: %w", dir, err))
		}
		if pfd != home {
			_ = unix.Close(pfd)
		}
	}
	return errors.Join(errs...)
}

// keepTimes records the times of dir (open as fd) before Trapline first
// adds an entry to it, if Trapline didn't create it, so they can be put back
// (#81).
func (s *writeState) keepTimes(fd int, dir string) error {
	if _, ours := s.newest[dir]; ours {
		return nil
	}
	return snapshotTimes(s.parents, fd, dir)
}

// dir returns an open descriptor for rel (relative to home), creating it and
// any missing parents with the item's DirMode.
func (s *writeState) dir(rel string) (int, error) {
	if fd, ok := s.fds[rel]; ok {
		return fd, nil
	}
	pfd, err := s.dir(path.Dir(rel))
	if err != nil {
		return -1, err
	}
	name := path.Base(rel)
	fd, err := unix.Openat(pfd, name, dirFlags, 0)
	switch {
	case err == nil:
		if err := s.w.checkExistingDir(fd, rel); err != nil {
			_ = unix.Close(fd)
			return -1, err
		}
	case errors.Is(err, unix.ENOENT):
		if fd, err = s.mkdir(pfd, name, rel); err != nil {
			return -1, err
		}
	default:
		return -1, fmt.Errorf("~/%s is a symbolic link or not a directory: %w", rel, err)
	}
	s.fds[rel] = fd
	return fd, nil
}

func (s *writeState) mkdir(pfd int, name, rel string) (int, error) {
	if err := s.keepTimes(pfd, path.Dir(rel)); err != nil {
		return -1, err
	}
	if err := unix.Mkdirat(pfd, name, 0o700); err != nil {
		return -1, fmt.Errorf("creating ~/%s: %w", rel, err)
	}
	fd, err := unix.Openat(pfd, name, dirFlags, 0)
	if err != nil {
		return -1, fmt.Errorf("~/%s changed while it was being created: %w", rel, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("~/%s: %w", rel, err)
	}
	// Record it before anything else can fail, so rollback removes it.
	s.created = append(s.created, Entry{Path: rel, Dir: true, Dev: devOf(&st), Inode: st.Ino, Birth: birthOf(&st)})
	s.newest[rel] = time.Time{}
	if int(st.Uid) != unix.Geteuid() {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("~/%s was replaced while it was being created (owner uid %d)", rel, st.Uid)
	}
	if err := unix.Fchown(fd, s.w.UID, s.w.GID); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("chown ~/%s: %w", rel, err)
	}
	if err := unix.Fchmod(fd, uint32(s.it.DirMode.Perm())); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("chmod ~/%s: %w", rel, err)
	}
	return fd, nil
}

func (s *writeState) file(f File) error {
	rel := path.Join(s.it.Root, f.Path)
	dirRel := path.Dir(rel)
	dfd, err := s.dir(dirRel)
	if err != nil {
		return err
	}
	name := path.Base(rel)
	if err := s.keepTimes(dfd, dirRel); err != nil {
		return err
	}
	fd, err := unix.Openat(dfd, name, fileFlags, 0o600)
	if errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("~/%s already exists, and baits never overwrite (ADR 0007 rule 1)", rel)
	}
	if err != nil {
		return fmt.Errorf("creating ~/%s: %w", rel, err)
	}
	defer func() { _ = unix.Close(fd) }()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("~/%s: %w", rel, err)
	}
	sum := sha256.Sum256(f.Content)
	idx := len(s.created)
	s.created = append(s.created, Entry{Path: rel, Dev: devOf(&st), Inode: st.Ino, Birth: birthOf(&st), SHA256: hex.EncodeToString(sum[:])})
	for b := f.Content; len(b) > 0; {
		n, err := unix.Write(fd, b)
		if err != nil {
			return fmt.Errorf("writing ~/%s: %w", rel, err)
		}
		b = b[n:]
	}
	if err := unix.Fchown(fd, s.w.UID, s.w.GID); err != nil {
		return fmt.Errorf("chown ~/%s: %w", rel, err)
	}
	if err := unix.Fchmod(fd, uint32(f.Mode.Perm())); err != nil {
		return fmt.Errorf("chmod ~/%s: %w", rel, err)
	}
	if err := unix.Fsync(fd); err != nil {
		return fmt.Errorf("fsync ~/%s: %w", rel, err)
	}
	if err := setTimes(dfd, name, f.ModTime); err != nil {
		return fmt.Errorf("setting times on ~/%s: %w", rel, err)
	}
	if err := s.rereadBirth(fd, idx); err != nil {
		return err
	}
	for d := dirRel; d != "."; d = path.Dir(d) {
		if t, ok := s.newest[d]; ok && f.ModTime.After(t) {
			s.newest[d] = f.ModTime
		}
	}
	return nil
}

// setTimes sets access and modification time to t, with nanoseconds, on name
// in dirfd, without following a symlink.
func setTimes(dirfd int, name string, t time.Time) error {
	ts := unix.NsecToTimespec(t.UnixNano())
	return unix.UtimesNanoAt(dirfd, name, []unix.Timespec{ts, ts}, unix.AT_SYMLINK_NOFOLLOW)
}

// Write plants one item and returns what it created, in creation order. On
// error it removes what it created; anything it couldn't remove is returned
// in a *RollbackError.
func (w Writer) Write(it Item) ([]Entry, error) {
	if !cleanRel(it.Root) {
		return nil, fmt.Errorf("root %q is not a clean path inside the home directory", it.Root)
	}
	for _, f := range it.Files {
		rel := path.Join(it.Root, f.Path)
		if !cleanRel(f.Path) || !cleanRel(rel) {
			return nil, fmt.Errorf("file path %q doesn't stay inside the home directory", f.Path)
		}
		if reader, denied := autoReadBy(rel); denied {
			return nil, fmt.Errorf("~/%s would be read automatically by %s (ADR 0007 rule 2)", rel, reader)
		}
	}
	home, err := w.openHome()
	if err != nil {
		return nil, err
	}
	s := &writeState{w: w, it: it, fds: map[string]int{".": home}, newest: map[string]time.Time{}, parents: map[string]dirTimes{}}
	created, err := s.run()
	s.close()
	if err == nil {
		// Put back the times of folders that existed before: a folder dated
		// today would date the bait (#81). If that fails, roll back.
		err = w.restoreTimes(s.parents)
	}
	if err != nil {
		if beforeRollback != nil {
			beforeRollback()
		}
		left := leftovers(w.Remove(created))
		if rerr := w.restoreTimes(s.parents); rerr != nil {
			err = errors.Join(err, rerr)
		}
		if len(left) > 0 {
			return nil, &RollbackError{Err: err, Left: left}
		}
		return nil, err
	}
	return created, nil
}

// beforeRollback lets a test change the disk between a failure and its
// rollback, to make the rollback fail. Nil outside tests.
var beforeRollback func()

func (s *writeState) run() ([]Entry, error) {
	if err := s.w.checkExistingDir(s.fds["."], "(home)"); err != nil {
		return s.created, err
	}
	for _, f := range s.it.Files {
		if err := s.file(f); err != nil {
			return s.created, err
		}
	}
	// Back-date created directories, deepest first, to the newest file below
	// each: a directory dated today would date the bait.
	for i := len(s.created) - 1; i >= 0; i-- {
		e := s.created[i]
		if !e.Dir {
			continue
		}
		t := s.newest[e.Path]
		if t.IsZero() {
			continue
		}
		if err := setTimes(s.fds[path.Dir(e.Path)], path.Base(e.Path), t); err != nil {
			return s.created, fmt.Errorf("setting times on ~/%s: %w", e.Path, err)
		}
		if err := s.rereadBirth(s.fds[e.Path], i); err != nil {
			return s.created, err
		}
	}
	return s.created, nil
}

// rereadBirth records created[i]'s birth time again through its open
// descriptor: setting a time earlier than the birth time moves the birth
// time on APFS. The inode must still be the one recorded.
func (s *writeState) rereadBirth(fd, i int) error {
	e := &s.created[i]
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("~/%s: %w", e.Path, err)
	}
	if st.Ino != e.Inode {
		return fmt.Errorf("~/%s changed while it was being created", e.Path)
	}
	e.Birth = birthOf(&st)
	return nil
}

// match is how what's at an entry's path now compares with the entry.
type match int

const (
	// notOurs: verified to be something else (another type or inode, or
	// the same inode with another birth time: a reused inode).
	notOurs match = iota
	// ours: same type and inode, and the same birth time, or a directory
	// from a manifest without birth times.
	ours
	// byContent: a file from a manifest without birth times with the
	// recorded inode. Only its content hash can tell.
	byContent
)

// identify compares st (from lstat of the entry's path) with e (#91). The
// device number isn't compared: macOS renumbers volumes across restarts,
// and the path already says which volume to look on.
func identify(st *unix.Stat_t, e Entry) match {
	typ := st.Mode & unix.S_IFMT
	if (e.Dir && typ != unix.S_IFDIR) || (!e.Dir && typ != unix.S_IFREG) || st.Ino != e.Inode {
		return notOurs
	}
	switch {
	case e.Birth != 0 && birthOf(st) != e.Birth:
		return notOurs
	case e.Birth == 0 && !e.Dir:
		return byContent
	}
	return ours
}

// Locate looks for the files that checks didn't find at their path, and says
// where they are now (#178). pathOf returns the path of a file by its inode, on
// the volume of a given folder. Only birth times recorded since #91 can prove
// that it is the same file.
func (w Writer) Locate(checks []CheckResult, pathOf func(folder string, inode uint64) (string, error)) {
	for i, c := range checks {
		if c.Entry.Dir || c.Entry.Birth == 0 || (c.State != Absent && c.State != Replaced) {
			continue
		}
		p, err := pathOf(w.Home, c.Entry.Inode)
		if err != nil {
			continue // deleted
		}
		var st unix.Stat_t
		if err := unix.Lstat(p, &st); err == nil && identify(&st, c.Entry) == ours {
			checks[i].Moved, checks[i].Dev = p, devOf(&st)
		}
	}
}

// hashAt returns the hex SHA-256 of name in dirfd, without following a
// symlink or blocking on a FIFO swapped in.
func hashAt(dirfd int, name, rel string) (string, error) {
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", fmt.Errorf("opening ~/%s: %w", rel, err)
	}
	f := os.NewFile(uintptr(fd), rel)
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("reading ~/%s: %w", rel, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Remove deletes entries, last created first, and reports what happened to
// each, in the order given.
func (w Writer) Remove(entries []Entry) []RemoveResult {
	results := make([]RemoveResult, len(entries))
	for i, e := range entries {
		results[i] = RemoveResult{Entry: e, Outcome: Failed}
	}
	home, err := w.openHome()
	if err != nil {
		for i := range results {
			results[i].Err = err
		}
		return results
	}
	defer func() { _ = unix.Close(home) }()
	ours := map[string]bool{}
	for _, e := range entries {
		ours[e.Path] = true
	}
	parents := map[string]dirTimes{}
	for i := len(entries) - 1; i >= 0; i-- {
		results[i].Outcome, results[i].Err = w.removeOne(home, entries[i], ours, parents)
	}
	// Put back the times of the folders that held removed entries and that
	// Trapline didn't create (#81). A failure is reported on the entries
	// removed from that folder.
	for dir, t := range parents {
		if err := w.restoreTimes(map[string]dirTimes{dir: t}); err != nil {
			for i := range results {
				if r := &results[i]; path.Dir(r.Entry.Path) == dir && r.Err == nil {
					r.Err = err
				}
			}
		}
	}
	return results
}

func (w Writer) removeOne(home int, e Entry, ours map[string]bool, parents map[string]dirTimes) (Outcome, error) {
	if !cleanRel(e.Path) {
		return Failed, fmt.Errorf("entry path %q is not inside the home directory", e.Path)
	}
	pfd, outcome, err := openParent(home, e.Path)
	if pfd < 0 {
		return outcome, err
	}
	defer func() {
		if pfd != home {
			_ = unix.Close(pfd)
		}
	}()
	name := path.Base(e.Path)
	var st unix.Stat_t
	if err := unix.Fstatat(pfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return Missing, nil
		}
		return Failed, fmt.Errorf("~/%s: %w", e.Path, err)
	}
	switch identify(&st, e) {
	case notOurs:
		return Changed, nil
	case byContent:
		sum, err := hashAt(pfd, name, e.Path)
		if err != nil {
			return Failed, err
		}
		if sum != e.SHA256 {
			return NotVerified, nil
		}
	}
	if parent := path.Dir(e.Path); !ours[parent] {
		if err := snapshotTimes(parents, pfd, parent); err != nil {
			return Failed, err
		}
	}
	flags := 0
	if e.Dir {
		flags = unix.AT_REMOVEDIR
	}
	if err := unix.Unlinkat(pfd, name, flags); err != nil {
		if e.Dir && (errors.Is(err, unix.ENOTEMPTY) || errors.Is(err, unix.EEXIST)) {
			return NotEmpty, nil
		}
		return Failed, fmt.Errorf("removing ~/%s: %w", e.Path, err)
	}
	return Removed, nil
}

// openParent walks to rel's parent directory with O_NOFOLLOW. It returns -1
// and an outcome when the walk can't complete: Missing if a component is
// gone, Changed if one is no longer a real directory.
func openParent(home int, rel string) (int, Outcome, error) {
	dir := path.Dir(rel)
	if dir == "." {
		return home, Removed, nil
	}
	fd := home
	for _, part := range splitPath(dir) {
		next, err := unix.Openat(fd, part, dirFlags, 0)
		if fd != home {
			_ = unix.Close(fd)
		}
		switch {
		case err == nil:
			fd = next
		case errors.Is(err, unix.ENOENT):
			return -1, Missing, nil
		case errors.Is(err, unix.ELOOP), errors.Is(err, unix.ENOTDIR):
			return -1, Changed, nil
		default:
			return -1, Failed, fmt.Errorf("~/%s: %w", dir, err)
		}
	}
	return fd, Removed, nil
}

func splitPath(p string) []string {
	var parts []string
	for p != "." && p != "" {
		parts = append([]string{path.Base(p)}, parts...)
		p = path.Dir(p)
	}
	return parts
}

// Check reports the state of each entry without changing anything. Like
// Remove, it never follows a symlink.
func (w Writer) Check(entries []Entry) []CheckResult {
	results := make([]CheckResult, len(entries))
	home, err := w.openHome()
	if err != nil {
		for i, e := range entries {
			results[i] = CheckResult{Entry: e, State: Unchecked, Err: err}
		}
		return results
	}
	defer func() { _ = unix.Close(home) }()
	for i, e := range entries {
		st, dev, err := checkOne(home, e)
		results[i] = CheckResult{Entry: e, State: st, Dev: dev, Err: err}
	}
	return results
}

func checkOne(home int, e Entry) (State, uint64, error) {
	if !cleanRel(e.Path) {
		return Unchecked, 0, fmt.Errorf("entry path %q is not inside the home directory", e.Path)
	}
	pfd, outcome, err := openParent(home, e.Path)
	if pfd < 0 {
		switch outcome {
		case Missing:
			return Absent, 0, nil
		case Changed:
			return Replaced, 0, nil
		default:
			return Unchecked, 0, err
		}
	}
	defer func() {
		if pfd != home {
			_ = unix.Close(pfd)
		}
	}()
	name := path.Base(e.Path)
	var st unix.Stat_t
	if err := unix.Fstatat(pfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return Absent, 0, nil
		}
		return Unchecked, 0, fmt.Errorf("~/%s: %w", e.Path, err)
	}
	id := identify(&st, e)
	if id == notOurs {
		return Replaced, 0, nil
	}
	if e.Dir {
		return Intact, devOf(&st), nil
	}
	sum, err := hashAt(pfd, name, e.Path)
	switch {
	case err != nil:
		return Unchecked, 0, err
	case sum == e.SHA256:
		return Intact, devOf(&st), nil
	case id == byContent:
		return Unverified, 0, nil
	}
	return Modified, devOf(&st), nil
}
