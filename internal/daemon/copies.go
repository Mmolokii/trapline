package daemon

import (
	"slices"
	"time"

	"github.com/Mmolokii/trapline/internal/bait"
	"github.com/Mmolokii/trapline/internal/detect"
)

// CopyStore keeps the copies of baits across restarts.
type CopyStore interface {
	Load() ([]bait.Copy, error)
	Save(copies []bait.Copy) error
}

// CopyFile is a CopyStore in a file.
type CopyFile struct {
	Path  string
	Owner int // the uid it must belong to
}

// Load implements CopyStore.
func (f CopyFile) Load() ([]bait.Copy, error) { return bait.LoadCopies(f.Path, f.Owner) }

// Save implements CopyStore.
func (f CopyFile) Save(copies []bait.Copy) error { return bait.SaveCopies(f.Path, copies) }

const (
	// A volume may not answer, so these are never waited for without a limit:
	// the first look for the copies, and the last save.
	restoreWait = time.Second
	saveWait    = 2 * time.Second
	// loadTries is how often a list that can't be read is tried, before it
	// is replaced by a new one.
	loadTries = 5
	// wakeRest is the least time between two looks because of a swap, so that
	// swapping in a loop doesn't keep the disk busy.
	wakeRest = 200 * time.Millisecond
)

// copyKeeper looks after the copies in a goroutine of its own. It asks the
// file system about paths that others choose, which can take for ever, so
// nothing else may depend on it, and it holds no lock meanwhile.
type copyKeeper struct {
	d        *Daemon
	restored bool
	tries    int
	seen     uint64 // the matcher's count of changes when they were last saved
	saved    []bait.Copy
}

// startCopies watches the copies that an earlier daemon knew, and saves the
// ones watched from now on. The function it returns saves them a last time.
func (d *Daemon) startCopies() (stop func()) {
	if d.o.Copies == nil {
		return func() {}
	}
	k := &copyKeeper{d: d}
	first, quit, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(reloadEvery)
		defer t.Stop()
		d.guard("copies", k.pass)
		close(first)
		wake, rest := d.swapped, (<-chan time.Time)(nil)
		for {
			select {
			case <-t.C:
			case <-wake:
				wake, rest = nil, time.After(wakeRest)
			case <-rest:
				wake, rest = d.swapped, nil
				continue
			case <-quit:
				d.guard("copies", k.pass)
				return
			}
			d.guard("copies", k.pass)
		}
	}()
	d.waitFor(first, restoreWait)
	return func() {
		close(quit)
		d.waitFor(done, saveWait)
	}
}

func (d *Daemon) waitFor(c <-chan struct{}, limit time.Duration) {
	select {
	case <-c:
	case <-time.After(limit):
		d.log.Warn("looking for copies of baits takes too long; not waiting for it")
	}
}

func (k *copyKeeper) pass() {
	if !k.restored {
		if !k.d.baitsLoaded.Load() {
			return // saving now would lose them
		}
		if !k.restore() {
			return
		}
		k.restored = true
	}
	k.save()
}

func (k *copyKeeper) restore() bool {
	d := k.d
	saved, err := d.o.Copies.Load()
	if err != nil {
		k.tries++
		if k.tries == 1 || k.tries == loadTries {
			d.log.Error("couldn't read which copies of baits were watched", "tries", k.tries, "err", err)
		}
		return k.tries >= loadTries
	}
	k.saved = saved
	n := 0
	for _, c := range saved {
		now, ok := c.Find(d.o.PathOf)
		if !ok {
			continue
		}
		if d.addNeedles(func() []string { return d.matcher.Restore(now.Origin, now.Path) }) {
			n++
		}
	}
	if n > 0 {
		d.log.Info("watching copies of baits from before the restart", "files", n)
	}
	return true
}

// addNeedles adds what change returns to the prefilter, in step with the
// matcher. It reports whether there was anything.
func (d *Daemon) addNeedles(change func() []string) bool {
	d.watchMu.Lock()
	defer d.watchMu.Unlock()
	needles := change()
	if len(needles) > 0 {
		d.prefilter.Add(needles...)
	}
	return len(needles) > 0
}

func (k *copyKeeper) save() {
	d := k.d
	watched, n := d.matcher.Copies()
	if n == k.seen {
		return
	}
	before := make(map[string]bait.Copy, len(k.saved))
	for _, c := range k.saved {
		before[c.Path] = c
	}
	var now []bait.Copy
	for _, b := range watched {
		c, ok := k.identify(b)
		if !ok && b.Inode == 0 {
			// Nobody was seen deleting it: its volume may be away.
			c, ok = before[b.Path]
		}
		if ok && (len(now) == 0 || now[len(now)-1].Path != c.Path) {
			now = append(now, c)
		}
	}
	if !slices.Equal(now, k.saved) {
		if err := d.o.Copies.Save(now); err != nil {
			d.log.Error("couldn't save which copies of baits are watched", "err", err)
			return // tried again
		}
		k.saved = now
	}
	k.seen = n
}

// identify finds out which file b is. One that may have been swapped with a
// bait is confirmed, or isn't a copy.
func (k *copyKeeper) identify(b detect.Bait) (bait.Copy, bool) {
	c, ok := bait.Copy{Path: b.Path, Origin: b.Origin}.Identify()
	if !ok {
		return bait.Copy{}, false
	}
	if b.Inode != 0 {
		if c.Dev != b.Dev || c.Inode != b.Inode {
			return bait.Copy{}, false
		}
		k.d.addNeedles(func() []string { return k.d.matcher.Confirm(b) })
	}
	c.Dev = 0 // not saved
	return c, true
}
