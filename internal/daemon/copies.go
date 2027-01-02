package daemon

import (
	"slices"

	"github.com/Mmolokii/trapline/internal/bait"
	"github.com/Mmolokii/trapline/internal/event"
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

// copies is what the daemon remembers about its CopyStore. Only the reload
// loop uses it, and Run before and after that loop.
type copies struct {
	restored bool
	seen     uint64 // the matcher's count of changes when they were last saved
	saved    []bait.Copy
}

// keepCopies watches the copies that an earlier daemon knew, once the baits
// are known, and from then on saves the ones watched now if they changed.
func (d *Daemon) keepCopies() {
	if d.o.Copies == nil {
		return
	}
	if !d.copies.restored {
		d.mu.Lock()
		ready := d.st.baitsErr == nil
		d.mu.Unlock()
		if !ready {
			return // saving now would lose them
		}
		d.restoreCopies()
		d.copies.restored = true
	}
	watched, n := d.matcher.Copies()
	if n == d.copies.seen {
		return
	}
	var now []bait.Copy
	for _, b := range watched {
		if c, ok := (bait.Copy{Path: b.Path, Origin: b.Origin}).Identify(); ok {
			c.Dev = 0 // not saved
			now = append(now, c)
		}
	}
	if !slices.Equal(now, d.copies.saved) {
		if err := d.o.Copies.Save(now); err != nil {
			d.log.Error("couldn't save which copies of baits are watched", "err", err)
			return // tried again
		}
		d.copies.saved = now
	}
	d.copies.seen = n
}

func (d *Daemon) restoreCopies() {
	saved, err := d.o.Copies.Load()
	if err != nil {
		d.log.Error("couldn't read which copies of baits were watched", "err", err)
		return
	}
	d.copies.saved = saved
	d.watchMu.Lock()
	defer d.watchMu.Unlock()
	n := 0
	for _, c := range saved {
		if now, ok := c.Find(d.o.PathOf); ok && d.matcher.Restore(c.Origin, event.File{Path: now.Path, Dev: now.Dev, Inode: now.Inode}) {
			n++
		}
	}
	if n > 0 {
		d.prefilter.Set(d.matcher.Needles())
		d.log.Info("watching copies of baits from before the restart", "files", n)
	}
}
