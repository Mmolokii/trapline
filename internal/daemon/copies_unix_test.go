//go:build unix

package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mmolokii/trapline/internal/bait"
	"github.com/Mmolokii/trapline/internal/event"
)

type fakeCopies struct {
	mu            sync.Mutex
	copies        []bait.Copy
	saves         int
	loadErr, fail error
}

func (f *fakeCopies) Load() ([]bait.Copy, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.copies, f.loadErr
}

func (f *fakeCopies) failWith(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail = err
}

func (f *fakeCopies) state() (int, []bait.Copy) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.saves, f.copies
}

func (f *fakeCopies) Save(c []bait.Copy) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.saves++
	if f.fail == nil {
		f.copies = c
	}
	return f.fail
}

func TestCopiesAreKept(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "copy")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		path = event.CanonicalPath(path)
		store := &fakeCopies{}
		tick := func() { time.Sleep(reloadEvery); synctest.Wait() }
		r := start(t, func(o *Options) { o.Copies = store })
		synctest.Wait()
		p := thief(5)
		r.os.add(p)
		clone := func(to string) {
			r.emit(event.Event{Time: time.Now(), Op: event.OpClone, File: event.File{Path: seed}, DestPath: to, Process: p})
			synctest.Wait()
		}
		tick()
		if n, _ := store.state(); n != 0 {
			t.Error("saved without copies")
		}
		store.failWith(errors.New("disk full"))
		clone(path)
		clone("/Users/user/deleted-meanwhile")
		tick()
		store.failWith(nil)
		tick()
		if n, c := store.state(); n != 2 || len(c) != 1 || c[0].Path != path || c[0].Origin != seed {
			t.Fatalf("saved %d times: %+v", n, c)
		}
		tick()
		if n, _ := store.state(); n != 2 {
			t.Error("saved although nothing changed")
		}
		r.emit(event.Event{Time: time.Now(), Op: event.OpUnlink, File: event.File{Path: path}, Process: p})
		_ = r.stop()
		if _, c := store.state(); len(c) != 0 {
			t.Errorf("not saved at the end: %+v", c)
		}
	})
}

func TestCopiesAreRestored(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "copy")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		c, _ := bait.Copy{Path: event.CanonicalPath(path), Origin: seed}.Identify()
		store := &fakeCopies{copies: []bait.Copy{c}}
		r := start(t, func(o *Options) {
			o.Copies = store
			o.Baits.(*fakeBaits).set(errors.New("unreadable"))
		})
		synctest.Wait()
		time.Sleep(3 * reloadEvery)
		synctest.Wait()
		if n, c := store.state(); n != 0 || len(c) != 1 {
			t.Fatal("the copies were lost while the manifest couldn't be read")
		}
		r.baits.set(nil, baitAt(seed))
		time.Sleep(reloadEvery)
		synctest.Wait()
		p := thief(5)
		r.os.add(p)
		e := opens(p, c.Path)
		e.File.Dev, e.File.Inode = c.Dev, c.Inode
		if !r.prefilter.Keep([]byte(`{"event_type":10,"path":"\/x\/copy"}`)) {
			t.Error("the prefilter doesn't know the copy")
		}
		r.emit(e)
		synctest.Wait()
		if n := r.Status().Incidents; n != 1 {
			t.Errorf("%d incidents, want 1", n)
		}
		_ = r.stop()
	})
}

func TestUnreadableCopiesDontStopTheWatch(t *testing.T) {
	r := start(t, func(o *Options) { o.Copies = &fakeCopies{loadErr: errors.New("bad")} })
	p := thief(5)
	r.os.add(p)
	r.emit(opens(p, seed))
	within(t, "the incident", func() bool { return r.Status().Incidents == 1 })
}
