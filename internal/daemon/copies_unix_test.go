//go:build unix

package daemon

import (
	"errors"
	"fmt"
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
		time.Sleep(2 * reloadEvery)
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

// A volume that doesn't answer must not keep Trapline from watching, from
// noticing new decoys, or from stopping.
func TestAHangingVolumeStopsNothing(t *testing.T) {
	for _, late := range []bool{false, true} { // the manifest can be read at the start, or only later
		t.Run(fmt.Sprintf("late=%v", late), func(t *testing.T) {
			t.Parallel()
			asked, answer := make(chan struct{}), make(chan struct{})
			gone := bait.Copy{Path: filepath.Join(t.TempDir(), "gone"), Origin: seed, Inode: 1, Birth: 1}
			begin := time.Now()
			r := start(t, func(o *Options) {
				o.Copies = &fakeCopies{copies: []bait.Copy{gone}}
				o.PathOf = func(string, uint64) (string, error) {
					close(asked)
					<-answer
					return "", errors.New("deleted")
				}
				if late {
					o.Baits.(*fakeBaits).set(errors.New("unreadable"))
				}
			})
			if d := time.Since(begin); d > 3*restoreWait {
				t.Errorf("late %v: watching began after %v", late, d)
			}
			const other = "/Users/user/other"
			r.baits.set(nil, baitAt(seed), baitAt(other))
			<-asked
			within(t, "the new decoy", func() bool { return r.Status().Baits == 2 })
			p := thief(5)
			r.os.add(p)
			r.emit(opens(p, other))
			within(t, "the incident", func() bool { return r.Status().Incidents == 1 })
			begin = time.Now()
			_ = r.stop()
			if d := time.Since(begin); d > 2*saveWait {
				t.Errorf("late %v: stopping took %v", late, d)
			}
			close(answer)
		})
	}
}

func TestAListThatCantBeRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "copy")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		store := &fakeCopies{loadErr: errors.New("bad")}
		r := start(t, func(o *Options) { o.Copies = store })
		synctest.Wait()
		p := thief(5)
		r.os.add(p)
		r.emit(event.Event{Time: time.Now(), Op: event.OpClone, File: event.File{Path: seed}, DestPath: event.CanonicalPath(path), Process: p})
		synctest.Wait()
		if r.Status().Incidents != 1 {
			t.Error("not watching")
		}
		time.Sleep((loadTries - 2) * reloadEvery)
		synctest.Wait()
		if n, _ := store.state(); n != 0 {
			t.Error("replaced a list that may be readable the next time")
		}
		time.Sleep(2 * reloadEvery)
		synctest.Wait()
		if n, c := store.state(); n != 1 || len(c) != 1 {
			t.Errorf("saved %d times: %+v", n, c)
		}
		_ = r.stop()
	})
}

// After a swap the decoy has the other file's name, and that is found out
// without anyone reading it. After an overwrite there is nothing to find.
func TestSwapsAreConfirmed(t *testing.T) {
	for _, swap := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "in", "note")
			if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			path = event.CanonicalPath(path)
			c, _ := bait.Copy{Path: path}.Identify()
			if !swap {
				c.Inode++
			}
			store := &fakeCopies{}
			r := start(t, func(o *Options) { o.Copies = store })
			synctest.Wait()
			p := thief(5)
			r.os.add(p)
			r.emit(event.Event{Time: time.Now(), Op: event.OpRename, File: event.File{Path: path}, DestPath: seed, DestDev: c.Dev, DestInode: c.Inode, Process: p})
			synctest.Wait() // no time passes
			p.PIDVersion++
			r.emit(event.Event{Time: time.Now(), Op: event.OpRename, File: event.File{Path: filepath.Dir(path)}, DestPath: "/private/tmp/stage", Process: p})
			synctest.Wait()
			want := uint64(1)
			if swap {
				want = 2
			}
			if n, saved := store.state(); r.Status().Incidents != want || (n == 1) != swap || (len(saved) == 1) != swap {
				t.Errorf("swap %v: %d incidents, saved %d times: %+v", swap, r.Status().Incidents, n, saved)
			}
			_ = r.stop()
		})
	}
}

// A copy that can't be found right now stays on the list.
func TestACopyOnAnAbsentVolumeIsKept(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "copy")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		store := &fakeCopies{}
		r := start(t, func(o *Options) { o.Copies = store })
		synctest.Wait()
		p := thief(5)
		r.os.add(p)
		clone := func(to string) {
			r.emit(event.Event{Time: time.Now(), Op: event.OpClone, File: event.File{Path: seed}, DestPath: to, Process: p})
			synctest.Wait()
			time.Sleep(reloadEvery)
			synctest.Wait()
		}
		clone(event.CanonicalPath(path))
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		other := path + "2"
		if err := os.WriteFile(other, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		clone(event.CanonicalPath(other))
		if _, c := store.state(); len(c) != 2 {
			t.Errorf("%+v", c)
		}
		_ = r.stop()
	})
}

// The file that overwrote a copy must not be taken for the copy by the next
// daemon.
func TestAnOverwrittenCopyIsNotSaved(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := event.CanonicalPath(t.TempDir())
		path, plain := filepath.Join(dir, "copy"), filepath.Join(dir, "plain")
		for _, p := range []string{path, plain} {
			if err := os.WriteFile(p, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		was, _ := bait.Copy{Path: path}.Identify()
		other, _ := bait.Copy{Path: plain}.Identify()
		store := &fakeCopies{}
		r := start(t, func(o *Options) { o.Copies = store })
		synctest.Wait()
		p := thief(5)
		r.os.add(p)
		send := func(e event.Event) {
			e.Time, e.Process = time.Now(), p
			r.emit(e)
			synctest.Wait()
			time.Sleep(reloadEvery)
			synctest.Wait()
		}
		send(event.Event{Op: event.OpClone, File: event.File{Path: seed}, DestPath: path})
		if _, c := store.state(); len(c) != 1 {
			t.Fatalf("%+v", c)
		}
		if err := os.Rename(plain, path); err != nil {
			t.Fatal(err)
		}
		send(event.Event{
			Op: event.OpRename, File: event.File{Path: plain, Dev: other.Dev, Inode: other.Inode},
			DestPath: path, DestDev: was.Dev, DestInode: was.Inode,
		})
		if _, c := store.state(); len(c) != 0 {
			t.Errorf("saved: %+v", c)
		}
		_ = r.stop()
	})
}

// Swapping in a loop must not keep the daemon writing.
func TestSwapsInALoopAreSavedNowAndThen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &fakeCopies{}
		r := start(t, func(o *Options) { o.Copies = store })
		synctest.Wait()
		dir := event.CanonicalPath(t.TempDir())
		p := thief(5)
		r.os.add(p)
		const rounds = 20
		for i := range rounds { // each is another real swap to find
			path := filepath.Join(dir, fmt.Sprint(i))
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			c, _ := bait.Copy{Path: path}.Identify()
			r.emit(event.Event{Time: time.Now(), Op: event.OpRename, File: event.File{Path: path}, DestPath: seed, DestDev: c.Dev, DestInode: c.Inode, Process: p})
			synctest.Wait()
			time.Sleep(wakeRest / rounds)
		}
		if n, _ := store.state(); n > 2 {
			t.Errorf("saved %d times in %v", n, wakeRest)
		}
		time.Sleep(wakeRest)
		synctest.Wait()
		if _, c := store.state(); len(c) != rounds {
			t.Errorf("%d saved in the end, want %d", len(c), rounds)
		}
		_ = r.stop()
	})
}
