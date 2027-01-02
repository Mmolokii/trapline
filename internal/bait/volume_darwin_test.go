package bait

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestOnLocalVolume(t *testing.T) {
	if !onLocalVolume(t.TempDir()) {
		t.Error("the temporary folder isn't on a local volume")
	}
	vol := func(at string, flags uint32) unix.Statfs_t {
		v := unix.Statfs_t{Flags: flags}
		copy(v.Mntonname[:], at)
		return v
	}
	vols := []unix.Statfs_t{vol("/Users/u/share", 0), vol("/", unix.MNT_LOCAL), vol("/Users/u/share/disk", unix.MNT_LOCAL)}
	for path, want := range map[string]bool{
		"/Users/u/x":              true,
		"/Users/u/share2/x":       true,
		"/Users/u/share":          false,
		"/Users/u/share/a/x":      false,
		"/Users/u/share/disk/a/x": true,
	} {
		if got := localIn(vols, path); got != want {
			t.Errorf("%s: %v, want %v", path, got, want)
		}
	}
	if localIn(nil, "/x") {
		t.Error("local without volumes")
	}
}
