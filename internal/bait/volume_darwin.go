package bait

import (
	"strings"

	"golang.org/x/sys/unix"
)

// onLocalVolume reports whether path is on a volume of this Mac. It asks the
// kernel for what it knows already, so it can't hang. If that fails, no.
func onLocalVolume(path string) bool {
	n, err := unix.Getfsstat(nil, unix.MNT_NOWAIT)
	if err != nil {
		return false
	}
	vols := make([]unix.Statfs_t, n+8) // some may be mounted in between
	if n, err = unix.Getfsstat(vols, unix.MNT_NOWAIT); err != nil {
		return false
	}
	return localIn(vols[:n], path)
}

func localIn(vols []unix.Statfs_t, path string) bool {
	best, local := -1, false
	for i := range vols {
		at := strings.TrimSuffix(unix.ByteSliceToString(vols[i].Mntonname[:]), "/")
		if len(at) > best && (path == at || strings.HasPrefix(path, at+"/")) {
			best, local = len(at), vols[i].Flags&unix.MNT_LOCAL != 0
		}
	}
	return local
}
