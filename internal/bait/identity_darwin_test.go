package bait

import (
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// Back-dating a file moves its birth time on APFS, so Write records the
// birth time after back-dating: what's on disk afterwards must equal the
// manifest (#91).
func TestWriteRecordsTheFinalBirthTime(t *testing.T) {
	w, home := newWriter(t)
	entries, err := w.Write(item(".electrum", 0o700, "wallets/default_wallet"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		var st unix.Stat_t
		must(t, unix.Lstat(filepath.Join(home, filepath.FromSlash(e.Path)), &st))
		if e.Birth == 0 || e.Birth != unix.TimespecToNsec(st.Btim) {
			t.Errorf("%s: recorded birth %d, on disk %d", e.Path, e.Birth, unix.TimespecToNsec(st.Btim))
		}
	}
}
