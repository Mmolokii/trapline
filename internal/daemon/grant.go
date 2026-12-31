package daemon

import (
	"errors"
	"io/fs"
	"os"
	"strings"

	"github.com/Mmolokii/trapline/internal/source"
)

// DefaultGrantFile holds the code hash of the last installed build that
// macOS let see file events.
//
// macOS ties Full Disk Access to that hash for a program without a
// developer's signature, so after an update the switch in System Settings is
// still on and no longer does anything. macOS won't tell a program without
// the access who has it, so the daemon keeps note itself.
const DefaultGrantFile = "/Library/Application Support/Trapline/granted-build"

// loadGrant reads which build had access before.
func (d *Daemon) loadGrant() {
	if d.o.GrantFile == "" {
		return
	}
	b, err := os.ReadFile(d.o.GrantFile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		d.log.Warn("couldn't read which build had Full Disk Access", "err", err)
	}
	d.count(func(s *state) { s.granted = strings.TrimSpace(string(b)) })
}

// noteGrant records this build once it sees events.
func (d *Daemon) noteGrant() {
	if d.o.GrantFile == "" || d.o.Build == "" {
		return
	}
	d.mu.Lock()
	src, known := d.st.src, d.st.granted == d.o.Build
	d.mu.Unlock()
	if known || src == nil || src.Health().State != source.StateHealthy {
		return
	}
	// One try: without the file only a hint in doctor is missing.
	d.count(func(s *state) { s.granted = d.o.Build })
	if err := os.WriteFile(d.o.GrantFile, []byte(d.o.Build+"\n"), 0o644); err != nil { //nolint:gosec // G306: no secret, and in a folder of root's
		d.log.Warn("couldn't record that this build has Full Disk Access", "err", err)
	}
}
