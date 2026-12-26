package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Mmolokii/trapline/internal/source"
)

// Full Disk Access is tied to one build. After an update the daemon can tell
// that an older one had it.
func TestRemembersWhichBuildHadAccess(t *testing.T) {
	file := filepath.Join(t.TempDir(), "granted")
	run := func(build string) *rig {
		return start(t, func(o *Options) { o.Build, o.GrantFile = build, file })
	}
	noted := func() string { b, _ := os.ReadFile(file); return strings.TrimSpace(string(b)) }

	r := run("one")
	r.src.SetHealth(source.StateFailed, source.ReasonFDAMissing, "")
	r.noteGrant()
	if s := r.Status(); s.GrantedToOlderBuild || s.Build != "one" || noted() != "" {
		t.Errorf("never granted: %+v, noted %q", s, noted())
	}
	r.src.SetHealth(source.StateHealthy, "", "")
	r.noteGrant()
	if noted() != "one" {
		t.Errorf("noted %q", noted())
	}
	r.src.SetHealth(source.StateFailed, source.ReasonFDAMissing, "")
	if r.Status().GrantedToOlderBuild {
		t.Error("this build had it: it was switched off")
	}
	_ = r.stop()

	r = run("two")
	within(t, "the source", func() bool { return r.Status().Protected })
	r.src.SetHealth(source.StateFailed, source.ReasonFDAMissing, "")
	if !r.Status().GrantedToOlderBuild {
		t.Error("the older build's access isn't mentioned")
	}
	r.src.SetHealth(source.StateFailed, source.ReasonNotRoot, "")
	if r.Status().GrantedToOlderBuild {
		t.Error("the access isn't what is wrong")
	}
	_ = r.stop()
}

func TestGrantFileProblems(t *testing.T) {
	dir := t.TempDir()
	r := start(t, func(o *Options) { o.Build, o.GrantFile = "one", dir }) // a folder can't be read or written
	within(t, "the source", func() bool { return r.Status().Protected })
	r.noteGrant()
	r.noteGrant()
	_ = r.stop()
	if s := r.log.String(); strings.Count(s, "couldn't record") != 1 || !strings.Contains(s, "couldn't read which build") {
		t.Errorf("log: %s", s)
	}
	// Nothing is kept for a daemon that somebody started by hand.
	r = start(t, func(o *Options) { o.Build = "one" })
	within(t, "the source", func() bool { return r.Status().Protected })
	r.noteGrant()
	if r.Status().GrantedToOlderBuild {
		t.Error("made up")
	}
}
