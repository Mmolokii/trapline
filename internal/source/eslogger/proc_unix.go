//go:build unix

package eslogger

import (
	"os"
	"syscall"
)

// sysProcAttr starts eslogger in a new process group: eslogger suppresses
// events from its own group, which would otherwise include the daemon and
// every process it spawns (ADR 0010).
func sysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: false} // TEMPORARY: proving the e2e tests catch this; never merge
}

// terminate asks eslogger's whole process group to exit. eslogger ignores
// SIGINT but honours SIGTERM and flushes its output (testdata/eslogger/README.md).
func terminate(p *os.Process) error {
	return signalGroup(p, syscall.SIGTERM)
}

// kill ends eslogger's process group unconditionally.
func kill(p *os.Process) error {
	return signalGroup(p, syscall.SIGKILL)
}

// signalGroup signals p's process group, and p itself if that fails. The
// group exists only because eslogger is started with Setpgid; if it ever
// isn't (the e2e proof in #54 ran exactly that case), signalling the group
// fails with ESRCH and, without this fallback, Close would wait forever.
func signalGroup(p *os.Process, sig syscall.Signal) error {
	if err := syscall.Kill(-p.Pid, sig); err == nil {
		return nil
	}
	return p.Signal(sig)
}
