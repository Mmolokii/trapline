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
	return syscall.Kill(-p.Pid, syscall.SIGTERM)
}

// kill ends eslogger's process group unconditionally.
func kill(p *os.Process) error {
	return syscall.Kill(-p.Pid, syscall.SIGKILL)
}
