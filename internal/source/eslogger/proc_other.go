//go:build !unix

package eslogger

import (
	"os"
	"syscall"
)

// eslogger only exists on macOS. These keep the package building elsewhere
// so the decoder stays portable (make portable); the live source is never
// used off macOS.

func sysProcAttr() *syscall.SysProcAttr { return nil }

func terminate(p *os.Process) error { return p.Kill() }

func kill(p *os.Process) error { return p.Kill() }
