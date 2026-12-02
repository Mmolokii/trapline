//go:build darwin

package darwin

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Mmolokii/trapline/internal/detect"
)

// ProcessTable looks processes up with sysctl (KERN_PROC_PID and
// KERN_PROCARGS2), for the parent walk at detection time (BUILD_PROMPT
// §0.15). It needs no cgo.
type ProcessTable struct{}

// Lookup returns pid's parent, name, executable, effective UID and start
// time, or detect.ErrNoProcess if it has exited. The executable path is
// empty when it can't be read (another user's process, unless root).
func (ProcessTable) Lookup(pid int) (detect.ProcInfo, error) {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	switch {
	case errors.Is(err, unix.EIO), errors.Is(err, unix.ESRCH):
		// No such process: the kernel returns nothing, which x/sys
		// reports as EIO.
		return detect.ProcInfo{}, detect.ErrNoProcess
	case err != nil:
		return detect.ProcInfo{}, fmt.Errorf("sysctl kern.proc.pid %d: %w", pid, err)
	case int(k.Proc.P_pid) != pid:
		// Defensive: a zero-filled reply is not a process. (A missing
		// process yields EIO above, so tests can't reach this.)
		return detect.ProcInfo{}, detect.ErrNoProcess
	}
	return detect.ProcInfo{
		PID:        pid,
		PPID:       int(k.Eproc.Ppid),
		Name:       cString(k.Proc.P_comm[:]),
		Executable: executable(pid),
		UID:        k.Eproc.Ucred.Uid,
		Start:      time.Unix(k.Proc.P_starttime.Sec, int64(k.Proc.P_starttime.Usec)*1000),
	}, nil
}

// executable reads the path the process was started from: KERN_PROCARGS2
// is argc (int32) followed by the executable path, NUL-terminated.
func executable(pid int) string {
	b, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(b) < 5 {
		return ""
	}
	_ = binary.LittleEndian.Uint32(b[:4]) // argc
	return cString(b[4:])
}

func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}
