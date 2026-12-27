//go:build darwin && cgo

package darwin

/*
#include <errno.h>
#include <libproc.h>
#include <mach/mach.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>

// Exported by libSystem but declared in no public header (ADR 0003). The
// csops operations and flags are from XNU's bsd/sys/codesign.h and
// osfmk/kern/cs_blobs.h.
int pid_suspend(int pid);
int pid_resume(int pid);
int csops_audittoken(pid_t pid, unsigned int ops, void *addr, size_t size, audit_token_t *token);

#define CS_OPS_STATUS 0
#define CS_OPS_CDHASH 5
#define CS_OPS_IDENTITY 11
#define CS_OPS_TEAMID 14

typedef struct {
	audit_token_t token;
	int suspend_count;
	unsigned int flags;
	int has_cdhash;
	unsigned char cdhash[20];
	char identity[1032]; // 8 bytes of header, then the string
	char team[1032];
	char path[PROC_PIDPATHINFO_MAXSIZE];
} live_t;

// inspectTask reads the audit token and the suspend count, which both
// pid_suspend and SIGSTOP raise.
static kern_return_t inspectTask(int pid, live_t *l) {
	mach_port_t task = MACH_PORT_NULL;
	kern_return_t kr = task_name_for_pid(mach_task_self(), pid, &task);
	if (kr != KERN_SUCCESS) return kr;
	mach_msg_type_number_t n = TASK_AUDIT_TOKEN_COUNT;
	kr = task_info(task, TASK_AUDIT_TOKEN, (task_info_t)&l->token, &n);
	if (kr == KERN_SUCCESS) {
		struct mach_task_basic_info b;
		n = MACH_TASK_BASIC_INFO_COUNT;
		kr = task_info(task, MACH_TASK_BASIC_INFO, (task_info_t)&b, &n);
		if (kr == KERN_SUCCESS) l->suspend_count = b.suspend_count;
	}
	mach_port_deallocate(mach_task_self(), task);
	return kr;
}

// inspectCode reads the signing identity of the process l->token names.
// Only the flags are required: unsigned code has no other field.
static int inspectCode(int pid, live_t *l) {
	if (csops_audittoken(pid, CS_OPS_STATUS, &l->flags, sizeof(l->flags), &l->token) != 0) return errno;
	l->has_cdhash = csops_audittoken(pid, CS_OPS_CDHASH, l->cdhash, sizeof(l->cdhash), &l->token) == 0;
	if (csops_audittoken(pid, CS_OPS_IDENTITY, l->identity, sizeof(l->identity) - 1, &l->token) != 0) memset(l->identity, 0, sizeof(l->identity));
	if (csops_audittoken(pid, CS_OPS_TEAMID, l->team, sizeof(l->team) - 1, &l->token) != 0) memset(l->team, 0, sizeof(l->team));
	if (proc_pidpath_audittoken(&l->token, l->path, sizeof(l->path)) <= 0) l->path[0] = 0;
	return 0;
}

// signalExact signals (pid, pidversion). The kernel compares both as it
// delivers the signal, so a reused PID can't be hit.
static int signalExact(int pid, unsigned int pidversion, int sig) {
	audit_token_t tok = {{0}};
	tok.val[5] = (unsigned int)pid;
	tok.val[7] = pidversion;
	return proc_signal_with_audittoken(&tok, sig); // returns an errno
}

static int suspendPID(int pid) { return pid_suspend(pid) == 0 ? 0 : errno; }
static int resumePID(int pid) { return pid_resume(pid) == 0 ? 0 : errno; }
*/
import "C"

import (
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/respond"
)

// Code-signing flags (XNU's cs_blobs.h).
const (
	csValid          = 0x00000001
	csRuntime        = 0x00010000
	csPlatformBinary = 0x04000000
)

// Process states (sys/proc.h).
const (
	sStop   = 4
	sZombie = 5
)

// Control is the responder's respond.Platform. pid_suspend needs root, and
// so does anything done to another user's process.
type Control struct{}

// Inspect describes a running process from what the kernel knows about it.
// A zombie counts as exited, and so does a process that is exiting.
func (Control) Inspect(pid int) (respond.Live, error) {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	switch {
	case errors.Is(err, unix.EIO), errors.Is(err, unix.ESRCH):
		return respond.Live{}, detect.ErrNoProcess
	case err != nil:
		return respond.Live{}, fmt.Errorf("sysctl kern.proc.pid %d: %w", pid, err)
	case int(k.Proc.P_pid) != pid:
		return respond.Live{}, detect.ErrNoProcess
	}
	var l C.live_t
	if kr := C.inspectTask(C.int(pid), &l); kr != C.KERN_SUCCESS {
		if gone(pid) {
			return respond.Live{}, detect.ErrNoProcess
		}
		return respond.Live{}, fmt.Errorf("inspect process %d: mach error %d", pid, int(kr))
	}
	if e := C.inspectCode(C.int(pid), &l); e != 0 {
		return respond.Live{}, fmt.Errorf("read the code signature of process %d: %w", pid, errno(e))
	}
	p := event.Process{
		PID:            pid,
		PIDVersion:     uint32(l.token.val[7]),
		PPID:           int(k.Eproc.Ppid),
		Executable:     event.CanonicalPath(C.GoString(&l.path[0])),
		SigningID:      C.GoString(&l.identity[8]),
		TeamID:         C.GoString(&l.team[8]),
		PlatformBinary: l.flags&csPlatformBinary != 0,
		SignatureValid: l.flags&csValid != 0,
		Hardened:       l.flags&csRuntime != 0,
		UID:            uint32(l.token.val[1]),
	}
	if l.has_cdhash != 0 {
		var h [20]byte
		for i := range h {
			h[i] = byte(l.cdhash[i])
		}
		p.CDHash = hex.EncodeToString(h[:])
	}
	return respond.Live{
		Process:   p,
		Start:     time.Unix(k.Proc.P_starttime.Sec, int64(k.Proc.P_starttime.Usec)*1000),
		Suspended: l.suspend_count > 0 || k.Proc.P_stat == sStop,
	}, nil
}

// pExiting is P_WEXIT (sys/proc.h). The kernel sets it when a process starts
// to exit.
const pExiting = 0x00002000

// gone reports whether pid has exited or is exiting, after a call on it
// failed. Either way it runs no more of its code.
func gone(pid int) bool {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	return err != nil || k.Proc.P_stat == sZombie || k.Proc.P_flag&pExiting != 0
}

// Suspend is pid_suspend. It fails if pid_suspend already stopped the
// process.
func (Control) Suspend(pid int) error { return errno(C.suspendPID(C.int(pid))) }

// Unsuspend is pid_resume. It undoes only pid_suspend, not SIGSTOP.
func (Control) Unsuspend(pid int) error { return errno(C.resumePID(C.int(pid))) }

// Signal reaches only the process with this PID and pidversion.
func (Control) Signal(pid int, pidversion uint32, s respond.Signal) error {
	n, ok := map[respond.Signal]unix.Signal{
		respond.SignalStop: unix.SIGSTOP, respond.SignalContinue: unix.SIGCONT, respond.SignalKill: unix.SIGKILL,
	}[s]
	if !ok || pid <= 0 {
		return fmt.Errorf("signal %d to process %d: %w", s, pid, unix.EINVAL)
	}
	return errno(C.signalExact(C.int(pid), C.uint(pidversion), C.int(n)))
}

func errno(e C.int) error {
	switch {
	case e == 0:
		return nil
	case unix.Errno(e) == unix.ESRCH:
		return detect.ErrNoProcess
	}
	return unix.Errno(e)
}
