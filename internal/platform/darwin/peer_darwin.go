//go:build darwin && cgo

package darwin

/*
#include <bsm/libbsm.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/un.h>

// peerToken reads the audit token of the process that used the other end last.
static int peerToken(int fd, unsigned int *pid, unsigned int *pidversion) {
	audit_token_t tok;
	socklen_t n = sizeof(tok);
	if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &tok, &n) != 0) return errno;
	if (n != sizeof(tok)) return EINVAL;
	*pid = tok.val[5];
	*pidversion = tok.val[7];
	return 0;
}
*/
import "C"

import (
	"fmt"
	"net"

	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/event"
)

// Program returns what the process that last used the other end of a Unix
// socket runs now, which may not be what it ran when it sent something. If it
// has exited, the error is detect.ErrNoProcess.
func Program(c net.Conn) (event.Process, error) {
	u, ok := c.(*net.UnixConn)
	if !ok {
		return event.Process{}, fmt.Errorf("%T is not a Unix socket", c)
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return event.Process{}, err
	}
	var pid, pidversion C.uint
	var e C.int
	if err := raw.Control(func(fd uintptr) { e = C.peerToken(C.int(fd), &pid, &pidversion) }); err != nil {
		return event.Process{}, err
	}
	if e != 0 {
		return event.Process{}, fmt.Errorf("LOCAL_PEERTOKEN: %w", errno(e))
	}
	l, err := Control{}.Inspect(int(pid))
	if err != nil {
		return event.Process{}, err
	}
	if l.Process.PIDVersion != uint32(pidversion) {
		return event.Process{}, fmt.Errorf("%w: PID %d has another program now", detect.ErrNoProcess, int(pid))
	}
	return l.Process, nil
}
