package ipc

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// peerUID returns the effective uid of the process that connected (or, for a
// client, that listens). It is what getpeereid(3) reads: the kernel recorded
// it at that moment, so the process can't choose or change it.
func peerUID(c net.Conn) (int, error) {
	u, ok := c.(*net.UnixConn)
	if !ok {
		return 0, fmt.Errorf("%T is not a Unix socket", c)
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Xucred
	var errCred error
	if err := raw.Control(func(fd uintptr) {
		cred, errCred = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if errCred != nil {
		return 0, fmt.Errorf("LOCAL_PEERCRED: %w", errCred)
	}
	if cred.Version != 0 { // XUCRED_VERSION
		return 0, fmt.Errorf("LOCAL_PEERCRED: unknown version %d", cred.Version)
	}
	return int(cred.Uid), nil
}
