//go:build darwin && cgo

package darwin

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <Security/Security.h>
#include <mach/mach.h>

// vouched is satisfied by code Apple notarized or distributes through the
// Mac App Store (the certificate extension marks the store's signature;
// store apps aren't notarized).
#define VOUCHED "notarized or (anchor apple generic and " \
	"certificate leaf[field.1.2.840.113635.100.6.1.9] exists)"

// checkRunning checks the running process (pid, pidversion) against VOUCHED,
// without using the network. The kernel looks a process up by those two
// fields of the audit token (audit_token_to_pid and _to_pidversion).
static OSStatus checkRunning(int pid, unsigned int pidversion) {
	OSStatus st = errSecAllocate;
	SecCodeRef code = NULL;
	SecRequirementRef req = NULL;
	CFDictionaryRef attrs = NULL;
	audit_token_t tok = {{0}};
	tok.val[5] = (unsigned int)pid;
	tok.val[7] = pidversion;
	CFDataRef data = CFDataCreate(NULL, (const UInt8 *)&tok, sizeof(tok));
	if (data == NULL) goto out;
	attrs = CFDictionaryCreate(NULL, (const void **)&kSecGuestAttributeAudit, (const void **)&data, 1,
		&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	if (attrs == NULL) goto out;
	if ((st = SecCodeCopyGuestWithAttributes(NULL, attrs, kSecCSDefaultFlags, &code)) != errSecSuccess) goto out;
	if ((st = SecRequirementCreateWithString(CFSTR(VOUCHED), kSecCSDefaultFlags, &req)) != errSecSuccess) goto out;
	st = SecCodeCheckValidity(code, kSecCSNoNetworkAccess, req);
out:
	if (req) CFRelease(req);
	if (code) CFRelease(code);
	if (attrs) CFRelease(attrs);
	if (data) CFRelease(data);
	return st;
}

// pidVersion reads a process's pidversion from its audit token.
static kern_return_t pidVersion(int pid, unsigned int *out) {
	mach_port_t task = MACH_PORT_NULL;
	kern_return_t kr = task_name_for_pid(mach_task_self(), pid, &task);
	if (kr != KERN_SUCCESS) return kr;
	audit_token_t tok;
	mach_msg_type_number_t n = TASK_AUDIT_TOKEN_COUNT;
	kr = task_info(task, TASK_AUDIT_TOKEN, (task_info_t)&tok, &n);
	mach_port_deallocate(mach_task_self(), task);
	if (kr == KERN_SUCCESS) *out = tok.val[7];
	return kr;
}
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
)

func checkCode(pid int, pidversion uint32) (int, error) {
	return int(C.checkRunning(C.int(pid), C.uint(pidversion))), nil
}

// fetchTicket has codesign look online for path's notarization ticket, which
// macOS then remembers. Whether it found one is for the next checkCode to
// say, so codesign's own verdict (any exit status) is ignored.
func fetchTicket(ctx context.Context, path string) error {
	return runToEnd(ctx, exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "--ignore-resources", "--check-notarization", "-R=notarized", "--", path)) //nolint:gosec // fixed program; path is absolute, from the kernel
}

// runToEnd runs cmd and accepts any exit status, but not being cut off by
// ctx: a killed command also reports an exit status.
func runToEnd(ctx context.Context, cmd *exec.Cmd) error {
	err := cmd.Run()
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return nil
	}
	return err
}

// PIDVersion returns the pidversion of a running process: with the PID, it
// identifies one process instance (ADR 0003). Another user's process needs
// root.
func PIDVersion(pid int) (uint32, error) {
	var v C.uint
	if kr := C.pidVersion(C.int(pid), &v); kr != C.KERN_SUCCESS {
		return 0, fmt.Errorf("pidversion of process %d: mach error %d", pid, int(kr))
	}
	return uint32(v), nil
}
