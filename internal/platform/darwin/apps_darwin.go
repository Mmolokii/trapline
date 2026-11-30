//go:build darwin && cgo

// Package darwin holds Trapline's macOS-only integrations. So far: Launch
// Services lookup for installed-app detection (#18).
package darwin

/*
#cgo LDFLAGS: -framework CoreServices -framework CoreFoundation
#include <CoreServices/CoreServices.h>
#include <stdlib.h>

// lsLookup returns the apps Launch Services knows with bundle ID bid as a
// CFArray of CFURLs, or NULL with *code set: kLSApplicationNotFoundErr when
// there are none, another code on a real failure.
static CFArrayRef lsLookup(const char *bid, long *code) {
	*code = 0;
	CFStringRef s = CFStringCreateWithCString(NULL, bid, kCFStringEncodingUTF8);
	if (s == NULL) { *code = -1; return NULL; }
	CFErrorRef err = NULL;
	CFArrayRef arr = LSCopyApplicationURLsForBundleIdentifier(s, &err);
	CFRelease(s);
	if (arr == NULL) {
		*code = err ? (long)CFErrorGetCode(err) : (long)kLSApplicationNotFoundErr;
		if (err) CFRelease(err);
	}
	return arr;
}

static long lsCount(CFArrayRef arr) { return (long)CFArrayGetCount(arr); }

// lsPath writes the i'th URL's filesystem path into buf; 0 on failure.
static int lsPath(CFArrayRef arr, long i, char *buf, long len) {
	CFURLRef u = (CFURLRef)CFArrayGetValueAtIndex(arr, i);
	return CFURLGetFileSystemRepresentation(u, true, (UInt8 *)buf, len) ? 1 : 0;
}

static void lsRelease(CFArrayRef arr) { CFRelease(arr); }
*/
import "C"

import (
	"fmt"
	"strings"
	"unsafe"
)

// notFound is kLSApplicationNotFoundErr (LSInfo.h).
const notFound = -10814

// AppsWithBundleID returns the paths of every app Launch Services knows with
// bundleID, or none. It implements bait.BundleLookup. Measured on macOS
// 27.2.1: run as root (under sudo) it sees the same apps as the console user,
// including ones in ~/Applications, so `sudo trapline baits plant` needn't
// switch users to ask.
func AppsWithBundleID(bundleID string) ([]string, error) {
	if bundleID == "" || strings.ContainsRune(bundleID, 0) {
		return nil, fmt.Errorf("invalid bundle ID %q", bundleID)
	}
	cs := C.CString(bundleID)
	defer C.free(unsafe.Pointer(cs))
	var code C.long
	arr := C.lsLookup(cs, &code)
	if arr == 0 {
		if code == notFound {
			return nil, nil
		}
		return nil, fmt.Errorf("LSCopyApplicationURLsForBundleIdentifier(%s): error %d", bundleID, int(code))
	}
	defer C.lsRelease(arr)
	n := int(C.lsCount(arr))
	paths := make([]string, 0, n)
	buf := make([]byte, 4096)
	for i := range n {
		if C.lsPath(arr, C.long(i), (*C.char)(unsafe.Pointer(&buf[0])), C.long(len(buf))) == 0 {
			return nil, fmt.Errorf("%s: app %d has no filesystem path", bundleID, i)
		}
		paths = append(paths, C.GoString((*C.char)(unsafe.Pointer(&buf[0]))))
	}
	return paths, nil
}
