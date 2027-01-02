//go:build darwin && cgo

package darwin

/*
#include <stdlib.h>
#include <sys/fsgetpath.h>
#include <sys/mount.h>
#include <sys/param.h>

static ssize_t pathOf(const char *folder, uint64_t inode, char *buf, size_t size) {
	struct statfs fs;
	if (statfs(folder, &fs) != 0) return -1;
	return fsgetpath(buf, size, &fs.f_fsid, inode);
}
*/
import "C"

import (
	"fmt"
	"unsafe"
)

// PathOf returns where the file with this inode is now, on the volume that
// holds folder. It fails if the file was deleted. It doesn't open the file.
func PathOf(folder string, inode uint64) (string, error) {
	dir := C.CString(folder)
	defer C.free(unsafe.Pointer(dir))
	var buf [C.MAXPATHLEN]C.char
	if n, err := C.pathOf(dir, C.uint64_t(inode), &buf[0], C.size_t(len(buf))); n <= 0 {
		return "", fmt.Errorf("finding file %d: %w", inode, err)
	}
	return C.GoString(&buf[0]), nil
}
