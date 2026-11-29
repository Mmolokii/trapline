package event

import (
	"path"
	"strings"
)

// macOS keeps /tmp, /var and /etc as symlinks into /private. The kernel
// reports the real path, while people and config files usually write the
// short one. Canonical paths always use the /private form.
var privateAliases = [...]string{"/tmp", "/var", "/etc"}

// CanonicalPath returns the form of an absolute path that the pipeline
// compares: cleaned (no "." or ".." elements, duplicate or trailing slashes)
// and with /tmp, /var and /etc rewritten to their /private targets. It is
// pure string manipulation: it never touches the filesystem, so it can't
// resolve other symlinks and doesn't fold case.
//
// Case: APFS volumes are usually case-insensitive, so "Seed.seco" and
// "seed.seco" can name the same file. Path comparison doesn't catch that;
// the (dev, inode) index does (BUILD_PROMPT §0.6).
//
// A relative or empty path returns "" because it can't be compared safely.
func CanonicalPath(p string) string {
	if !strings.HasPrefix(p, "/") {
		return ""
	}
	p = path.Clean(p)
	for _, alias := range privateAliases {
		if p == alias || strings.HasPrefix(p, alias+"/") {
			return "/private" + p
		}
	}
	return p
}

// IsCanonical reports whether p is already in canonical form.
func IsCanonical(p string) bool {
	return p != "" && CanonicalPath(p) == p
}
