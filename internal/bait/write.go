package bait

import (
	"fmt"
	"strings"
)

// Writer plants planned decoys into one user's home directory and removes
// them again. It runs as root (under sudo or in the daemon) and writes as the
// user: every directory and file it creates is chowned to UID:GID through
// the open descriptor.
//
// Its checks repeat the planner's at write time, because the user's home is
// writable by code running as the user, which may be the attacker (threat
// model T7):
//
//   - The home and every directory on the way are opened one component at a
//     time with O_NOFOLLOW relative to the previous one, so a symlink
//     anywhere means an error, never a write elsewhere.
//   - Existing directories must be owned by the user and not writable by
//     group or others.
//   - Files are created with O_CREAT|O_EXCL|O_NOFOLLOW: an existing file or
//     symlink at the target is never replaced (ADR 0007 rule 1).
//   - The deny list is checked again (rule 2).
//   - On any failure, everything created for the decoy so far is removed.
//
// Remove deletes recorded entries only if their identity still matches (see
// Entry), and directories only if empty (rule 5). It never follows a symlink
// either.
type Writer struct {
	// Home is the user's home directory (absolute, not a symlink).
	Home string
	// UID and GID own everything the writer creates.
	UID, GID int
}

// Entry is one directory or file the writer created.
type Entry struct {
	// Path is slash-separated and relative to the home directory.
	Path string `json:"path"`
	// Dir is true for a directory.
	Dir bool `json:"dir,omitempty"`
	// Dev is the device number when it was created, in event.File's
	// encoding (the dev_t bit pattern as uint32). It's only a record: macOS
	// renumbers volumes across restarts (#91), so it never decides identity.
	Dev uint64 `json:"dev"`
	// Inode and Birth identify it, on whatever volume holds Path now. Birth
	// is its birth time in nanoseconds since 1970, read after Trapline set
	// its times (back-dating moves it). Zero means the entry predates #91:
	// a directory is then identified by inode, a file by inode and SHA256.
	Inode uint64 `json:"inode"`
	Birth int64  `json:"birth,omitempty"`
	// SHA256 is the content hash of a file, hex-encoded.
	SHA256 string `json:"sha256,omitempty"`
}

// Outcome is what Remove did with one entry.
type Outcome int

const (
	// Removed means the entry was deleted.
	Removed Outcome = iota
	// Missing means it was already gone.
	Missing
	// Changed means something else is there now (a different inode, a
	// symlink, a different type); it was left alone.
	Changed
	// NotEmpty means a directory we created now holds something we didn't;
	// it was left alone.
	NotEmpty
	// Failed means an error stopped the check or the removal.
	Failed
	// NotVerified means a file from a manifest without birth times has the
	// recorded inode but not the recorded content, so it can't be told apart
	// from someone else's file on a reused inode; it was left alone.
	NotVerified
)

func (o Outcome) String() string {
	switch o {
	case Removed:
		return "removed"
	case Missing:
		return "missing"
	case Changed:
		return "changed"
	case NotEmpty:
		return "not empty"
	case NotVerified:
		return "unverified"
	default:
		return "failed"
	}
}

// RemoveResult is the outcome for one entry.
type RemoveResult struct {
	Entry   Entry
	Outcome Outcome
	Err     error
}

// State is what Check found for one entry.
type State int

const (
	// Intact means the entry is there, unchanged (same inode; same content
	// for a file).
	Intact State = iota
	// Modified means the file is the one planted (same inode) but its
	// content changed.
	Modified
	// Absent means nothing is there.
	Absent
	// Replaced means something else is there now (another inode, a symlink,
	// another type, or a parent directory that isn't ours any more).
	Replaced
	// Unchecked means an error stopped the check.
	Unchecked
	// Unverified means a file from a manifest without birth times has the
	// recorded inode but other content: it may be the bait, edited, or
	// someone else's file on a reused inode. Remove leaves it alone and
	// RemoveAll keeps it in the manifest.
	Unverified
)

func (s State) String() string {
	switch s {
	case Intact:
		return "intact"
	case Modified:
		return "modified"
	case Absent:
		return "missing"
	case Replaced:
		return "replaced"
	case Unverified:
		return "unverified"
	default:
		return "unchecked"
	}
}

// Ours reports whether the entry Trapline created is still on disk, so a
// residue check after remove counts it.
func (s State) Ours() bool { return s == Intact || s == Modified }

// Unresolved reports whether the check couldn't tell what's at the path, so
// the entry must stay in the manifest.
func (s State) Unresolved() bool { return s == Unchecked || s == Unverified }

// CheckResult is the state of one entry.
type CheckResult struct {
	Entry Entry
	State State
	// Dev is the device number of the volume holding the entry now, in
	// event.File's encoding, when State is Ours: the matcher indexes it.
	Dev uint64
	// Moved is where a file that isn't at its path is now, in full, if
	// Locate found it. Dev is then set too.
	Moved string
	Err   error
}

// RollbackError is a failed Write whose rollback couldn't remove everything
// it had created (#79). Left are those entries, still on disk; the caller
// must record them so remove can retry, and must not report a clean disk.
type RollbackError struct {
	Err  error
	Left []Entry
}

func (e *RollbackError) Error() string {
	paths := make([]string, len(e.Left))
	for i, l := range e.Left {
		paths[i] = "~/" + l.Path
		if l.Dir {
			paths[i] += "/"
		}
	}
	return fmt.Sprintf("%v; rolling back left %s on disk", e.Err, strings.Join(paths, ", "))
}

func (e *RollbackError) Unwrap() error { return e.Err }

// leftovers returns the entries a Remove didn't get rid of. Missing counts as
// gone.
func leftovers(results []RemoveResult) []Entry {
	var left []Entry
	for _, r := range results {
		if r.Outcome != Removed && r.Outcome != Missing {
			left = append(left, r.Entry)
		}
	}
	return left
}
