//go:build unix && !darwin

package bait

import "golang.org/x/sys/unix"

// birthOf returns 0: stat has no birth time here, and Trapline only plants
// on macOS. Entries then fall back to the rules for older manifests.
func birthOf(*unix.Stat_t) int64 { return 0 }
