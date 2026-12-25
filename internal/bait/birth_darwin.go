package bait

import "golang.org/x/sys/unix"

// birthOf is a file's birth time in nanoseconds since 1970 (#91).
func birthOf(st *unix.Stat_t) int64 { return unix.TimespecToNsec(st.Btim) }
