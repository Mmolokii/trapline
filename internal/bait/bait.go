// Package bait is Trapline's bait engine: the catalog of decoys, the
// generators that produce their content, and (from #19 and #20) the planner
// that places them under the safety rules of ADR 0007 and the manifest that
// records them.
//
// # Generators
//
// A Generator turns a random source and the current time into files. It
// never touches the filesystem: the planner decides where (and whether)
// the files are written. Every generator must meet the anti-fingerprinting
// contract, which property tests check for every generator in the catalog:
//
//   - Two installs never produce the same content for any file.
//   - No path or content contains "trapline" in any case (ASCII or UTF-16).
//   - Modification times are in the past, between MinAge and MaxAge, and no
//     two files in one install share one. They have sub-second precision,
//     as real files do, so a whole-second timestamp can't mark a bait.
//   - Paths are relative, clean, and stay below the decoy's root.
//   - Modes are permission bits only, never executable, never group- or
//     world-writable.
//
// Production generators draw from NewRand, which is backed by crypto/rand,
// so no seed is shared between installs. Tests use NewSeededRand.
package bait

import (
	crand "crypto/rand"
	"encoding/binary"
	"io/fs"
	"math/rand/v2"
	"time"
)

// File is one file of a decoy, relative to its root.
type File struct {
	// Path is slash-separated and relative to the decoy's root
	// (e.g. "exodus.wallet/seed.seco").
	Path string
	// Content is the file's bytes.
	Content []byte
	// Mode is the permission bits the real app would create the file with.
	Mode fs.FileMode
	// ModTime is the back-dated modification time to set after writing.
	ModTime time.Time
}

// Generator produces a decoy's files. It must be deterministic for a given
// random source and time, and must not read or write the filesystem.
type Generator func(r *rand.Rand, now time.Time) ([]File, error)

// Limits on how far back modification times go. A bait that looks a few
// weeks to a couple of years old is ordinary; one dated today, or a decade
// ago, stands out.
const (
	MinAge = 14 * 24 * time.Hour
	MaxAge = 2 * 365 * 24 * time.Hour
)

// cryptoSource is a rand.Source that reads crypto/rand, so no two installs
// can share a seed. crypto/rand.Read never returns an error (Go 1.24+).
type cryptoSource struct{}

func (cryptoSource) Uint64() uint64 {
	var b [8]byte
	_, _ = crand.Read(b[:])
	return binary.LittleEndian.Uint64(b[:])
}

// NewRand returns the random source for production use, backed by
// crypto/rand.
func NewRand() *rand.Rand {
	return rand.New(cryptoSource{}) //nolint:gosec // G404: the source is crypto/rand; math/rand/v2 only supplies the IntN-style API
}

// NewSeededRand returns a deterministic random source, for tests only.
func NewSeededRand(seed [32]byte) *rand.Rand {
	return rand.New(rand.NewChaCha8(seed)) //nolint:gosec // G404: deterministic by design, for tests only
}

// Backdate returns a time between minAge and maxAge before now, with a random
// sub-second part. Generators use it for every ModTime, so each file gets its
// own plausible age.
func Backdate(r *rand.Rand, now time.Time, minAge, maxAge time.Duration) time.Time {
	if maxAge <= minAge {
		return now.Add(-minAge).Add(-time.Duration(1 + r.Int64N(int64(time.Second)-1)))
	}
	return now.Add(-minAge - time.Duration(r.Int64N(int64(maxAge-minAge))))
}
