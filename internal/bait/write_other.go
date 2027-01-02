//go:build !unix

package bait

import (
	"errors"
	"fmt"
)

// Write needs the Unix *at system calls; Trapline only plants on macOS.
func (w Writer) Write(Item) ([]Entry, error) {
	return nil, fmt.Errorf("planting baits: %w", errors.ErrUnsupported)
}

// Remove needs the Unix *at system calls; Trapline only plants on macOS.
func (w Writer) Remove(entries []Entry) []RemoveResult {
	out := make([]RemoveResult, len(entries))
	for i, e := range entries {
		out[i] = RemoveResult{Entry: e, Outcome: Failed, Err: errors.ErrUnsupported}
	}
	return out
}

// Check needs the Unix *at system calls; Trapline only plants on macOS.
func (w Writer) Check(entries []Entry) []CheckResult {
	out := make([]CheckResult, len(entries))
	for i, e := range entries {
		out[i] = CheckResult{Entry: e, State: Unchecked, Err: errors.ErrUnsupported}
	}
	return out
}

// Locate finds nothing here; Trapline only plants on macOS.
func (w Writer) Locate([]CheckResult, func(folder string, inode uint64) (string, error)) {}
