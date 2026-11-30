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
