//go:build unix && !darwin

package bait

// onLocalVolume isn't known here; Trapline only runs on macOS.
func onLocalVolume(string) bool { return true }
