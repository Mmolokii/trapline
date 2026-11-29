// Package version holds build metadata. The variables are set at link time:
//
//	go build -ldflags "-X github.com/Mmolokii/trapline/internal/version.Version=v0.1.0 ..."
//
// GoReleaser sets all three for release builds; local builds report "dev".
package version

import (
	"fmt"
	"runtime"
)

var (
	// Version is the semantic version of the build, e.g. "v0.1.0".
	Version = "dev"
	// Commit is the git commit the binary was built from.
	Commit = "none"
	// Date is the build time in RFC 3339 format.
	Date = "unknown"
)

// Info is the build metadata of the running binary.
type Info struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	Date      string `json:"date"`
	GoVersion string `json:"goVersion"`
	Platform  string `json:"platform"`
}

// Get returns the build metadata of the running binary.
func Get() Info {
	return Info{
		Version:   Version,
		Commit:    Commit,
		Date:      Date,
		GoVersion: runtime.Version(),
		Platform:  runtime.GOOS + "/" + runtime.GOARCH,
	}
}

// String formats the metadata on one line, for `trapline version`.
func (i Info) String() string {
	return fmt.Sprintf("trapline %s (commit %s, built %s, %s, %s)",
		i.Version, i.Commit, i.Date, i.GoVersion, i.Platform)
}
