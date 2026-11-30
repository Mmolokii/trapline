package bait

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Signal is one way an app can be found installed (ADR 0007, rule 3).
type Signal string

const (
	// SignalSystemApps means the bundle is in /Applications.
	SignalSystemApps Signal = "applications"
	// SignalSystemAppsSubfolder means the bundle is one folder down in
	// /Applications (Setapp, Utilities, vendor folders).
	SignalSystemAppsSubfolder Signal = "applications-subfolder"
	// SignalUserApps means the bundle is in ~/Applications.
	SignalUserApps Signal = "user-applications"
	// SignalLaunchServices means Launch Services knows an app with the bundle ID,
	// wherever it is.
	SignalLaunchServices Signal = "launch-services"
	// SignalDataDir means the app's data directory exists, so the app is or was
	// installed and its real data may be there.
	SignalDataDir Signal = "data-directory"
)

// Evidence is one signal that an app is installed, with what was found.
type Evidence struct {
	Signal Signal
	Detail string // the path found
}

func (e Evidence) String() string { return string(e.Signal) + ": " + e.Detail }

// Installed reports whether any evidence was found.
func Installed(ev []Evidence) bool { return len(ev) > 0 }

// BundleLookup returns the paths of apps Launch Services knows with a bundle
// ID: none (and no error) if there are none. The darwin implementation is
// platform/darwin.AppsWithBundleID.
type BundleLookup func(bundleID string) ([]string, error)

// AppDetector decides whether the app a decoy imitates is installed. It
// checks every signal and reports all it finds, so `baits plant --explain`
// can say why a decoy was skipped.
//
// A check that fails for any reason other than "doesn't exist" is an error,
// never "not installed": the planner skips a decoy it can't be sure about,
// because guessing wrong would put a decoy over an app's real data.
type AppDetector struct {
	// Home is the target user's home directory (absolute).
	Home string
	// SystemAppsDir is /Applications; tests point it elsewhere.
	SystemAppsDir string
	// LookupBundleID queries Launch Services.
	LookupBundleID BundleLookup

	lstat func(string) (fs.FileInfo, error) // os.Lstat; replaced in tests
}

// Detect returns the evidence that d's app is installed. d must be an app
// decoy (d.App set).
func (a AppDetector) Detect(d Decoy) ([]Evidence, error) {
	switch {
	case d.App == nil:
		return nil, fmt.Errorf("decoy %s imitates no app", d.Name)
	case !filepath.IsAbs(a.Home):
		return nil, fmt.Errorf("home %q is not absolute", a.Home)
	case a.LookupBundleID == nil:
		return nil, errors.New("no Launch Services lookup configured")
	}
	lstat := a.lstat
	if lstat == nil {
		lstat = os.Lstat
	}
	var ev []Evidence
	exists := func(sig Signal, p string) error {
		_, err := lstat(p)
		switch {
		case err == nil:
			ev = append(ev, Evidence{sig, p})
			return nil
		case errors.Is(err, fs.ErrNotExist):
			return nil
		default:
			return fmt.Errorf("checking %s: %w", p, err)
		}
	}

	subfolders, err := appSubfolders(a.SystemAppsDir)
	if err != nil {
		return nil, err
	}
	for _, b := range d.App.Bundles {
		if err := exists(SignalSystemApps, filepath.Join(a.SystemAppsDir, b)); err != nil {
			return nil, err
		}
		for _, sub := range subfolders {
			if err := exists(SignalSystemAppsSubfolder, filepath.Join(sub, b)); err != nil {
				return nil, err
			}
		}
		if err := exists(SignalUserApps, filepath.Join(a.Home, "Applications", b)); err != nil {
			return nil, err
		}
	}
	for _, id := range d.App.BundleIDs {
		paths, err := a.LookupBundleID(id)
		if err != nil {
			return nil, fmt.Errorf("launch services lookup of %s: %w", id, err)
		}
		for _, p := range paths {
			ev = append(ev, Evidence{SignalLaunchServices, p})
		}
	}
	for _, r := range d.Roots {
		if err := exists(SignalDataDir, filepath.Join(a.Home, filepath.FromSlash(r))); err != nil {
			return nil, err
		}
	}
	return ev, nil
}

// appSubfolders lists the plain folders (not .app bundles) directly inside
// dir. A missing dir has none.
func appSubfolders(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("listing %s: %w", dir, err)
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() && !strings.HasSuffix(e.Name(), ".app") {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out, nil
}
