package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/Mmolokii/trapline/internal/bait"
	"github.com/Mmolokii/trapline/internal/platform/darwin"
)

type appsDeps struct {
	lookup     bait.BundleLookup
	systemApps string
	targetHome func() (string, error)
}

func liveAppsDeps() appsDeps {
	return appsDeps{lookup: darwin.AppsWithBundleID, systemApps: "/Applications", targetHome: targetUserHome}
}

// targetUserHome is the home directory of the user Trapline acts for: the
// user who ran sudo, when running under sudo, otherwise the current user.
func targetUserHome() (string, error) {
	if uid := os.Getenv("SUDO_UID"); uid != "" && os.Geteuid() == 0 {
		u, err := user.LookupId(uid)
		if err != nil {
			return "", fmt.Errorf("looking up SUDO_UID %s: %w", uid, err)
		}
		return u.HomeDir, nil
	}
	return os.UserHomeDir()
}

func newDebugAppsCommand(deps appsDeps) *cobra.Command {
	var home string
	cmd := &cobra.Command{
		Use:   "apps",
		Short: "Show which imitated apps count as installed, and why",
		Long: `Checks every app a decoy imitates (wallets, browsers) the way the bait
planner will: /Applications and its subfolders, ~/Applications, Launch
Services by bundle ID, and the app's data directory. A decoy is only
planted for an app with no evidence at all (ADR 0007, rule 3).

Run with sudo to check as the planner will, for the user who ran sudo.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runDebugApps(cmd.OutOrStdout(), deps, home)
		},
	}
	cmd.Flags().StringVar(&home, "home", "", "home directory to check (default: the user who ran sudo, or you)")
	return cmd
}

func runDebugApps(w io.Writer, deps appsDeps, home string) error {
	if home == "" {
		h, err := deps.targetHome()
		if err != nil {
			return err
		}
		home = h
	}
	if !filepath.IsAbs(home) {
		return fmt.Errorf("home %q is not absolute", home)
	}
	det := bait.AppDetector{Home: home, SystemAppsDir: deps.systemApps, LookupBundleID: deps.lookup}
	fmt.Fprintf(w, "Home: %s\n\n", home)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "CATEGORY\tDECOY\tAPP\tSTATUS\tEVIDENCE")
	var unsure int
	for _, c := range bait.Catalog() {
		for _, d := range c.Decoys {
			if d.App == nil {
				continue
			}
			ev, err := det.Detect(d)
			status, detail := "not installed", "-"
			switch {
			case err != nil:
				unsure++
				status, detail = "unsure (skip)", err.Error()
			case bait.Installed(ev):
				status = "installed (skip)"
				parts := make([]string, len(ev))
				for i, e := range ev {
					parts[i] = e.String()
				}
				detail = strings.Join(parts, "; ")
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", c.Name, d.Name, d.App.Name, status, detail)
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if unsure > 0 {
		return errors.New("some apps couldn't be checked; their decoys would be skipped")
	}
	return nil
}
