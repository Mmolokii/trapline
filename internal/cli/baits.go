package cli

import (
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/user"
	"path"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/Mmolokii/trapline/internal/bait"
	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/platform/darwin"
)

// targetUser is the account baits are planted for.
type targetUser struct {
	Home     string
	UID, GID int
}

type baitsDeps struct {
	euid         func() int
	target       func(euid int) (targetUser, error)
	loadConfig   func() (config.Config, error)
	manifestPath string
	// manifestOwner is the uid the manifest must belong to: root.
	manifestOwner int
	lookup        bait.BundleLookup
	systemApps    string
	now           func() time.Time
	rand          func() *rand.Rand
}

func liveBaitsDeps() baitsDeps {
	return baitsDeps{
		euid:   os.Geteuid,
		target: sudoTarget,
		loadConfig: func() (config.Config, error) {
			c, _, err := config.Load(config.DefaultPath)
			return c, err
		},
		manifestPath:  bait.DefaultManifestPath,
		manifestOwner: 0,
		lookup:        darwin.AppsWithBundleID,
		systemApps:    "/Applications",
		now:           time.Now,
		rand:          bait.NewRand,
	}
}

// sudoTarget is the user who ran sudo. Planting into root's own home is
// refused: baits belong in the account a stealer would run as.
func sudoTarget(euid int) (targetUser, error) {
	if euid != 0 {
		u, err := user.Current()
		if err != nil {
			return targetUser{}, err
		}
		return lookedUp(u)
	}
	id := os.Getenv("SUDO_UID")
	if id == "" || id == "0" {
		return targetUser{}, errors.New("run this with sudo from the account to protect, not as root directly")
	}
	u, err := user.LookupId(id)
	if err != nil {
		return targetUser{}, fmt.Errorf("looking up SUDO_UID %s: %w", id, err)
	}
	return lookedUp(u)
}

func lookedUp(u *user.User) (targetUser, error) {
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return targetUser{}, fmt.Errorf("uid %q: %w", u.Uid, err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return targetUser{}, fmt.Errorf("gid %q: %w", u.Gid, err)
	}
	return targetUser{Home: u.HomeDir, UID: uid, GID: gid}, nil
}

var errNeedsRoot = errors.New("needs root: run it with sudo")

func newBaitsCommand(deps baitsDeps) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "baits",
		Short: "Plant, list and remove decoy files",
		Long: `Manages the decoys in your home directory. Each is planted only where
the safety rules allow (ADR 0007): never over an existing file, never where
a real tool reads automatically, never for an app that is installed.

Run with sudo from the account to protect.`,
	}
	var dryRun bool
	plant := &cobra.Command{
		Use:   "plant",
		Short: "Plant every enabled decoy that isn't planted yet",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runBaitsPlant(cmd.OutOrStdout(), deps, dryRun)
		},
	}
	plant.Flags().BoolVar(&dryRun, "dry-run", false, "show what would be planted and what would be skipped, and write nothing")
	list := &cobra.Command{
		Use:   "list",
		Short: "List every planted file and directory, and its state",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runBaitsList(cmd.OutOrStdout(), deps)
		},
	}
	remove := &cobra.Command{
		Use:   "remove",
		Short: "Remove every planted decoy, then check nothing is left",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runBaitsRemove(cmd.OutOrStdout(), deps)
		},
	}
	cmd.AddCommand(plant, list, remove)
	return cmd
}

// session gathers what every baits command needs.
type session struct {
	user     targetUser
	cfg      config.Config
	writer   bait.Writer
	manifest bait.Manifest
	readable bool // false when the manifest couldn't be read (dry run without root)
	save     func(bait.Manifest) error
}

func openSession(deps baitsDeps, needRoot bool) (*session, error) {
	euid := deps.euid()
	if needRoot && euid != 0 {
		return nil, errNeedsRoot
	}
	u, err := deps.target(euid)
	if err != nil {
		return nil, err
	}
	cfg, err := deps.loadConfig()
	if err != nil {
		return nil, err
	}
	s := &session{
		user: u, cfg: cfg,
		writer: bait.Writer{Home: u.Home, UID: u.UID, GID: u.GID},
		save:   func(m bait.Manifest) error { return m.Save(deps.manifestPath) },
	}
	s.manifest, err = bait.LoadManifest(deps.manifestPath, deps.manifestOwner)
	switch {
	case err == nil:
		s.readable = true
	case !needRoot && errors.Is(err, os.ErrPermission):
		s.manifest = bait.Manifest{V: 1}
	default:
		return nil, err
	}
	return s, nil
}

func (s *session) planner(deps baitsDeps) bait.Planner {
	return bait.Planner{
		Home:       s.user.Home,
		Categories: s.cfg.Baits.Categories,
		Detector:   bait.AppDetector{Home: s.user.Home, SystemAppsDir: deps.systemApps, LookupBundleID: deps.lookup},
		Rand:       deps.rand(),
		Now:        deps.now(),
	}
}

func tilde(rel string) string { return "~/" + rel }

func filePaths(root string, files []bait.File) string {
	parts := make([]string, len(files))
	for i, f := range files {
		parts[i] = tilde(path.Join(root, f.Path))
	}
	return strings.Join(parts, ", ")
}

func entryFiles(entries []bait.Entry) string {
	var parts []string
	for _, e := range entries {
		if !e.Dir {
			parts = append(parts, tilde(e.Path))
		}
	}
	return strings.Join(parts, ", ")
}

func printSkips(tw io.Writer, skips []bait.Skip) {
	for _, sk := range skips {
		fmt.Fprintf(tw, "skipped\t%s\t%s\t%s\n", sk.Category, sk.Decoy, sk.Reason)
	}
}

func runBaitsPlant(w io.Writer, deps baitsDeps, dryRun bool) error {
	s, err := openSession(deps, !dryRun)
	if err != nil {
		return err
	}
	p := s.planner(deps)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if dryRun {
		fmt.Fprintf(w, "Dry run for %s (uid %d). Nothing is written.\n", s.user.Home, s.user.UID)
		if !s.readable {
			fmt.Fprintln(w, "The manifest needs root to read, so decoys already planted aren't shown as such.")
		}
		fmt.Fprintln(w)
		p.Planted = map[string]bool{}
		for _, b := range s.manifest.Baits {
			p.Planted[b.Decoy] = true
		}
		plan, err := p.Plan()
		if err != nil {
			return err
		}
		fmt.Fprintln(tw, "ACTION\tCATEGORY\tDECOY\tDETAIL")
		for _, it := range plan.Items {
			fmt.Fprintf(tw, "would plant\t%s\t%s\t%s\n", it.Category, it.Decoy, filePaths(it.Root, it.Files))
		}
		printSkips(tw, plan.Skips)
		return tw.Flush()
	}

	fmt.Fprintf(w, "Planting for %s (uid %d).\n\n", s.user.Home, s.user.UID)
	res, plantErr := bait.Plant(p, s.writer, &s.manifest, s.save)
	fmt.Fprintln(tw, "ACTION\tCATEGORY\tDECOY\tDETAIL")
	for _, pl := range res.Planted {
		fmt.Fprintf(tw, "planted\t%s\t%s\t%s\n", pl.Category, pl.Decoy, entryFiles(pl.Entries))
	}
	for _, f := range res.Failures {
		fmt.Fprintf(tw, "failed\t%s\t%s\t%s\n", f.Category, f.Decoy, failureDetail(f))
	}
	printSkips(tw, res.Skips)
	if err := tw.Flush(); err != nil {
		return err
	}
	if plantErr != nil {
		return plantErr
	}
	ok := selfCheck(w, s)
	switch {
	case len(res.Failures) > 0:
		return fmt.Errorf("%d decoy(s) failed to plant", len(res.Failures))
	case !ok:
		return errors.New("self-check found planted files that aren't intact")
	}
	return nil
}

// selfCheck re-reads every planted entry and summarises. It reports false if
// any isn't intact.
func selfCheck(w io.Writer, s *session) bool {
	results := s.writer.Check(s.manifest.Entries())
	files, dirs := 0, 0
	var bad []string
	for _, r := range results {
		if r.Entry.Dir {
			dirs++
		} else {
			files++
		}
		if r.State != bait.Intact {
			msg := fmt.Sprintf("  %s: %s", tilde(r.Entry.Path), r.State)
			if r.Err != nil {
				msg += fmt.Sprintf(" (%v)", r.Err)
			}
			bad = append(bad, msg)
		}
	}
	fmt.Fprintf(w, "\nSelf-check: %d decoy(s), %d file(s) and %d directory(ies) recorded", len(s.manifest.Baits), files, dirs)
	if len(bad) == 0 {
		fmt.Fprintln(w, ", all intact.")
		return true
	}
	fmt.Fprintf(w, ", %d not intact:\n%s\n", len(bad), strings.Join(bad, "\n"))
	return false
}

func runBaitsList(w io.Writer, deps baitsDeps) error {
	s, err := openSession(deps, true)
	if err != nil {
		return err
	}
	if len(s.manifest.Baits) == 0 {
		fmt.Fprintln(w, "No baits planted.")
		return nil
	}
	fmt.Fprintf(w, "Baits for %s (uid %d):\n\n", s.manifest.Home, s.manifest.UID)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "CATEGORY\tDECOY\tPLANTED\tSTATE\tPATH")
	states := map[bait.Entry]bait.CheckResult{}
	for _, r := range s.writer.Check(s.manifest.Entries()) {
		states[r.Entry] = r
	}
	intact := true
	for _, b := range s.manifest.Baits {
		decoy := b.Decoy
		if b.Incomplete {
			decoy += " (failed, left over)"
		}
		for _, e := range b.Entries {
			r := states[e]
			p := tilde(e.Path)
			if e.Dir {
				p += "/"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", b.Category, decoy, b.PlantedAt.Local().Format("2006-01-02 15:04"), r.State, p)
			intact = intact && r.State == bait.Intact
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if !intact {
		return errors.New("some planted files aren't intact")
	}
	return nil
}

func runBaitsRemove(w io.Writer, deps baitsDeps) error {
	s, err := openSession(deps, true)
	if err != nil {
		return err
	}
	if len(s.manifest.Baits) == 0 {
		fmt.Fprintln(w, "No baits planted; nothing to remove.")
		return nil
	}
	rep, err := bait.RemoveAll(s.writer, &s.manifest, s.save)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "OUTCOME\tPATH")
	for _, r := range rep.Results {
		p := tilde(r.Entry.Path)
		if r.Entry.Dir {
			p += "/"
		}
		line := fmt.Sprintf("%s\t%s", r.Outcome, p)
		switch r.Outcome {
		case bait.Changed:
			line += "\t(something else is there now; left alone)"
		case bait.NotEmpty:
			line += "\t(holds files Trapline didn't create; left alone)"
		case bait.NotVerified:
			line += "\t(recorded before Trapline kept creation times, and its content changed, so it can't be confirmed as Trapline's; left alone)"
		case bait.Failed:
			line += fmt.Sprintf("\t(%v)", r.Err)
		}
		fmt.Fprintln(tw, line)
	}
	if ferr := tw.Flush(); ferr != nil {
		return ferr
	}
	if err != nil {
		return fmt.Errorf("saving the manifest: %w", err)
	}
	fmt.Fprintf(w, "\nResidue check: %d recorded path(s) checked again", len(rep.Results))
	if len(rep.Residue) == 0 {
		fmt.Fprintln(w, ", nothing Trapline created is left.")
		return nil
	}
	fmt.Fprintf(w, ", %d still there or unconfirmed:\n", len(rep.Residue))
	for _, r := range rep.Residue {
		fmt.Fprintf(w, "  %s (%s)\n", tilde(r.Entry.Path), r.State)
	}
	return fmt.Errorf("%d path(s) Trapline created are still there or couldn't be confirmed; they stay in the manifest so remove can retry", len(rep.Residue))
}

// failureDetail explains a failed decoy, and says the disk is clean only when
// the rollback removed everything (#79).
func failureDetail(f bait.Failure) string {
	hint := ""
	if errors.Is(f.Err, syscall.EPERM) {
		// macOS's app-data protection (#80, ADR 0013): root isn't enough;
		// the app responsible for this process needs Full Disk Access.
		hint = "; macOS protects this app's data folder: run from a terminal with Full Disk Access (the daemon has it)"
	}
	if len(f.Left) == 0 {
		return fmt.Sprintf("%v (nothing of it was left on disk%s)", f.Err, hint)
	}
	return fmt.Sprintf("%v (recorded in the manifest: `trapline baits remove` deletes it%s)", f.Err, hint)
}
