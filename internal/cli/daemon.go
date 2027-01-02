package cli

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/Mmolokii/trapline/internal/audit"
	"github.com/Mmolokii/trapline/internal/bait"
	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/daemon"
	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/install"
	"github.com/Mmolokii/trapline/internal/ipc"
	"github.com/Mmolokii/trapline/internal/logfile"
	"github.com/Mmolokii/trapline/internal/notify"
	"github.com/Mmolokii/trapline/internal/platform/darwin"
	"github.com/Mmolokii/trapline/internal/policy"
	"github.com/Mmolokii/trapline/internal/respond"
	"github.com/Mmolokii/trapline/internal/source"
	"github.com/Mmolokii/trapline/internal/source/eslogger"
	"github.com/Mmolokii/trapline/internal/version"
)

// daemonDeps are the parts of `daemon` that touch the OS.
type daemonDeps struct {
	euid         func() int
	loadConfig   func() (config.Config, config.Source, error)
	manifestPath string
	copiesPath   string
	// grantFile is set only when launchd runs the daemon: otherwise the
	// access belongs to the app it was started from.
	grantFile    string
	owner        int // the uid the manifest must belong to: root
	audit        audit.Files
	socket       ipc.Socket
	start        func(ctx context.Context, cfg eslogger.Config) (source.Source, error)
	platform     respond.Platform
	lookup       detect.ProcessLookup
	notarization policy.NotarizationChecker
	access       func(uid int) (ipc.Access, error)
	program      func(c net.Conn) (event.Process, error)
	// ownLog takes over standard error, to keep that log from growing
	// without end. Set only when launchd runs the daemon.
	ownLog func() (io.Writer, error)
}

// daemonLog is the daemon's own log, which launchd opens as its standard
// error: at most about 60 MB, like the audit log.
func daemonLog() logfile.Files {
	return logfile.Files{Path: filepath.Join(install.Default().Logs, install.DaemonLog), MaxSize: 10 << 20, Keep: 5}
}

func liveDaemonDeps() daemonDeps {
	grantFile := ""
	var ownLog func() (io.Writer, error)
	if os.Getppid() == 1 {
		grantFile = daemon.DefaultGrantFile
		ownLog = func() (io.Writer, error) { return daemonLog().Redirect(int(os.Stderr.Fd())) } //nolint:gosec // G115: a descriptor fits in an int
	}
	return daemonDeps{
		ownLog:       ownLog,
		grantFile:    grantFile,
		euid:         os.Geteuid,
		loadConfig:   func() (config.Config, config.Source, error) { return config.Load(config.DefaultPath) },
		manifestPath: bait.DefaultManifestPath,
		copiesPath:   bait.DefaultCopiesPath,
		audit:        audit.Default(),
		socket:       ipc.Default(),
		start: func(ctx context.Context, cfg eslogger.Config) (source.Source, error) {
			return eslogger.Start(ctx, cfg)
		},
		platform:     darwin.Control{},
		lookup:       darwin.ProcessTable{},
		notarization: darwin.NewNotarization(),
		access:       darwin.UserAccess,
		program:      darwin.Program,
	}
}

func newDaemonCommand(deps daemonDeps) *cobra.Command {
	return &cobra.Command{
		Use:   "daemon",
		Short: "Watch the decoys and freeze what touches them",
		Long: `Runs until it is stopped. It watches every planted decoy, freezes a process
that touches one if the mode and the allowlist say so, and records it (see
trapline logs). Its own log goes to standard error.

Needs root, and Full Disk Access for the app you run it from.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runDaemon(cmd.Context(), cmd.ErrOrStderr(), deps)
		},
	}
}

func runDaemon(ctx context.Context, logTo io.Writer, deps daemonDeps) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if deps.euid() != 0 {
		return errNeedsRoot
	}
	var errLog error
	if deps.ownLog != nil {
		var w io.Writer
		if w, errLog = deps.ownLog(); errLog == nil {
			logTo = w
		}
	}
	log := slog.New(slog.NewJSONHandler(logTo, nil))
	if errLog != nil { // no reason not to watch
		log.Error("nothing limits the size of this log", "err", errLog)
	}
	cfg, from, err := deps.loadConfig()
	if err != nil {
		return err
	}
	log.Info("configuration loaded", "from", from, "mode", cfg.Mode, "freeze_scope", cfg.FreezeScope)
	self, build, err := ownIdentity(deps.platform, log)
	if err != nil {
		return err
	}
	// The socket comes first: having it means that no other daemon runs, and
	// so that nobody else writes to the audit log.
	l, err := deps.socket.Listen()
	if err != nil {
		return err
	}
	records, err := deps.audit.Open(log.With("component", "audit"))
	if err != nil {
		_ = l.Close()
		return fmt.Errorf("open the audit log: %w", err)
	}
	defer func() { _ = records.Close() }()
	frozen, err := deps.audit.Frozen()
	if err != nil { // no reason not to watch
		log.Error("couldn't read which processes are frozen", "err", err)
	}

	alerts := notify.New(cfg.Sinks, userNames, log)
	defer alerts.Close()

	return daemon.New(daemon.Options{
		Version:   version.Get().Version,
		Build:     build,
		GrantFile: deps.grantFile,
		Config:    cfg,
		Allow:     policy.DefaultAllowlist(),
		Source: func(ctx context.Context, keep func([]byte) bool, handle func(event.Event) bool) (source.Source, error) {
			return deps.start(ctx, eslogger.Config{Keep: keep, Handle: handle, Logger: log})
		},
		Baits:        &daemon.ManifestFile{Path: deps.manifestPath, Owner: deps.owner, PathOf: darwin.PathOf},
		Copies:       daemon.CopyFile{Path: deps.copiesPath, Owner: deps.owner},
		PathOf:       darwin.PathOf,
		Lookup:       deps.lookup,
		Platform:     deps.platform,
		Self:         self,
		Notarization: deps.notarization,
		Audit:        records,
		Notify:       alerts,
		Frozen:       frozen,
		Listener:     l,
		Access:       deps.access,
		Program:      deps.program,
		Log:          log,
	}).Run(ctx)
}

// userNames is what to keep out of alerts that leave this Mac.
func userNames(uid uint32) (names []string, home string) {
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return nil, ""
	}
	return []string{u.Username, u.Name}, u.HomeDir
}

// ownIdentity recognises this process, and every other one running the same
// build, such as `trapline baits remove`. build is its code hash.
//
// A build without the hardened runtime knows only itself: others could load
// code into the rest.
func ownIdentity(p respond.Platform, log *slog.Logger) (self *policy.Self, build string, err error) {
	me, err := p.Inspect(os.Getpid())
	if err != nil {
		return nil, "", fmt.Errorf("look up this process: %w", err)
	}
	if !me.Process.Hardened {
		log.Warn("this build isn't hardened, so other trapline commands that open decoys raise alerts; build it with make build")
	}
	self = policy.NewSelf(policy.Identity{SigningID: me.Process.SigningID, TeamID: me.Process.TeamID, CDHash: me.Process.CDHash})
	self.Add(me.Process.PID, me.Process.PIDVersion)
	return self, me.Process.CDHash, nil
}
