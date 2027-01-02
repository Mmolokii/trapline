// Package cli defines Trapline's command-line interface. Commands are thin:
// they parse flags, call into the internal packages and format the result.
package cli

import (
	"io"
	"time"

	"github.com/spf13/cobra"

	"github.com/Mmolokii/trapline/internal/audit"
	"github.com/Mmolokii/trapline/internal/ipc"
)

// NewRootCommand builds the `trapline` command tree. Output goes to out and
// errors to errOut, so tests can run commands without touching the terminal.
func NewRootCommand(out, errOut io.Writer) *cobra.Command {
	root := &cobra.Command{
		Use:   "trapline",
		Short: "Decoy credentials that catch infostealers in the act, on macOS",
		Long: `Trapline plants realistic decoy files (wallets, browser profiles, keys,
.env files) where infostealers look for them. Legitimate apps have no reason
to open them. When a process does, Trapline identifies it, freezes it and
tells you.

Trapline is pre-alpha: its alerts have no buttons yet. Use trapline resume and
trapline kill.
See https://github.com/Mmolokii/trapline/blob/main/PROGRESS.md`,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetOut(out)
	root.SetErr(errOut)
	root.AddCommand(newVersionCommand())
	root.AddCommand(newDebugCommand(liveDebugDeps()))
	root.AddCommand(newBaitsCommand(liveBaitsDeps()))
	root.AddCommand(newLogsCommand(audit.Default(), time.Now))
	root.AddCommand(newLearningCommand(audit.Default(), time.Now))
	root.AddCommand(newDaemonCommand(liveDaemonDeps()))
	root.AddCommand(newAgentCommand(liveAgentDeps()))
	root.AddCommand(newInstallCommand(liveInstallDeps()))
	root.AddCommand(newUninstallCommand(liveInstallDeps()))
	root.AddCommand(newStatusCommand(askDaemon(ipc.Default())))
	root.AddCommand(newDoctorCommand(liveDoctorDeps()))
	root.AddCommand(newResumeCommand(askToAct(ipc.Default())))
	root.AddCommand(newKillCommand(askToAct(ipc.Default())))
	return root
}
