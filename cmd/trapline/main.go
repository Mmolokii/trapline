// Command trapline is the Trapline CLI. The daemon and the per-user agent
// will be subcommands of this same binary, so there is one thing to sign,
// notarize and grant Full Disk Access to (ADR 0001).
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/Mmolokii/trapline/internal/cli"
)

func main() {
	// Ctrl-C or SIGTERM cancels the command's context, so long-running
	// commands (debug events, later the daemon) stop cleanly.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := cli.NewRootCommand(os.Stdout, os.Stderr).ExecuteContext(ctx)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "trapline:", err)
		os.Exit(1)
	}
}
