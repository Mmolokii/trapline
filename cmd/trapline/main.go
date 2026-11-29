// Command trapline is the Trapline CLI. The daemon and the per-user agent
// will be subcommands of this same binary, so there is one thing to sign,
// notarize and grant Full Disk Access to (ADR 0001).
package main

import (
	"fmt"
	"os"

	"github.com/Mmolokii/trapline/internal/cli"
)

func main() {
	if err := cli.NewRootCommand(os.Stdout, os.Stderr).Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "trapline:", err)
		os.Exit(1)
	}
}
