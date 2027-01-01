package cli

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"

	"github.com/spf13/cobra"

	"github.com/Mmolokii/trapline/internal/agent"
	"github.com/Mmolokii/trapline/internal/ipc"
	"github.com/Mmolokii/trapline/internal/platform/darwin"
)

// agentDeps are the parts of `agent` that touch the OS.
type agentDeps struct {
	euid   func() int
	socket ipc.Socket
	show   func(ctx context.Context, title, body string) error
}

func liveAgentDeps() agentDeps {
	return agentDeps{euid: os.Geteuid, socket: ipc.Default(), show: darwin.ShowNotification}
}

func newAgentCommand(deps agentDeps) *cobra.Command {
	return &cobra.Command{
		Use:   "agent",
		Short: "Show the daemon's alerts on this screen",
		Long: `Runs until it is stopped, and shows a notification for each alert. trapline
install has launchd start it for every user who logs in, so there is no need
to run it yourself.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runAgent(cmd.Context(), cmd.ErrOrStderr(), deps)
		},
	}
}

var errAgentAsRoot = errors.New("the agent shows alerts to the user who is logged in; run it without sudo")

func runAgent(ctx context.Context, logTo io.Writer, deps agentDeps) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if deps.euid() == 0 {
		return errAgentAsRoot
	}
	return agent.Agent{
		Dial: func(ctx context.Context) (agent.Conn, error) {
			c, err := deps.socket.Dial(ctx)
			if err != nil {
				return nil, err // not a nil *ipc.Client in an interface
			}
			return c, nil
		},
		Show: deps.show,
		Log:  slog.New(slog.NewTextHandler(logTo, nil)).With("component", "agent"),
	}.Run(ctx)
}
