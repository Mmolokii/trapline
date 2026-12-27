package darwin

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// ShowNotification shows a notification to the user this runs as, through
// AppleScript (ADR 0008). title and body can hold names an attacker chose:
// they are arguments, which AppleScript never runs as code.
func ShowNotification(ctx context.Context, title, body string) error {
	return showNotification(ctx, "/usr/bin/osascript", title, body)
}

func showNotification(ctx context.Context, osascript, title, body string) error {
	cmd := exec.CommandContext(ctx, osascript, notificationArgs(title, body)...) //nolint:gosec // G204: a fixed program and script
	cmd.Env = []string{}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("osascript: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func notificationArgs(title, body string) []string {
	return []string{
		"-e", "on run argv",
		"-e", "display notification (item 2 of argv) with title (item 1 of argv)",
		"-e", "end run",
		"--", clean(title), clean(body),
	}
}

// clean removes NUL, which no argument can hold.
func clean(s string) string { return strings.ReplaceAll(s, "\x00", "") }
