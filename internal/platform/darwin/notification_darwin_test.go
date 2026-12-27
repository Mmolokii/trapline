package darwin

import (
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// TestNotificationArguments: what an attacker can name themselves reaches
// AppleScript as text. This shows nothing on the screen.
func TestNotificationArguments(t *testing.T) {
	title, body := `-e "x" & (do shell script "echo ran")`, "b\x00\" & return & \"\\"
	args := notificationArgs(title, body)
	i := slices.Index(args, "--")
	if i < 0 || !slices.Equal(args[i+1:], []string{title, strings.ReplaceAll(body, "\x00", "")}) || strings.Contains(strings.Join(args[:i], " "), "echo ran") {
		t.Fatalf("%q", args)
	}
	j := slices.IndexFunc(args, func(a string) bool { return strings.HasPrefix(a, "display notification") })
	args[j] = `return (count of argv) & "|" & (item 1 of argv) & "|" & (item 2 of argv)`
	out, err := exec.CommandContext(t.Context(), "/usr/bin/osascript", args...).Output()
	if want := "2, |, " + title + ", |, " + args[i+2]; err != nil || strings.TrimSpace(string(out)) != want {
		t.Errorf("%q, %v; want %q", out, err, want)
	}
}

func TestNotificationFails(t *testing.T) {
	if err := showNotification(t.Context(), "/usr/bin/false", "t", "b"); err == nil || !strings.Contains(err.Error(), "osascript") {
		t.Error(err)
	}
	if err := showNotification(t.Context(), "/usr/bin/true", "t", "b"); err != nil {
		t.Error(err)
	}
}
