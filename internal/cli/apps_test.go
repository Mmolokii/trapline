package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeAppsDeps(t *testing.T) (appsDeps, string) {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	apps := filepath.Join(root, "Applications")
	for _, d := range []string{home, filepath.Join(apps, "Opera.app"), filepath.Join(home, "Library", "Application Support", "Vivaldi")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return appsDeps{
		lookup: func(id string) ([]string, error) {
			if id == "com.brave.Browser" {
				return []string{"/Volumes/X/Brave Browser.app"}, nil
			}
			return nil, nil
		},
		systemApps: apps,
		targetHome: func() (string, error) { return home, nil },
	}, home
}

func TestDebugAppsReportsEachSignal(t *testing.T) {
	deps, home := fakeAppsDeps(t)
	var out bytes.Buffer
	if err := runDebugApps(&out, deps, ""); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"Home: " + home,
		"opera", "installed (skip)", "applications: ",
		"vivaldi", "data-directory: ",
		"brave", "launch-services: /Volumes/X/Brave Browser.app",
		"exodus", "not installed",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("output missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "ssh-key") {
		t.Error("credential decoys imitate no app and shouldn't be listed")
	}
}

func TestDebugAppsUnsureIsAnError(t *testing.T) {
	deps, _ := fakeAppsDeps(t)
	deps.lookup = func(string) ([]string, error) { return nil, errors.New("lsd down") }
	var out bytes.Buffer
	err := runDebugApps(&out, deps, "")
	if err == nil || !strings.Contains(out.String(), "unsure (skip)") || !strings.Contains(out.String(), "lsd down") {
		t.Errorf("err = %v\n%s", err, out.String())
	}
}

func TestDebugAppsHome(t *testing.T) {
	deps, _ := fakeAppsDeps(t)
	if err := runDebugApps(&bytes.Buffer{}, deps, "relative"); err == nil {
		t.Error("relative --home accepted")
	}
	deps.targetHome = func() (string, error) { return "", errors.New("no user") }
	if err := runDebugApps(&bytes.Buffer{}, deps, ""); err == nil {
		t.Error("home lookup error ignored")
	}
}

func TestTargetUserHome(t *testing.T) {
	t.Setenv("SUDO_UID", "")
	h, err := targetUserHome()
	if want, _ := os.UserHomeDir(); err != nil || h != want {
		t.Errorf("without sudo: %q, %v", h, err)
	}
	if os.Geteuid() != 0 {
		// SUDO_UID is only trusted when actually running as root.
		t.Setenv("SUDO_UID", "0")
		if h2, _ := targetUserHome(); h2 != h {
			t.Errorf("SUDO_UID honoured without root: %q", h2)
		}
	}
}

func TestDebugAppsCommandWiring(t *testing.T) {
	out, _, err := run(t, "debug", "apps", "--help")
	if err != nil || !strings.Contains(out, "--home") {
		t.Errorf("help: %v\n%s", err, out)
	}
	deps, _ := fakeAppsDeps(t)
	cmd := newDebugAppsCommand(deps)
	var o bytes.Buffer
	cmd.SetOut(&o)
	cmd.SetArgs(nil)
	if err := cmd.Execute(); err != nil || !strings.Contains(o.String(), "CATEGORY") {
		t.Errorf("execute: %v\n%s", err, o.String())
	}
	if d := liveAppsDeps(); d.lookup == nil || d.systemApps != "/Applications" || d.targetHome == nil {
		t.Errorf("live deps = %+v", d)
	}
}
