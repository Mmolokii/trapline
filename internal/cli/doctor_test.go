package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Mmolokii/trapline/internal/bait"
	"github.com/Mmolokii/trapline/internal/daemon"
	"github.com/Mmolokii/trapline/internal/doctor"
	"github.com/Mmolokii/trapline/internal/ipc"
	"github.com/Mmolokii/trapline/internal/source"
)

func TestDoctor(t *testing.T) {
	deps, _ := installedWithBaits(t)
	st := daemon.Status{Version: "v1", Build: "aa", Baits: 100, Source: source.Health{State: source.StateFailed, Reason: source.ReasonFDAMissing, Detail: "bad\x1b[2Jtext"}}
	var opened string
	d := doctorDeps{
		options: func() doctor.Options {
			return doctor.Options{
				Installer: deps.installer, Socket: ipc.Socket{Path: filepath.Join(t.TempDir(), "s")},
				Status:     func(context.Context) (daemon.Status, error) { return st, nil },
				LoadConfig: func() error { return nil },
				Baits:      func() ([]bait.CheckResult, error) { return checkBaits(deps.manifest, os.Getuid()) },
				Version:    "v1", Build: "aa",
			}
		},
		openPane: func(_ context.Context, url string) error { opened = url; return nil },
	}
	var out bytes.Buffer
	err := runDoctor(t.Context(), &out, d)
	s := out.String()
	if err == nil || !strings.Contains(err.Error(), "3 check(s) failed") { // access, events and the socket
		t.Errorf("%v\n%s", err, s)
	}
	if opened != fullDiskAccessPane || !strings.Contains(s, "is open now") || strings.Contains(s, "\x1b") {
		t.Errorf("opened %q\n%s", opened, s)
	}
	if !strings.Contains(s, "all as they were planted") {
		t.Errorf("the decoys weren't checked:\n%s", s)
	}

	d.openPane = func(context.Context, string) error { return errors.New("no screen") }
	out.Reset()
	if _ = runDoctor(t.Context(), &out, d); !strings.Contains(out.String(), "open '"+fullDiskAccessPane) {
		t.Errorf("no way to open the page:\n%s", out.String())
	}

	st.Source = source.Health{State: source.StateHealthy}
	opened, d.openPane = "", func(_ context.Context, url string) error { opened = url; return nil }
	live := d.options
	d.options = func() doctor.Options {
		o := live()
		o.Socket.Path = deps.installer.Program // not a socket
		return o
	}
	out.Reset()
	if err := runDoctor(t.Context(), &out, d); err == nil || opened != "" || strings.Contains(out.String(), "order") {
		t.Errorf("%v, opened %q\n%s", err, opened, out.String())
	}
}

func TestDoctorSummary(t *testing.T) {
	deps, l, _ := installRig(t)
	deps.status = func(context.Context) (daemon.Status, error) { return daemon.Status{}, nil }
	if err := runInstall(t.Context(), &bytes.Buffer{}, installDeps{euid: deps.euid, program: deps.program, installer: deps.installer, status: func(context.Context) (daemon.Status, error) {
		return daemon.Status{Source: source.Health{State: source.StateHealthy}}, nil
	}, wait: deps.wait}); err != nil || !l.loaded {
		t.Fatal(err)
	}
	r, handles := daemonRig(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runDaemon(ctx, &bytes.Buffer{}, r) }()
	<-handles
	st := daemon.Status{Version: "v1", Build: "aa", Baits: 1, Agent: true, Source: source.Health{State: source.StateHealthy}}
	results := []bait.CheckResult{{Entry: bait.Entry{Path: "x"}}}
	o := doctor.Options{
		Installer: deps.installer, Socket: r.socket, Version: "v1", Build: "aa",
		Status:     func(context.Context) (daemon.Status, error) { return st, nil },
		LoadConfig: func() error { return nil },
		Baits:      func() ([]bait.CheckResult, error) { return results, nil },
	}
	d := doctorDeps{options: func() doctor.Options { return o }}
	var out bytes.Buffer
	if err := runDoctor(t.Context(), &out, d); err != nil || !strings.Contains(out.String(), "Everything is in order") {
		t.Errorf("%v\n%s", err, out.String())
	}
	o.Version = "v2"
	out.Reset()
	if err := runDoctor(t.Context(), &out, d); err != nil || !strings.Contains(out.String(), "1 warning(s), and 0") || strings.Contains(out.String(), "in order") {
		t.Errorf("%v\n%s", err, out.String())
	}
	cancel()
	<-done
}

func TestLiveDoctorDeps(t *testing.T) {
	o := liveDoctorDeps().options()
	if o.Installer.Owner != 0 || o.Socket != ipc.Default() || o.Version == "" {
		t.Errorf("%+v", o)
	}
	if o.Build != "" { // the daemon wouldn't know it, and would take its check for a theft
		t.Error("a test binary isn't hardened, but passes for the installed program")
	}
}
