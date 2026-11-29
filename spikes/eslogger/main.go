// Command spike answers issue #3: can a root process (run directly, or as a
// launchd daemon) spawn eslogger and see file events, and what does eslogger's
// own process-group suppression hide?
//
// It starts `eslogger open`, opens a probe file itself and from a child
// process, and writes a JSON report: whether eslogger started, its stderr,
// which probe opens were seen, the system-wide event rate, and the delay from
// each event's ES timestamp to the moment this process read it.
//
// Throwaway code: it lives in its own module so it never counts towards the
// main module's lint or coverage. Delete it once ADR 0008's successor records
// the findings.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

type sighting struct {
	Who        string  `json:"who"` // "self" or "child"
	PID        int     `json:"pid"`
	Executable string  `json:"executable"`
	SigningID  string  `json:"signing_id"`
	TeamID     string  `json:"team_id"`
	Platform   bool    `json:"platform_binary"`
	DelayMS    float64 `json:"delay_ms"` // ES message time -> read by us
}

type report struct {
	Mode          string     `json:"mode"`
	NewPGID       bool       `json:"new_process_group"`
	PTY           bool       `json:"via_pty"`
	UID           int        `json:"uid"`
	PPID          int        `json:"ppid"`
	Started       bool       `json:"eslogger_started"`
	Stderr        string     `json:"eslogger_stderr"`
	ExitError     string     `json:"eslogger_exit,omitempty"`
	TotalEvents   int        `json:"total_open_events"`
	WindowSeconds float64    `json:"window_seconds"`
	EventsPerSec  float64    `json:"open_events_per_second"`
	Sightings     []sighting `json:"sightings"`
	SelfSeen      bool       `json:"self_open_seen"`
	ChildSeen     bool       `json:"child_open_seen"`
	DelayP50MS    float64    `json:"delay_p50_ms"`
	DelayMaxMS    float64    `json:"delay_max_ms"`
	ProbeRounds   int        `json:"probe_rounds"`
}

// Only the fields the spike needs; everything else in eslogger's JSON is ignored.
type esMessage struct {
	Time    string `json:"time"`
	Process struct {
		AuditToken struct {
			PID int `json:"pid"`
		} `json:"audit_token"`
		Executable struct {
			Path string `json:"path"`
		} `json:"executable"`
		SigningID     string `json:"signing_id"`
		TeamID        string `json:"team_id"`
		IsPlatformBin bool   `json:"is_platform_binary"`
	} `json:"process"`
	Event struct {
		Open struct {
			File struct {
				Path string `json:"path"`
			} `json:"file"`
		} `json:"open"`
	} `json:"event"`
}

func main() {
	out := flag.String("out", "", "write the JSON report here (default stdout)")
	mode := flag.String("mode", "direct", "label for the report: direct or launchd")
	newPGID := flag.Bool("new-pgid", true, "start eslogger in its own process group")
	dir := flag.String("dir", "/private/tmp/trapline-spike", "probe directory")
	rounds := flag.Int("rounds", 20, "probe rounds (each opens self and child probes)")
	pty := flag.Bool("pty", false, "run eslogger under a pseudo-terminal (via script(1)) so stdout is line-buffered")
	flag.Parse()

	r := run(*mode, *newPGID, *pty, *dir, *rounds)
	b, _ := json.MarshalIndent(r, "", "  ")
	if *out == "" {
		fmt.Println(string(b))
		return
	}
	if err := os.WriteFile(*out, append(b, '\n'), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "write report:", err)
		os.Exit(1)
	}
}

func run(mode string, newPGID, pty bool, dir string, rounds int) report {
	r := report{Mode: mode, NewPGID: newPGID, PTY: pty, UID: os.Getuid(), PPID: os.Getppid(), ProbeRounds: rounds}

	if err := os.MkdirAll(dir, 0o755); err != nil {
		r.ExitError = "mkdir: " + err.Error()
		return r
	}
	selfProbe := filepath.Join(dir, "self-probe.txt")
	childProbe := filepath.Join(dir, "child-probe.txt")
	for _, p := range []string{selfProbe, childProbe} {
		if err := os.WriteFile(p, []byte("probe\n"), 0o644); err != nil {
			r.ExitError = "write probe: " + err.Error()
			return r
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/eslogger", "open")
	if pty {
		// script(1) gives eslogger a terminal as stdout, and runs it in a new
		// session (so a new process group regardless of -new-pgid).
		cmd = exec.CommandContext(ctx, "/usr/bin/script", "-q", "/dev/null", "/usr/bin/eslogger", "open")
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: newPGID}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		r.ExitError = err.Error()
		return r
	}
	if err := cmd.Start(); err != nil {
		r.ExitError = "start: " + err.Error()
		return r
	}

	var mu sync.Mutex
	done := make(chan struct{})
	exited := make(chan error, 1)
	start := time.Now()
	go func() {
		defer close(done)
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 1<<20), 1<<24)
		for sc.Scan() {
			readAt := time.Now()
			line := sc.Bytes()
			mu.Lock()
			r.TotalEvents++
			mu.Unlock()
			if !bytes.Contains(line, []byte("trapline-spike")) {
				continue
			}
			var m esMessage
			if json.Unmarshal(line, &m) != nil {
				continue
			}
			who := ""
			switch m.Event.Open.File.Path {
			case selfProbe:
				who = "self"
			case childProbe:
				who = "child"
			default:
				continue
			}
			s := sighting{Who: who, PID: m.Process.AuditToken.PID, Executable: m.Process.Executable.Path,
				SigningID: m.Process.SigningID, TeamID: m.Process.TeamID, Platform: m.Process.IsPlatformBin}
			if t, err := time.Parse(time.RFC3339Nano, m.Time); err == nil {
				s.DelayMS = float64(readAt.Sub(t).Microseconds()) / 1000
			}
			mu.Lock()
			r.Sightings = append(r.Sightings, s)
			mu.Unlock()
		}
	}()

	// Wait only after the reader has drained stdout (os/exec requirement).
	go func() { <-done; exited <- cmd.Wait() }()

	// Give eslogger time to create its client; if it failed it has exited.
	select {
	case err := <-exited:
		r.ExitError = fmt.Sprint(err)
		r.Stderr = strings.TrimSpace(stderr.String())
		return r
	case <-time.After(2 * time.Second):
		r.Started = true
	}

	for i := 0; i < rounds; i++ {
		if f, err := os.Open(selfProbe); err == nil {
			_ = f.Close()
		}
		_ = exec.Command("/bin/cat", childProbe).Run()
		time.Sleep(100 * time.Millisecond)
	}
	time.Sleep(1 * time.Second)

	mu.Lock()
	r.WindowSeconds = time.Since(start).Seconds()
	mu.Unlock()
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-exited:
	case <-time.After(3 * time.Second):
		_ = cmd.Process.Kill()
		<-exited
	}

	r.Stderr = strings.TrimSpace(stderr.String())
	r.EventsPerSec = float64(r.TotalEvents) / r.WindowSeconds
	var delays []float64
	for _, s := range r.Sightings {
		switch s.Who {
		case "self":
			r.SelfSeen = true
		case "child":
			r.ChildSeen = true
		}
		if s.DelayMS > 0 {
			delays = append(delays, s.DelayMS)
		}
	}
	if len(delays) > 0 {
		sort.Float64s(delays)
		r.DelayP50MS = delays[len(delays)/2]
		r.DelayMaxMS = delays[len(delays)-1]
	}
	return r
}
