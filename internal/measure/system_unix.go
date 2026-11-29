//go:build unix

package measure

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// LiveClock measures this process with getrusage and its eslogger child with
// ps(1).
type LiveClock struct{}

// Self returns this process's user plus system CPU time.
func (LiveClock) Self() (time.Duration, error) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0, err
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano()), nil
}

// Eslogger returns the CPU time of this process's eslogger child.
func (LiveClock) Eslogger() (time.Duration, error) {
	pid, err := esloggerChild()
	if err != nil {
		return 0, err
	}
	out, err := run("/bin/ps", "-o", "cputime=", "-p", strconv.Itoa(pid))
	if err != nil {
		return 0, err
	}
	return parseCPUTime(out)
}

func esloggerChild() (int, error) {
	out, err := run("/usr/bin/pgrep", "-P", strconv.Itoa(os.Getpid()), "-x", "eslogger")
	if err != nil {
		return 0, fmt.Errorf("no eslogger child: %w", err)
	}
	fields := strings.Fields(out)
	if len(fields) == 0 {
		return 0, fmt.Errorf("no eslogger child")
	}
	return strconv.Atoi(fields[0])
}

// parseCPUTime parses ps's cputime: "M:SS.ss", "H:MM:SS.ss" or
// "D-HH:MM:SS".
func parseCPUTime(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	var days int
	if d, rest, ok := strings.Cut(s, "-"); ok {
		n, err := strconv.Atoi(d)
		if err != nil {
			return 0, fmt.Errorf("cputime %q: %w", s, err)
		}
		days, s = n, rest
	}
	parts := strings.Split(s, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return 0, fmt.Errorf("cputime %q: unexpected format", s)
	}
	secs, err := strconv.ParseFloat(parts[len(parts)-1], 64)
	if err != nil {
		return 0, fmt.Errorf("cputime %q: %w", s, err)
	}
	total := secs
	mult := 60.0
	for i := len(parts) - 2; i >= 0; i-- {
		n, err := strconv.Atoi(parts[i])
		if err != nil {
			return 0, fmt.Errorf("cputime %q: %w", s, err)
		}
		total += float64(n) * mult
		mult *= 60
	}
	total += float64(days) * 86400
	return time.Duration(total * float64(time.Second)), nil
}

// Machine describes the computer a measurement ran on.
type Machine struct {
	Model    string `json:"model"`
	CPU      string `json:"cpu"`
	Cores    string `json:"cores"`
	MemoryGB string `json:"memory_gb"`
	MacOS    string `json:"macos"`
	Build    string `json:"build"`
	SIP      string `json:"sip"`
}

// DescribeMachine reads the machine's spec. Fields it can't read are left
// "unknown" rather than failing the measurement.
func DescribeMachine() Machine {
	get := func(name string, args ...string) string {
		out, err := run(name, args...)
		if err != nil || strings.TrimSpace(out) == "" {
			return "unknown"
		}
		return strings.TrimSpace(out)
	}
	m := Machine{
		Model: get("/usr/sbin/sysctl", "-n", "hw.model"),
		CPU:   get("/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"),
		Cores: get("/usr/sbin/sysctl", "-n", "hw.ncpu"),
		MacOS: get("/usr/bin/sw_vers", "-productVersion"),
		Build: get("/usr/bin/sw_vers", "-buildVersion"),
		SIP:   get("/usr/bin/csrutil", "status"),
	}
	if b, err := strconv.ParseFloat(get("/usr/sbin/sysctl", "-n", "hw.memsize"), 64); err == nil {
		m.MemoryGB = strconv.FormatFloat(b/(1<<30), 'f', 0, 64)
	} else {
		m.MemoryGB = "unknown"
	}
	return m
}

func run(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output() //nolint:gosec // fixed system binaries
	return string(out), err
}
